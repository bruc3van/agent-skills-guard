//! 统一子进程执行器（异步 + 同步超时控制、管道排空限流、环境变量清理与 Windows 隐藏窗口/进程树清理）

use anyhow::Result;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::thread;
use std::time::{Duration, Instant};
use tokio::io::AsyncReadExt;

pub const DEFAULT_MAX_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x08000000;

/// Windows 上对无扩展名的命令名（如 `scoop`、`npm`、`pnpm`）先通过 `which::which` 解析出真实路径，
/// 避免直接把 `.cmd`/`.bat` 交给 `CreateProcessW` 导致启动失败。
fn resolve_program_for_platform(program: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        if program.extension().is_none() {
            if let Ok(resolved) = which::which(program) {
                return resolved;
            }
        }
    }
    program.to_path_buf()
}

fn is_windows_batch_script(program: &Path) -> bool {
    cfg!(windows)
        && program
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd") || ext.eq_ignore_ascii_case("bat"))
}

#[cfg(windows)]
fn kill_process_tree(pid: u32) {
    use std::os::windows::process::CommandExt;
    let _ = Command::new("taskkill")
        .args(["/T", "/F", "/PID", &pid.to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(CREATE_NO_WINDOW)
        .status();
}

#[cfg(unix)]
fn kill_process_tree(pid: u32) {
    let _ = Command::new("kill")
        .args(["-9", &format!("-{pid}")])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

#[cfg(not(any(windows, unix)))]
fn kill_process_tree(_pid: u32) {}

#[cfg(windows)]
fn build_cmd_c_raw_line(resolved: &Path, args: &[&str]) -> String {
    let mut inner = String::new();
    inner.push('"');
    inner.push_str(&resolved.to_string_lossy());
    inner.push('"');
    for arg in args {
        inner.push(' ');
        inner.push('"');
        inner.push_str(arg);
        inner.push('"');
    }
    // cmd.exe /c 会剥离首尾成对双引号，再外包一层双引号保留内部路径与含空格参数边界。
    format!("\"{inner}\"")
}

fn env_keys_matching_prefixes(prefixes: &[&str]) -> Vec<String> {
    if prefixes.is_empty() {
        return Vec::new();
    }
    std::env::vars_os()
        .filter_map(|(k, _)| {
            let key = k.to_string_lossy();
            let matched = prefixes.iter().any(|prefix| {
                if cfg!(windows) {
                    key.to_ascii_uppercase()
                        .starts_with(&prefix.to_ascii_uppercase())
                } else {
                    key.starts_with(prefix)
                }
            });
            matched.then(|| key.into_owned())
        })
        .collect()
}

/// 异步读取管道至 EOF，仅保留前 `max_bytes` 字节，超出部分持续丢弃以避免触发子进程 BrokenPipe/SIGPIPE。
async fn drain_async_pipe<R: tokio::io::AsyncRead + Unpin>(
    pipe: Option<R>,
    max_bytes: u64,
) -> Vec<u8> {
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    let cap = max_bytes.min(usize::MAX as u64) as usize;
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    out
}

/// 同步读取管道至 EOF，仅保留前 `max_bytes` 字节，超出部分持续丢弃。
fn drain_sync_pipe<R: Read>(pipe: Option<R>, max_bytes: u64) -> Vec<u8> {
    let Some(mut pipe) = pipe else {
        return Vec::new();
    };
    let cap = max_bytes.min(usize::MAX as u64) as usize;
    let mut out = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        match pipe.read(&mut chunk) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if out.len() < cap {
                    let take = (cap - out.len()).min(n);
                    out.extend_from_slice(&chunk[..take]);
                }
            }
        }
    }
    out
}

/// 异步运行子进程：自动解析 Windows `.cmd`/`.bat` 并校验参数、隐藏窗口、并发排空管道，超时后清理整个进程树。
pub async fn run_command_timeout(
    program: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
    max_output_bytes: u64,
) -> Result<Output> {
    run_command_timeout_with_env_remove(program, args, envs, &[], timeout, max_output_bytes).await
}

/// 异步运行子进程，并按前缀清除继承自父进程的冲突环境变量（如 `CLAUDECODE`、`CLAUDE_CODE_`）。
pub async fn run_command_timeout_with_env_remove(
    program: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    env_remove_prefixes: &[&str],
    timeout: Duration,
    max_output_bytes: u64,
) -> Result<Output> {
    let resolved = resolve_program_for_platform(program);
    let mut command = if is_windows_batch_script(&resolved) {
        super::windows_command::validate_cmd_argument(&resolved.to_string_lossy())?;
        for arg in args {
            super::windows_command::validate_cmd_argument(arg)?;
        }
        let mut cmd = tokio::process::Command::new("cmd.exe");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let raw_line = build_cmd_c_raw_line(&resolved, args);
            cmd.as_std_mut().arg("/d").arg("/c").raw_arg(raw_line);
        }
        #[cfg(not(windows))]
        {
            cmd.arg("/d").arg("/c").arg(&resolved).args(args);
        }
        cmd
    } else {
        let mut cmd = tokio::process::Command::new(&resolved);
        cmd.args(args);
        cmd
    };

    for key in env_keys_matching_prefixes(env_remove_prefixes) {
        command.env_remove(key);
    }
    for &(k, v) in envs {
        command.env(k, v);
    }

    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.as_std_mut().creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.as_std_mut().process_group(0);
    }

    let mut child = command.spawn()?;
    let pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let wait_future = async {
        let (status_res, stdout, stderr) = tokio::join!(
            child.wait(),
            drain_async_pipe(stdout_pipe, max_output_bytes),
            drain_async_pipe(stderr_pipe, max_output_bytes),
        );
        let status = status_res?;
        Ok::<Output, std::io::Error>(Output {
            status,
            stdout,
            stderr,
        })
    };

    match tokio::time::timeout(timeout, wait_future).await {
        Ok(res) => Ok(res?),
        Err(_) => {
            if let Some(pid) = pid {
                let _ = tokio::task::spawn_blocking(move || kill_process_tree(pid)).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            anyhow::bail!("command timed out after {}s", timeout.as_secs())
        }
    }
}

/// 同步运行已构造的 `std::process::Command`（并发排空管道，超时后终止进程树且不阻塞 join）。
pub fn run_std_command_timeout(
    mut command: Command,
    timeout: Duration,
    max_output_bytes: u64,
) -> std::io::Result<Output> {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }

    let mut child = command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let (stdout_tx, stdout_rx) = std::sync::mpsc::channel();
    let (stderr_tx, stderr_rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let _ = stdout_tx.send(drain_sync_pipe(stdout_pipe, max_output_bytes));
    });
    thread::spawn(move || {
        let _ = stderr_tx.send(drain_sync_pipe(stderr_pipe, max_output_bytes));
    });

    let start = Instant::now();
    let mut poll_ms = 5u64;
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if start.elapsed() >= timeout {
            kill_process_tree(pid);
            let _ = child.kill();
            let _ = child.wait();
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "command timed out",
            ));
        }
        thread::sleep(Duration::from_millis(poll_ms));
        poll_ms = (poll_ms * 2).min(25);
    };

    let pipe_grace = Duration::from_secs(2);
    let stdout = stdout_rx.recv_timeout(pipe_grace).unwrap_or_default();
    let stderr = stderr_rx.recv_timeout(pipe_grace).unwrap_or_default();
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

/// 同步运行指定可执行文件（自动解析 Windows `.cmd`/`.bat` 并校验参数）。
pub fn run_command_timeout_sync(
    program: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
    timeout: Duration,
    max_output_bytes: u64,
) -> std::io::Result<Output> {
    let resolved = resolve_program_for_platform(program);
    let mut command = if is_windows_batch_script(&resolved) {
        super::windows_command::validate_cmd_argument(&resolved.to_string_lossy())
            .and_then(|_| {
                args.iter()
                    .try_for_each(|arg| super::windows_command::validate_cmd_argument(arg))
            })
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        let mut cmd = Command::new("cmd.exe");
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            let raw_line = build_cmd_c_raw_line(&resolved, args);
            cmd.arg("/d").arg("/c").raw_arg(raw_line);
        }
        #[cfg(not(windows))]
        {
            cmd.arg("/d").arg("/c").arg(&resolved).args(args);
        }
        cmd
    } else {
        let mut cmd = Command::new(&resolved);
        cmd.args(args);
        cmd
    };

    for &(k, v) in envs {
        command.env(k, v);
    }

    run_std_command_timeout(command, timeout, max_output_bytes)
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;

    #[tokio::test]
    async fn windows_batch_with_spaces_in_path_and_args() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().join("dir with spaces");
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("echo script.cmd");
        std::fs::write(&script, "@echo off\r\necho ARG1=%~1\r\necho ARG2=%~2\r\n").unwrap();

        let sync_out = run_command_timeout_sync(
            &script,
            &["hello world", "second arg"],
            &[],
            Duration::from_secs(5),
            DEFAULT_MAX_OUTPUT_BYTES,
        )
        .unwrap();
        assert!(sync_out.status.success());
        let sync_text = String::from_utf8_lossy(&sync_out.stdout);
        assert!(sync_text.contains("ARG1=hello world"), "{sync_text}");
        assert!(sync_text.contains("ARG2=second arg"), "{sync_text}");

        let async_out = run_command_timeout(
            &script,
            &["async value", "two words"],
            &[],
            Duration::from_secs(5),
            DEFAULT_MAX_OUTPUT_BYTES,
        )
        .await
        .unwrap();
        assert!(async_out.status.success());
        let async_text = String::from_utf8_lossy(&async_out.stdout);
        assert!(async_text.contains("ARG1=async value"), "{async_text}");
        assert!(async_text.contains("ARG2=two words"), "{async_text}");
    }
}
