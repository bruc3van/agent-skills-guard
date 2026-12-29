use crate::commands::AppState;
use crate::models::{LocalCliTool, PackageManager};
use crate::services::claude_cli::{ClaudeCli, ClaudeCommand};
use crate::services::{
    local_cli_scanner::{
        binary_file_stat, discover_local_cli_tools_with_cached_versions, CachedNativeVersions,
    },
    local_cli_updater::is_outdated,
    resolve_description_for_path, LocalCliUpdater,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tauri::{Emitter, State};

pub fn build_pty_update_args(tool: &LocalCliTool) -> Option<(String, Vec<String>)> {
    let pkg = tool.package_name.as_deref()?;
    if !crate::services::package_name::valid_package_name(&tool.manager, pkg) {
        return None;
    }
    let (bin, args) = match tool.manager {
        PackageManager::Npm => (
            resolve_package_manager_command(tool, &package_manager_names("npm")),
            vec!["install".to_string(), "-g".to_string(), pkg.to_string()],
        ),
        PackageManager::Pnpm => (
            resolve_package_manager_command(tool, &package_manager_names("pnpm")),
            vec!["add".to_string(), "-g".to_string(), pkg.to_string()],
        ),
        PackageManager::Pip => {
            let mut args = pip_prefix_args();
            args.extend([
                "install".to_string(),
                "--upgrade".to_string(),
                pkg.to_string(),
            ]);
            (resolve_python_command(tool), args)
        }
        PackageManager::Brew => (
            resolve_package_manager_command(tool, &package_manager_names("brew")),
            vec!["upgrade".to_string(), pkg.to_string()],
        ),
        PackageManager::Scoop => (
            resolve_package_manager_command(tool, &package_manager_names("scoop")),
            vec!["update".to_string(), pkg.to_string()],
        ),
        PackageManager::Choco => (
            resolve_package_manager_command(tool, &package_manager_names("choco")),
            vec!["upgrade".to_string(), pkg.to_string(), "-y".to_string()],
        ),
        PackageManager::Native => match tool.id.as_str() {
            "grok" | "claude" | "codex" => (tool.detected_path.clone(), vec!["update".to_string()]),
            _ => return None,
        },
        PackageManager::Unknown => return None,
    };
    Some((bin.to_string(), args))
}

fn local_cli_cache_needs_refresh(
    tool: &LocalCliTool,
    row: &crate::services::database::LocalCliToolRow,
    binary_mtime: Option<i64>,
    binary_size: Option<i64>,
) -> bool {
    tool.id != row.id
        || tool.manager.as_str() != row.manager
        || tool.current_version.as_deref() != row.current_version.as_deref()
        || tool.latest_version.as_deref() != row.latest_version.as_deref()
        || tool.update_available != row.update_available
        || tool.last_checked.as_deref() != row.last_checked.as_deref()
        || tool.package_name.as_deref() != row.package_name.as_deref()
        || tool.description.as_deref() != row.description.as_deref()
        || (tool.manager == PackageManager::Native
            && (row.binary_mtime != binary_mtime || row.binary_size != binary_size))
}

fn apply_cached_update_state(
    tool: &mut LocalCliTool,
    row: &crate::services::database::LocalCliToolRow,
) {
    let package_changed = tool.package_name.as_deref() != row.package_name.as_deref();
    if package_changed {
        tool.latest_version = None;
        tool.update_available = false;
        tool.last_checked = None;
    } else {
        tool.latest_version = row
            .latest_version
            .as_deref()
            .map(|v| v.strip_prefix('v').unwrap_or(v).to_string());
        let computed_update_available = is_outdated(
            tool.current_version.as_deref(),
            tool.latest_version.as_deref(),
        );
        let successful_update_reopened_by_stale_latest = row.update_status.as_deref()
            == Some("success")
            && computed_update_available
            && row.current_version.as_deref() == tool.current_version.as_deref();

        if successful_update_reopened_by_stale_latest {
            tool.latest_version = tool
                .current_version
                .clone()
                .or_else(|| row.current_version.clone());
            tool.update_available = false;
            tool.last_checked = None;
            return;
        }

        tool.update_available = computed_update_available;
        tool.last_checked = row.last_checked.clone();
    }
}

fn successful_update_cache_values(
    tool: &LocalCliTool,
    new_version: Option<String>,
) -> (Option<String>, Option<String>, bool, Option<String>) {
    let now = chrono::Utc::now().to_rfc3339();
    let current = new_version
        .or_else(|| tool.latest_version.clone())
        .or_else(|| tool.current_version.clone());
    // If the detected version is still behind the known latest, keep the update visible instead
    // of treating the stale detected version as the new latest.
    let (latest, update_available) =
        if is_outdated(current.as_deref(), tool.latest_version.as_deref()) {
            (tool.latest_version.clone(), true)
        } else {
            (current.clone(), false)
        };
    (current, latest, update_available, Some(now))
}

fn update_command_succeeded(
    exit_success: bool,
    previous_version: Option<&str>,
    latest_version: Option<&str>,
    detected_version: Option<&str>,
) -> bool {
    if exit_success {
        return true;
    }
    let Some(detected) = detected_version else {
        return false;
    };

    let version_advanced = is_outdated(previous_version, Some(detected));
    let reached_known_latest =
        latest_version.is_some_and(|latest| !is_outdated(Some(detected), Some(latest)));
    version_advanced && reached_known_latest
}

pub fn build_pty_uninstall_args(tool: &LocalCliTool) -> Option<(String, Vec<String>)> {
    let pkg = tool.package_name.as_deref()?;
    if !crate::services::package_name::valid_package_name(&tool.manager, pkg) {
        return None;
    }
    let (bin, args) = match tool.manager {
        PackageManager::Npm => (
            resolve_package_manager_command(tool, &package_manager_names("npm")),
            vec!["uninstall".to_string(), "-g".to_string(), pkg.to_string()],
        ),
        PackageManager::Pnpm => (
            resolve_package_manager_command(tool, &package_manager_names("pnpm")),
            vec!["remove".to_string(), "-g".to_string(), pkg.to_string()],
        ),
        PackageManager::Pip => {
            let mut args = pip_prefix_args();
            args.extend(["uninstall".to_string(), "-y".to_string(), pkg.to_string()]);
            (resolve_python_command(tool), args)
        }
        PackageManager::Brew => (
            resolve_package_manager_command(tool, &package_manager_names("brew")),
            vec!["uninstall".to_string(), pkg.to_string()],
        ),
        PackageManager::Scoop => (
            resolve_package_manager_command(tool, &package_manager_names("scoop")),
            vec!["uninstall".to_string(), pkg.to_string()],
        ),
        PackageManager::Choco => (
            resolve_package_manager_command(tool, &package_manager_names("choco")),
            vec!["uninstall".to_string(), pkg.to_string(), "-y".to_string()],
        ),
        PackageManager::Native => return None,
        PackageManager::Unknown => return None,
    };
    Some((bin.to_string(), args))
}

fn pip_prefix_args() -> Vec<String> {
    vec!["-m".to_string(), "pip".to_string()]
}

fn package_manager_names(base: &str) -> Vec<String> {
    if cfg!(windows) {
        vec![
            format!("{}.cmd", base),
            format!("{}.exe", base),
            base.to_string(),
        ]
    } else {
        vec![base.to_string()]
    }
}

fn resolve_package_manager_command(tool: &LocalCliTool, names: &[String]) -> String {
    let detected_path = Path::new(&tool.detected_path);
    if let Some(path) = find_sibling_command(detected_path, names) {
        return path.to_string_lossy().to_string();
    }

    for path in common_package_manager_paths(names) {
        if path.is_file() {
            return path.to_string_lossy().to_string();
        }
    }

    names
        .last()
        .cloned()
        .unwrap_or_else(|| tool.manager.as_str().to_string())
}

fn resolve_python_command(tool: &LocalCliTool) -> String {
    let detected_path = Path::new(&tool.detected_path);
    let names = python_names();
    if let Some(path) = find_sibling_command(detected_path, &names) {
        return path.to_string_lossy().to_string();
    }

    if let Some(path) = find_python_from_script_shebang(detected_path) {
        return path.to_string_lossy().to_string();
    }

    if let Some(path) = find_python_next_to_scripts_dir(detected_path) {
        return path.to_string_lossy().to_string();
    }

    for path in windows_user_python_candidates(detected_path) {
        if path.is_file() {
            return path.to_string_lossy().to_string();
        }
    }

    for path in common_python_paths() {
        if path.is_file() {
            return path.to_string_lossy().to_string();
        }
    }

    default_python_command(detected_path)
}

fn find_sibling_command(detected_path: &Path, names: &[String]) -> Option<PathBuf> {
    let parent = detected_path.parent()?;
    names
        .iter()
        .map(|name| parent.join(name))
        .find(|candidate| candidate.is_file())
}

fn find_python_from_script_shebang(detected_path: &Path) -> Option<PathBuf> {
    let script = std::fs::canonicalize(detected_path).ok()?;
    let content = std::fs::read_to_string(script).ok()?;
    let first_line = content.lines().next()?.trim();
    let python_path = first_line.strip_prefix("#!")?.trim();
    let python_path = python_path.split_whitespace().next()?;
    if !looks_like_python_command(python_path) {
        return None;
    }
    let path = PathBuf::from(python_path);
    path.is_file().then_some(path)
}

fn looks_like_python_command(command: &str) -> bool {
    Path::new(command)
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("python"))
}

fn find_python_next_to_scripts_dir(detected_path: &Path) -> Option<PathBuf> {
    let parent = detected_path.parent()?;
    let parent_name = parent
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if !parent_name.eq_ignore_ascii_case("scripts") {
        return None;
    }
    let root = parent.parent()?;
    python_names()
        .iter()
        .map(|name| root.join(name))
        .find(|candidate| candidate.is_file())
}

fn windows_user_python_candidates(detected_path: &Path) -> Vec<PathBuf> {
    windows_user_python_candidates_from_scripts_path(
        detected_path,
        std::env::var_os("LOCALAPPDATA").map(PathBuf::from),
    )
}

fn windows_user_python_candidates_from_scripts_path(
    detected_path: &Path,
    local_appdata: Option<PathBuf>,
) -> Vec<PathBuf> {
    let normalized = detected_path.to_string_lossy().replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    let Some(scripts_idx) = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("Scripts"))
    else {
        return vec![];
    };
    if scripts_idx == 0 {
        return vec![];
    }
    let python_dir = parts[scripts_idx - 1];
    if !python_dir.to_ascii_lowercase().starts_with("python") {
        return vec![];
    }

    let mut candidates = Vec::new();
    if let Some(local_appdata) = local_appdata {
        candidates.push(
            local_appdata
                .join("Programs")
                .join("Python")
                .join(python_dir)
                .join("python.exe"),
        );
    }
    candidates
}

fn python_names() -> Vec<String> {
    if cfg!(windows) {
        vec!["python.exe".to_string(), "python".to_string()]
    } else {
        vec!["python3".to_string(), "python".to_string()]
    }
}

fn common_package_manager_paths(names: &[String]) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    for prefix in common_bin_prefixes() {
        for name in names {
            paths.push(prefix.join(name));
        }
    }
    paths
}

fn common_python_paths() -> Vec<PathBuf> {
    common_bin_prefixes()
        .into_iter()
        .flat_map(|prefix| {
            python_names()
                .into_iter()
                .map(move |name| prefix.join(name))
        })
        .collect()
}

fn common_bin_prefixes() -> Vec<PathBuf> {
    vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/usr/bin"),
    ]
}

fn default_python_command(detected_path: &Path) -> String {
    let path = detected_path.to_string_lossy();
    if cfg!(windows) && (path.contains('\\') || path.contains(':')) {
        "python".to_string()
    } else {
        "python3".to_string()
    }
}

fn sanitize_terminal_log(raw: &str) -> String {
    let stripped = strip_ansi_sequences(raw);
    let rendered = render_terminal_line_controls(&stripped);

    let lines: Vec<String> = rendered
        .lines()
        .map(str::trim_end)
        .map(|line| strip_spinner_prefix(line).to_string())
        .filter(|line| !line.is_empty())
        .filter(|line| !is_progress_noise_line(line))
        .filter(|line| !is_ascii_art_line(line))
        .collect();

    let mut result: Vec<(String, String)> = Vec::new();
    for line in lines {
        let key = progress_dedup_key(&line);
        if let Some((prev_key, prev_line)) = result.last_mut() {
            if *prev_line == line {
                continue;
            }
            if *prev_key == key {
                *prev_line = line;
                continue;
            }
        }
        result.push((key, line));
    }

    result
        .into_iter()
        .map(|(_, line)| line)
        .collect::<Vec<_>>()
        .join("\n")
}

fn strip_spinner_prefix(line: &str) -> &str {
    let s = line.trim_start_matches(|c: char| (0x2800..=0x28ff).contains(&(c as u32)));
    let s = s.trim_start_matches(|c: char| {
        matches!(
            c as u32,
            0x2713 | 0x2714 | 0x2717 | 0x2718 | 0xfe0e | 0xfe0f
        )
    });
    s.trim_start()
}

fn progress_dedup_key(line: &str) -> String {
    let words: Vec<&str> = line
        .split_whitespace()
        .filter(|w| !w.chars().all(|c| c == '#'))
        .collect();
    let normalized = words.join(" ");
    let mut key = String::with_capacity(normalized.len());
    let mut in_number = false;
    for c in normalized.chars() {
        if c.is_ascii_digit() || c == '.' || c == ',' {
            if !in_number {
                key.push_str("<N>");
                in_number = true;
            }
        } else {
            in_number = false;
            key.push(c);
        }
    }
    key
}

fn non_empty_log_or_default(log: String, fallback: impl Into<String>) -> String {
    if log.trim().is_empty() {
        fallback.into()
    } else {
        log
    }
}

fn strip_ansi_sequences(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let chars = raw.chars().collect::<Vec<_>>();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        if c == '\u{1b}' {
            i += 1;
            if i >= chars.len() {
                break;
            }

            match chars[i] {
                '[' => {
                    i += 1;
                    while i < chars.len() {
                        let ch = chars[i];
                        i += 1;
                        if ('\u{40}'..='\u{7e}').contains(&ch) {
                            break;
                        }
                    }
                }
                ']' | 'P' | '^' | '_' | 'X' => {
                    i += 1;
                    while i < chars.len() {
                        if chars[i] == '\u{7}' {
                            i += 1;
                            break;
                        }
                        if chars[i] == '\u{1b}' && i + 1 < chars.len() && chars[i + 1] == '\\' {
                            i += 2;
                            break;
                        }
                        i += 1;
                    }
                }
                '(' | ')' | '*' | '+' | '-' | '.' | '/' => {
                    i += usize::min(2, chars.len().saturating_sub(i));
                }
                _ => {
                    i += 1;
                }
            }
            continue;
        }

        if c == '\u{9b}' {
            i += 1;
            while i < chars.len() {
                let ch = chars[i];
                i += 1;
                if ('\u{40}'..='\u{7e}').contains(&ch) {
                    break;
                }
            }
            continue;
        }

        out.push(c);
        i += 1;
    }

    out
}

fn render_terminal_line_controls(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut current_line = String::new();
    let chars = raw.chars().collect::<Vec<_>>();
    let mut i = 0;

    while i < chars.len() {
        let c = chars[i];
        match c {
            '\r' => {
                if i + 1 < chars.len() && chars[i + 1] == '\n' {
                    out.push_str(&current_line);
                    out.push('\n');
                    current_line.clear();
                    i += 2;
                    continue;
                }
                current_line.clear();
            }
            '\n' => {
                out.push_str(&current_line);
                out.push('\n');
                current_line.clear();
            }
            '\u{8}' => {
                current_line.pop();
            }
            '\t' => current_line.push('\t'),
            c if c.is_control() => {}
            c => current_line.push(c),
        }
        i += 1;
    }

    out.push_str(&current_line);
    out
}

fn is_progress_noise_line(line: &str) -> bool {
    let mut chars = line.chars();
    let Some(first) = chars.next() else {
        return true;
    };

    chars.next().is_none()
        && matches!(
            first as u32,
            0x280b
                | 0x2819
                | 0x2839
                | 0x2838
                | 0x283c
                | 0x2834
                | 0x2826
                | 0x2827
                | 0x2807
                | 0x280f
                | 0x2d
                | 0x5c
                | 0x7c
                | 0x2f
        )
}

fn is_ascii_art_line(line: &str) -> bool {
    let mut total = 0;
    let mut visual = 0;
    let mut alphanumeric = 0;

    for ch in line.chars().filter(|ch| !ch.is_whitespace()) {
        total += 1;
        if ch.is_alphanumeric() {
            alphanumeric += 1;
        }
        if is_ascii_art_char(ch) {
            visual += 1;
        }
    }

    total >= 8 && visual * 100 / total >= 45 && alphanumeric * 100 / total <= 55
}

fn is_ascii_art_char(ch: char) -> bool {
    matches!(
        ch as u32,
        0x2500..=0x257f
            | 0x2580..=0x259f
            | 0x25a0..=0x25ff
            | 0x2800..=0x28ff
            | 0x2b00..=0x2bff
            | 0x2f
            | 0x5c
            | 0x7c
            | 0x5f
            | 0x3d
            | 0x23
            | 0x40
            | 0x2a
            | 0x7e
            | 0x5e
            | 0x2b
    )
}

const CLI_SCAN_CACHE_TTL: Duration = Duration::from_secs(300);
/// 单个工具解析描述的超时（会启动一个 `--help` 子进程）
const DESCRIPTION_FETCH_TIMEOUT: Duration = Duration::from_secs(5);
/// 描述解析的并发上限，避免一次性拉起过多子进程
const DESCRIPTION_FETCH_CONCURRENCY: usize = 4;

/// 将扫描结果与 DB 缓存合并，写入内存缓存，并同步到 DB
fn merge_and_cache_tools_parts(
    db: &crate::services::Database,
    cli_scan_cache: &std::sync::RwLock<Option<crate::commands::CliScanCache>>,
    tools: &mut [LocalCliTool],
) -> Result<(), String> {
    let cached = db.get_all_local_cli_tools().map_err(|e| e.to_string())?;
    let cache_map: std::collections::HashMap<String, crate::services::database::LocalCliToolRow> =
        cached
            .into_iter()
            .map(|row| (row.detected_path.clone(), row))
            .collect();

    let mut pending_upserts = Vec::new();
    for tool in tools.iter_mut() {
        let (binary_mtime, binary_size) = if tool.manager == PackageManager::Native {
            binary_file_stat(Path::new(&tool.detected_path))
                .map(|(m, s)| (Some(m), Some(s)))
                .unwrap_or((None, None))
        } else {
            (None, None)
        };
        let cached = cache_map.get(&tool.detected_path);
        if let Some(row) = cached {
            apply_cached_update_state(tool, row);
            tool.update_status = row.update_status.clone();
            tool.update_log = row.update_log.clone();
            if tool.description.is_none() {
                tool.description = row.description.clone();
            }

            if !local_cli_cache_needs_refresh(tool, row, binary_mtime, binary_size) {
                continue;
            }
        }
        pending_upserts.push(crate::services::database::LocalCliToolRow {
            id: tool.id.clone(),
            detected_path: tool.detected_path.clone(),
            manager: tool.manager.as_str().to_string(),
            current_version: tool.current_version.clone(),
            latest_version: tool.latest_version.clone(),
            update_available: tool.update_available,
            last_checked: tool.last_checked.clone(),
            update_status: tool.update_status.clone(),
            update_log: tool.update_log.clone(),
            package_name: tool.package_name.clone(),
            description: tool.description.clone(),
            binary_mtime,
            binary_size,
        });
    }
    if let Err(e) = db.upsert_local_cli_tools_batch(&pending_upserts) {
        log::warn!("批量写入 local_cli_tools 缓存失败: {}", e);
    }

    let fresh_paths = tools
        .iter()
        .map(|tool| tool.detected_path.clone())
        .collect::<Vec<_>>();
    db.delete_stale_local_cli_tools(&fresh_paths)
        .map_err(|e| e.to_string())?;

    replace_cli_scan_cache(cli_scan_cache, tools.to_owned(), false);
    Ok(())
}

fn merge_and_cache_tools(state: &AppState, tools: &mut [LocalCliTool]) -> Result<(), String> {
    merge_and_cache_tools_parts(&state.db, &state.cli_scan_cache, tools)
}

fn replace_cli_scan_cache(
    cache: &std::sync::RwLock<Option<crate::commands::CliScanCache>>,
    tools: Vec<LocalCliTool>,
    is_stale_snapshot: bool,
) {
    let mut cache = cache.write().unwrap_or_else(|e| e.into_inner());
    *cache = Some(crate::commands::CliScanCache {
        tools,
        scanned_at: Instant::now(),
        is_stale_snapshot,
    });
}

#[cfg(test)]
fn clear_cli_scan_cache(cache: &std::sync::RwLock<Option<crate::commands::CliScanCache>>) {
    let mut cache = cache.write().unwrap_or_else(|e| e.into_inner());
    *cache = None;
}

fn patch_cli_scan_cache(
    cache: &std::sync::RwLock<Option<crate::commands::CliScanCache>>,
    tool_path: &str,
    patch: impl FnOnce(&mut LocalCliTool),
) {
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_mut() {
        if let Some(tool) = c.tools.iter_mut().find(|t| t.detected_path == tool_path) {
            patch(tool);
        }
    }
}

fn remove_from_cli_scan_cache(
    cache: &std::sync::RwLock<Option<crate::commands::CliScanCache>>,
    tool_path: &str,
) {
    let mut guard = cache.write().unwrap_or_else(|e| e.into_inner());
    if let Some(c) = guard.as_mut() {
        c.tools.retain(|t| t.detected_path != tool_path);
    }
}

fn rows_to_local_cli_tools(
    rows: Vec<crate::services::database::LocalCliToolRow>,
) -> Vec<LocalCliTool> {
    rows.into_iter()
        .map(|row| {
            let mut tool = LocalCliTool::new(
                &row.id,
                &row.detected_path,
                PackageManager::from_str(&row.manager),
            );
            tool.current_version = row.current_version;
            tool.latest_version = row.latest_version;
            tool.update_available = row.update_available;
            tool.last_checked = row.last_checked;
            tool.update_status = row.update_status;
            tool.update_log = row.update_log;
            tool.package_name = row.package_name;
            tool.description = row.description;
            tool
        })
        .collect()
}

#[tauri::command]
pub async fn list_local_cli_tools(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<Vec<LocalCliTool>, String> {
    // 1. 优先从内存缓存返回
    {
        let cache = state
            .cli_scan_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref c) = *cache {
            if c.scanned_at.elapsed() < CLI_SCAN_CACHE_TTL {
                return Ok(c.tools.clone());
            }
        }
    }

    let _operation = state.local_cli_operation.lock().await;
    {
        let cache = state
            .cli_scan_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        if let Some(ref c) = *cache {
            if c.scanned_at.elapsed() < CLI_SCAN_CACHE_TTL {
                return Ok(c.tools.clone());
            }
        }
    }

    // 2. 冷启动真 SWR：DB 已有历史快照时立即返回并后台刷新，同时推送刷新事件
    let cached_rows = state.db.get_all_local_cli_tools().unwrap_or_default();
    if !cached_rows.is_empty() {
        let snapshot = rows_to_local_cli_tools(cached_rows.clone());
        let cached_versions: CachedNativeVersions = cached_rows
            .into_iter()
            .map(|r| {
                (
                    r.detected_path,
                    (r.binary_mtime, r.binary_size, r.current_version),
                )
            })
            .collect();
        replace_cli_scan_cache(&state.cli_scan_cache, snapshot.clone(), true);
        let expected_gen = state.local_cli_generation.load(Ordering::SeqCst);
        drop(_operation);

        let db = Arc::clone(&state.db);
        let cache_arc = Arc::clone(&state.cli_scan_cache);
        let op_lock = Arc::clone(&state.local_cli_operation);
        let generation = Arc::clone(&state.local_cli_generation);
        tokio::spawn(async move {
            let _op = op_lock.lock().await;
            if generation.load(Ordering::SeqCst) != expected_gen {
                return;
            }
            let scan_res = tokio::task::spawn_blocking(move || {
                discover_local_cli_tools_with_cached_versions(&cached_versions)
            })
            .await;
            if generation.load(Ordering::SeqCst) != expected_gen {
                return;
            }
            match scan_res {
                Ok(mut tools) => {
                    if merge_and_cache_tools_parts(&db, &cache_arc, &mut tools).is_ok() {
                        let _ = app.emit("local-cli-tools-updated", &tools);
                    } else {
                        let mut cache = cache_arc.write().unwrap_or_else(|e| e.into_inner());
                        if cache.as_ref().is_some_and(|c| c.is_stale_snapshot) {
                            *cache = None;
                        }
                    }
                }
                Err(e) => {
                    log::warn!("后台 SWR 本地 CLI 扫描失败: {}", e);
                    let mut cache = cache_arc.write().unwrap_or_else(|e| e.into_inner());
                    if cache.as_ref().is_some_and(|c| c.is_stale_snapshot) {
                        *cache = None;
                    }
                }
            }
        });
        return Ok(snapshot);
    }

    let mut tools = tokio::task::spawn_blocking(|| {
        discover_local_cli_tools_with_cached_versions(&std::collections::HashMap::new())
    })
    .await
    .map_err(|e| e.to_string())?;

    merge_and_cache_tools(&state, &mut tools)?;

    Ok(tools)
}

/// 强制全量扫描，绕过内存缓存与 native 版本缓存（供 Rescan 使用）
async fn force_scan_local_cli_tools(state: &AppState) -> Result<Vec<LocalCliTool>, String> {
    let mut tools = tokio::task::spawn_blocking(|| {
        discover_local_cli_tools_with_cached_versions(&std::collections::HashMap::new())
    })
    .await
    .map_err(|e| e.to_string())?;

    merge_and_cache_tools(state, &mut tools)?;

    Ok(tools)
}

#[tauri::command]
pub async fn rescan_local_cli_tools(
    state: State<'_, AppState>,
) -> Result<Vec<LocalCliTool>, String> {
    let _operation = state.local_cli_operation.lock().await;
    state.local_cli_generation.fetch_add(1, Ordering::SeqCst);
    force_scan_local_cli_tools(&state).await
}

#[tauri::command]
pub async fn check_local_cli_updates(
    state: State<'_, AppState>,
) -> Result<Vec<LocalCliTool>, String> {
    let _operation = state.local_cli_operation.lock().await;
    // 优先复用已验证且未过期的内存扫描缓存；冷启动 stale DB 快照必须重新扫描。
    let cached_tools = {
        let cache = state
            .cli_scan_cache
            .read()
            .unwrap_or_else(|e| e.into_inner());
        cache
            .as_ref()
            .filter(|c| !c.is_stale_snapshot && c.scanned_at.elapsed() < CLI_SCAN_CACHE_TTL)
            .map(|c| c.tools.clone())
    };
    let mut tools = match cached_tools {
        Some(tools) => tools,
        None => {
            state.local_cli_generation.fetch_add(1, Ordering::SeqCst);
            force_scan_local_cli_tools(&state).await?
        }
    };
    let updater = LocalCliUpdater::new(Arc::clone(&state.db));
    updater
        .check_updates(&mut tools)
        .await
        .map_err(|e| e.to_string())?;
    replace_cli_scan_cache(&state.cli_scan_cache, tools.clone(), false);
    Ok(tools)
}

#[tauri::command]
pub async fn update_local_cli_tool(
    state: State<'_, AppState>,
    tool_path: String,
) -> Result<String, String> {
    let _operation = state.local_cli_operation.lock().await;
    state.local_cli_generation.fetch_add(1, Ordering::SeqCst);
    let row = state
        .db
        .get_local_cli_tool(&tool_path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("[TOOL_NOT_FOUND] 工具 {} 未找到", tool_path))?;

    let display_id = row.id;
    let detected_path = row.detected_path;
    let manager_str = row.manager;
    let pkg_name = row.package_name;
    let desc = row.description;
    let manager = PackageManager::from_str(&manager_str);
    let mut tool = LocalCliTool::new(&display_id, &detected_path, manager);
    tool.current_version = row.current_version;
    tool.latest_version = row.latest_version;
    tool.update_available = row.update_available;
    tool.last_checked = row.last_checked;
    tool.package_name = pkg_name.clone();
    tool.description = desc.clone();

    let (bin, args) = build_pty_update_args(&tool).ok_or_else(|| {
        format!(
            "[TOOL_UPDATE_UNSUPPORTED] 工具 {} 的包管理器不支持自动更新",
            display_id
        )
    })?;

    state
        .db
        .set_local_cli_tool_update_status(&tool_path, "updating", None)
        .map_err(|e| e.to_string())?;

    let timeout = Duration::from_secs(update_timeout_secs(&tool.manager));
    let cli = build_cli_for_manager(bin, &tool.manager);
    let command = ClaudeCommand { args, timeout };

    let detected_path_clone = detected_path.clone();
    let manager_str_clone = manager_str.clone();
    let display_id_clone = display_id.clone();

    match tokio::task::spawn_blocking(move || cli.run(&[command])).await {
        Ok(Ok(result)) => {
            let raw_log = sanitize_terminal_log(&result.raw_log);
            let new_version = crate::services::local_cli_scanner::detect_version_for_manager(
                std::path::Path::new(&detected_path_clone),
                &tool.manager,
            );
            if update_command_succeeded(
                result.exit_success,
                tool.current_version.as_deref(),
                tool.latest_version.as_deref(),
                new_version.as_deref(),
            ) {
                let log = non_empty_log_or_default(
                    raw_log,
                    format!("{} 更新命令执行完成，但没有返回可显示日志", display_id),
                );
                state
                    .db
                    .set_local_cli_tool_update_status(&tool_path, "success", Some(&log))
                    .map_err(|e| e.to_string())?;
                let (current_version, latest_version, update_available, last_checked) =
                    successful_update_cache_values(&tool, new_version);
                let _ = state.db.upsert_local_cli_tool(
                    &display_id_clone,
                    &detected_path_clone,
                    &manager_str_clone,
                    current_version.as_deref(),
                    latest_version.as_deref(),
                    update_available,
                    last_checked.as_deref(),
                    tool.package_name.as_deref(),
                    tool.description.as_deref(),
                );
                if tool.manager == PackageManager::Native {
                    let (mtime, size) = binary_file_stat(Path::new(&detected_path_clone))
                        .map(|(m, s)| (Some(m), Some(s)))
                        .unwrap_or((None, None));
                    let _ =
                        state
                            .db
                            .set_local_cli_tool_binary_stat(&detected_path_clone, mtime, size);
                }
                patch_cli_scan_cache(&state.cli_scan_cache, &detected_path_clone, |cached| {
                    cached.current_version = current_version.clone();
                    cached.latest_version = latest_version.clone();
                    cached.update_available = update_available;
                    cached.last_checked = last_checked.clone();
                    cached.update_status = Some("success".to_string());
                    cached.update_log = Some(log.clone());
                });
                Ok(log)
            } else {
                let log = non_empty_log_or_default(
                    raw_log,
                    format!("{} 更新命令执行失败，但没有返回可显示日志", display_id),
                );
                record_local_cli_failure(&state, &tool_path, &log);
                Err(log)
            }
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            record_local_cli_failure(&state, &tool_path, &msg);
            Err(msg)
        }
        Err(e) => {
            let msg = e.to_string();
            record_local_cli_failure(&state, &tool_path, &msg);
            Err(msg)
        }
    }
}

fn record_local_cli_failure(state: &AppState, tool_path: &str, log: &str) {
    if let Err(err) = state
        .db
        .set_local_cli_tool_update_status(tool_path, "failed", Some(log))
    {
        log::warn!(
            "Failed to persist failed status for local CLI '{}': {}",
            tool_path,
            err
        );
        // DB 写回失败时清空内存缓存，避免与 DB 中残留的 updating/uninstalling 状态长期分裂
        let mut guard = state
            .cli_scan_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = None;
        return;
    }
    patch_cli_scan_cache(&state.cli_scan_cache, tool_path, |cached| {
        cached.update_status = Some("failed".to_string());
        cached.update_log = Some(log.to_string());
    });
}

fn build_cli_for_manager(bin: String, manager: &PackageManager) -> ClaudeCli {
    let mut cli = ClaudeCli::new(bin).env_var("NO_COLOR", "1");
    if *manager == PackageManager::Brew {
        cli = cli.env_var("HOMEBREW_NO_EMOJI", "1");
    }
    cli
}

fn update_timeout_secs(manager: &PackageManager) -> u64 {
    match manager {
        PackageManager::Brew => 300,
        _ => 120,
    }
}

#[tauri::command]
pub async fn uninstall_local_cli_tool(
    state: State<'_, AppState>,
    tool_path: String,
) -> Result<String, String> {
    let _operation = state.local_cli_operation.lock().await;
    state.local_cli_generation.fetch_add(1, Ordering::SeqCst);
    let row = state
        .db
        .get_local_cli_tool(&tool_path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("[TOOL_NOT_FOUND] 工具 {} 未找到", tool_path))?;

    let display_id = row.id;
    let detected_path = row.detected_path;
    let manager = PackageManager::from_str(&row.manager);
    let mut tool = LocalCliTool::new(&display_id, &detected_path, manager);
    tool.current_version = row.current_version;
    tool.package_name = row.package_name;

    let (bin, args) = build_pty_uninstall_args(&tool).ok_or_else(|| {
        format!(
            "[TOOL_UNINSTALL_UNSUPPORTED] 工具 {} 的包管理器不支持自动卸载",
            display_id
        )
    })?;

    state
        .db
        .set_local_cli_tool_update_status(&tool_path, "uninstalling", None)
        .map_err(|e| e.to_string())?;

    let timeout = Duration::from_secs(update_timeout_secs(&tool.manager));
    let cli = build_cli_for_manager(bin, &tool.manager);
    let command = ClaudeCommand { args, timeout };

    match tokio::task::spawn_blocking(move || cli.run(&[command])).await {
        Ok(Ok(result)) => {
            let raw_log = sanitize_terminal_log(&result.raw_log);
            if result.exit_success {
                let log = non_empty_log_or_default(
                    raw_log,
                    format!("{} 卸载命令执行完成，但没有返回可显示日志", display_id),
                );
                if Path::new(&detected_path).exists() {
                    let msg = format!(
                        "{}\n\n卸载命令返回成功，但入口文件仍然存在: {}",
                        log, detected_path
                    );
                    record_local_cli_failure(&state, &tool_path, &msg);
                    return Err(msg);
                }
                state
                    .db
                    .delete_local_cli_tool(&tool_path)
                    .map_err(|e| e.to_string())?;
                remove_from_cli_scan_cache(&state.cli_scan_cache, &tool_path);
                Ok(log)
            } else {
                let log = non_empty_log_or_default(
                    raw_log,
                    format!("{} 卸载命令执行失败，但没有返回可显示日志", display_id),
                );
                record_local_cli_failure(&state, &tool_path, &log);
                Err(log)
            }
        }
        Ok(Err(e)) => {
            let msg = e.to_string();
            record_local_cli_failure(&state, &tool_path, &msg);
            Err(msg)
        }
        Err(e) => {
            let msg = e.to_string();
            record_local_cli_failure(&state, &tool_path, &msg);
            Err(msg)
        }
    }
}

#[tauri::command]
pub async fn open_local_cli_folder(
    state: State<'_, AppState>,
    tool_path: String,
) -> Result<(), String> {
    let row = state
        .db
        .get_local_cli_tool(&tool_path)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("[TOOL_NOT_FOUND] 工具 {} 未找到", tool_path))?;

    let detected_path = PathBuf::from(row.detected_path);
    let folder = detected_path.parent().ok_or_else(|| {
        format!(
            "[TOOL_DIR_UNAVAILABLE] 无法获取工具 {} 的安装目录",
            tool_path
        )
    })?;
    if !folder.exists() || !folder.is_dir() {
        return Err(format!(
            "[TOOL_DIR_NOT_FOUND] 安装目录不存在: {}",
            folder.display()
        ));
    }
    let canonical = folder
        .canonicalize()
        .map_err(|e| format!("[PATH_RESOLVE_FAILED] Failed to resolve path: {}", e))?;
    let canonical_str = canonical.to_string_lossy().to_string();

    #[cfg(target_os = "windows")]
    {
        std::process::Command::new("explorer")
            .arg(&canonical_str)
            .spawn()
            .map_err(|e| format!("[DIR_OPEN_FAILED] Failed to open directory: {}", e))?;
    }

    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open")
            .arg(&canonical_str)
            .spawn()
            .map_err(|e| format!("[DIR_OPEN_FAILED] Failed to open directory: {}", e))?;
    }

    #[cfg(target_os = "linux")]
    {
        std::process::Command::new("xdg-open")
            .arg(&canonical_str)
            .spawn()
            .map_err(|e| format!("[DIR_OPEN_FAILED] Failed to open directory: {}", e))?;
    }

    Ok(())
}

#[tauri::command]
pub async fn fetch_local_cli_descriptions(
    state: State<'_, AppState>,
    tool_paths: Vec<String>,
) -> Result<Vec<(String, String)>, String> {
    // 先批量筛出真正缺描述的工具，避免为已有描述的条目也起一个任务
    let mut pending: Vec<(String, PathBuf)> = Vec::new();
    for tool_path in &tool_paths {
        match state.db.get_local_cli_tool(tool_path) {
            Ok(Some(row)) if row.description.is_none() => {
                pending.push((tool_path.clone(), PathBuf::from(row.detected_path)));
            }
            _ => continue,
        }
    }

    if pending.is_empty() {
        return Ok(Vec::new());
    }

    // 并发解析描述（每个都会 spawn 一个 `--help` 子进程）。
    // 此前是逐个串行 await，N 个工具最坏要 N×5 秒；前端还为每个工具单独发一次
    // IPC，每轮触发两次 setState 导致整页重渲染。
    let semaphore = Arc::new(tokio::sync::Semaphore::new(
        DESCRIPTION_FETCH_CONCURRENCY.min(pending.len()),
    ));

    let mut tasks = Vec::with_capacity(pending.len());
    for (path, detected_path) in pending {
        let semaphore = Arc::clone(&semaphore);
        tasks.push(tokio::spawn(async move {
            let permit = semaphore.acquire_owned().await.ok()?;
            let desc = tokio::time::timeout(
                DESCRIPTION_FETCH_TIMEOUT,
                tokio::task::spawn_blocking(move || {
                    // Keep the permit inside the blocking job. Dropping the JoinHandle on
                    // timeout does not cancel spawn_blocking, so releasing it in the async
                    // wrapper would let more subprocesses start while this one still runs.
                    let _permit = permit;
                    resolve_description_for_path(&detected_path)
                }),
            )
            .await
            .ok()
            .and_then(|r| r.ok())
            .flatten()?;
            Some((path, desc))
        }));
    }

    let mut results = Vec::new();
    for task in tasks {
        // 单个工具解析失败不应影响其余工具
        if let Ok(Some((path, desc))) = task.await {
            let _ = state.db.set_local_cli_tool_description(&path, &desc);
            results.push((path, desc));
        }
    }

    if !results.is_empty() {
        let desc_map: std::collections::HashMap<&str, &str> = results
            .iter()
            .map(|(p, d)| (p.as_str(), d.as_str()))
            .collect();
        if let Ok(mut guard) = state.cli_scan_cache.write() {
            if let Some(cache) = guard.as_mut() {
                for tool in &mut cache.tools {
                    if let Some(&desc) = desc_map.get(tool.detected_path.as_str()) {
                        tool.description = Some(desc.to_string());
                    }
                }
            }
        }
    }

    Ok(results)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{LocalCliTool, PackageManager};
    use crate::services::database::LocalCliToolRow;
    use std::path::Path;

    fn command_name(path_or_name: &str) -> String {
        Path::new(path_or_name)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(path_or_name)
            .to_string()
    }

    #[test]
    fn successful_update_cache_values_keeps_update_available_when_version_unchanged() {
        let mut tool = LocalCliTool::new("tool", "/usr/bin/tool", PackageManager::Npm);
        tool.current_version = Some("1.0.0".to_string());
        tool.latest_version = Some("1.2.0".to_string());
        tool.update_available = true;
        tool.last_checked = Some("2026-01-01T00:00:00Z".to_string());

        // detect_version returned the same old version: the update command did not advance it.
        let (current, latest, update_available, last_checked) =
            successful_update_cache_values(&tool, Some("1.0.0".to_string()));

        assert_eq!(current.as_deref(), Some("1.0.0"));
        assert_eq!(latest.as_deref(), Some("1.2.0"));
        assert!(update_available);
        assert!(last_checked.is_some());
    }

    #[test]
    fn build_pty_args_for_npm() {
        let mut tool = LocalCliTool::new("mmdc", "/usr/bin/mmdc", PackageManager::Npm);
        tool.package_name = Some("@mermaid-js/mermaid-cli".to_string());
        let (bin, argv) = build_pty_update_args(&tool).unwrap();
        assert_eq!(command_name(&bin), "npm");
        assert_eq!(argv, vec!["install", "-g", "@mermaid-js/mermaid-cli"]);
    }

    #[test]
    fn brew_update_cli_allows_homebrew_auto_update() {
        let cli = build_cli_for_manager("brew".to_string(), &PackageManager::Brew);

        assert_eq!(cli.env_var_for_test("HOMEBREW_NO_AUTO_UPDATE"), None);
        assert_eq!(cli.env_var_for_test("HOMEBREW_NO_EMOJI"), Some("1"));
    }

    #[test]
    fn clearing_cli_scan_cache_removes_stale_update_button_state() {
        let stale_tool = LocalCliTool {
            current_version: Some("7.1.2-21".to_string()),
            latest_version: Some("7.1.2-22".to_string()),
            update_available: true,
            package_name: Some("imagemagick".to_string()),
            ..LocalCliTool::new(
                "imagemagick",
                "/opt/homebrew/opt/imagemagick/bin/animate",
                PackageManager::Brew,
            )
        };
        let cache = std::sync::RwLock::new(Some(crate::commands::CliScanCache {
            tools: vec![stale_tool],
            scanned_at: Instant::now(),
            is_stale_snapshot: false,
        }));

        clear_cli_scan_cache(&cache);

        assert!(cache.read().unwrap().is_none());
    }

    #[test]
    fn local_cli_cache_needs_refresh_when_package_metadata_changes() {
        let row = LocalCliToolRow {
            id: "old-id".to_string(),
            detected_path: "/usr/bin/tool".to_string(),
            manager: "npm".to_string(),
            current_version: Some("1.0.0".to_string()),
            latest_version: Some("1.1.0".to_string()),
            update_available: true,
            last_checked: Some("2026-01-01T00:00:00Z".to_string()),
            update_status: None,
            update_log: None,
            package_name: Some("old-package".to_string()),
            description: Some("Old description".to_string()),
            binary_mtime: None,
            binary_size: None,
        };

        let mut tool = LocalCliTool::new("new-id", "/usr/bin/tool", PackageManager::Pnpm);
        tool.current_version = Some("1.0.0".to_string());
        tool.latest_version = Some("1.1.0".to_string());
        tool.package_name = Some("new-package".to_string());
        tool.description = Some("Old description".to_string());

        assert!(local_cli_cache_needs_refresh(&tool, &row, None, None));

        // 存量 Native CLI 记录缺少 binary_mtime/binary_size 时必须触发回填刷新
        let mut native_tool =
            LocalCliTool::new("claude", "/usr/bin/claude", PackageManager::Native);
        native_tool.current_version = Some("1.0.0".to_string());
        let native_row = LocalCliToolRow {
            id: "claude".to_string(),
            detected_path: "/usr/bin/claude".to_string(),
            manager: "native".to_string(),
            current_version: Some("1.0.0".to_string()),
            latest_version: None,
            update_available: false,
            last_checked: None,
            update_status: None,
            update_log: None,
            package_name: None,
            description: None,
            binary_mtime: None,
            binary_size: None,
        };
        assert!(local_cli_cache_needs_refresh(
            &native_tool,
            &native_row,
            Some(1700000000),
            Some(42_000),
        ));
    }

    #[test]
    fn cached_update_state_ignores_latest_version_when_package_name_changes() {
        let row = LocalCliToolRow {
            id: "wheel".to_string(),
            detected_path: r"C:\Python314\Scripts\wheel.exe".to_string(),
            manager: "pip".to_string(),
            current_version: Some("0.47.0".to_string()),
            latest_version: Some("3.6.3".to_string()),
            update_available: true,
            last_checked: Some("2026-01-01T00:00:00Z".to_string()),
            update_status: None,
            update_log: None,
            package_name: Some("wrong-package".to_string()),
            description: None,
            binary_mtime: None,
            binary_size: None,
        };

        let mut tool = LocalCliTool::new(
            "wheel",
            r"C:\Python314\Scripts\wheel.exe",
            PackageManager::Pip,
        );
        tool.current_version = Some("0.47.0".to_string());
        tool.package_name = Some("wheel".to_string());

        apply_cached_update_state(&mut tool, &row);

        assert_eq!(tool.latest_version, None);
        assert!(!tool.update_available);
        assert_eq!(tool.last_checked, None);
    }

    #[test]
    fn cached_success_state_does_not_reopen_update_prompt_from_stale_latest() {
        let row = LocalCliToolRow {
            id: "wheel".to_string(),
            detected_path: r"C:\Python314\Scripts\wheel.exe".to_string(),
            manager: "pip".to_string(),
            current_version: Some("0.47.0".to_string()),
            latest_version: Some("3.6.3".to_string()),
            update_available: true,
            last_checked: Some("2026-05-15T04:13:21Z".to_string()),
            update_status: Some("success".to_string()),
            update_log: Some("Requirement already satisfied: wheel".to_string()),
            package_name: Some("wheel".to_string()),
            description: None,
            binary_mtime: None,
            binary_size: None,
        };

        let mut tool = LocalCliTool::new(
            "wheel",
            r"C:\Python314\Scripts\wheel.exe",
            PackageManager::Pip,
        );
        tool.current_version = Some("0.47.0".to_string());
        tool.package_name = Some("wheel".to_string());

        apply_cached_update_state(&mut tool, &row);

        assert_eq!(tool.latest_version.as_deref(), Some("0.47.0"));
        assert!(!tool.update_available);
        assert_eq!(tool.last_checked, None);
    }

    #[test]
    fn successful_update_cache_values_clears_update_when_version_detection_fails() {
        let mut tool = LocalCliTool::new("tool", "/usr/bin/tool", PackageManager::Npm);
        tool.current_version = Some("1.0.0".to_string());
        tool.update_available = true;
        tool.last_checked = Some("2026-01-01T00:00:00Z".to_string());

        let (current, latest, update_available, last_checked) =
            successful_update_cache_values(&tool, None);

        assert_eq!(current.as_deref(), Some("1.0.0"));
        assert_eq!(latest.as_deref(), Some("1.0.0"));
        assert!(!update_available);
        assert_ne!(last_checked.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert!(last_checked.is_some());
    }

    #[test]
    fn successful_update_cache_values_uses_known_latest_when_version_detection_fails() {
        let mut tool = LocalCliTool::new("npx", "/opt/homebrew/bin/npx", PackageManager::Npm);
        tool.current_version = Some("10.9.2".to_string());
        tool.latest_version = Some("11.5.1".to_string());
        tool.update_available = true;
        tool.last_checked = Some("2026-01-01T00:00:00Z".to_string());

        let (current, latest, update_available, last_checked) =
            successful_update_cache_values(&tool, None);

        assert_eq!(current.as_deref(), Some("11.5.1"));
        assert_eq!(latest.as_deref(), Some("11.5.1"));
        assert!(!update_available);
        assert_ne!(last_checked.as_deref(), Some("2026-01-01T00:00:00Z"));
        assert!(last_checked.is_some());
    }

    #[test]
    fn successful_update_cache_values_mark_clean_when_new_version_is_detected() {
        let mut tool = LocalCliTool::new("tool", "/usr/bin/tool", PackageManager::Npm);
        tool.current_version = Some("1.0.0".to_string());
        tool.latest_version = Some("1.2.0".to_string());
        tool.update_available = true;
        tool.last_checked = Some("2026-01-01T00:00:00Z".to_string());

        let (current, latest, update_available, last_checked) =
            successful_update_cache_values(&tool, Some("1.2.0".to_string()));

        assert_eq!(current.as_deref(), Some("1.2.0"));
        assert_eq!(latest.as_deref(), Some("1.2.0"));
        assert!(!update_available);
        assert!(last_checked.is_some());
        assert_ne!(last_checked.as_deref(), Some("2026-01-01T00:00:00Z"));
    }

    #[test]
    fn build_pty_args_for_pnpm() {
        let mut tool = LocalCliTool::new(
            "mmdc",
            "/Users/u/Library/pnpm/bin/mmdc",
            PackageManager::Pnpm,
        );
        tool.package_name = Some("@mermaid-js/mermaid-cli".to_string());
        let (bin, argv) = build_pty_update_args(&tool).unwrap();
        assert_eq!(command_name(&bin), "pnpm");
        assert_eq!(argv, vec!["add", "-g", "@mermaid-js/mermaid-cli"]);

        let (bin, argv) = build_pty_uninstall_args(&tool).unwrap();
        assert_eq!(command_name(&bin), "pnpm");
        assert_eq!(argv, vec!["remove", "-g", "@mermaid-js/mermaid-cli"]);
    }

    #[test]
    fn build_pty_args_for_pip() {
        let mut tool = LocalCliTool::new("bdc", "/home/u/.local/bin/bdc", PackageManager::Pip);
        tool.package_name = Some("bruce-doc-converter".to_string());
        let (bin, argv) = build_pty_update_args(&tool).unwrap();
        assert_eq!(command_name(&bin), "python3");
        assert_eq!(
            argv,
            vec!["-m", "pip", "install", "--upgrade", "bruce-doc-converter"]
        );
    }

    #[test]
    fn build_pty_args_for_pip_uses_python_from_same_virtualenv() {
        let dir = tempfile::tempdir().unwrap();
        let env = dir.path().join("venv");
        let bin_dir = env.join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let python = bin_dir.join("python");
        std::fs::write(&python, b"").unwrap();

        let mut tool = LocalCliTool::new(
            "bdc",
            &bin_dir.join("bdc").to_string_lossy(),
            PackageManager::Pip,
        );
        tool.package_name = Some("bruce-doc-converter".to_string());

        let (bin, argv) = build_pty_uninstall_args(&tool).unwrap();
        assert_eq!(bin, python.to_string_lossy());
        assert_eq!(
            argv,
            vec!["-m", "pip", "uninstall", "-y", "bruce-doc-converter"]
        );
    }

    #[test]
    fn build_pty_args_for_pip_uses_python_from_script_shebang() {
        let dir = tempfile::tempdir().unwrap();
        let venv_bin = dir
            .path()
            .join("pipx")
            .join("venvs")
            .join("markitdown")
            .join("bin");
        let user_bin = dir.path().join(".local").join("bin");
        std::fs::create_dir_all(&venv_bin).unwrap();
        std::fs::create_dir_all(&user_bin).unwrap();
        let python = venv_bin.join("python");
        let script_target = venv_bin.join("markitdown");
        let detected_script = user_bin.join("markitdown");
        std::fs::write(&python, b"").unwrap();
        std::fs::write(
            &script_target,
            format!("#!{}\nimport sys\n", python.to_string_lossy()),
        )
        .unwrap();

        #[cfg(unix)]
        std::os::unix::fs::symlink(&script_target, &detected_script).unwrap();
        #[cfg(windows)]
        {
            if let Err(err) = std::os::windows::fs::symlink_file(&script_target, &detected_script) {
                if err.raw_os_error() == Some(1314) {
                    std::fs::write(
                        &detected_script,
                        format!("#!{}\nimport sys\n", python.to_string_lossy()),
                    )
                    .unwrap();
                } else {
                    panic!("failed to create symlink: {err}");
                }
            }
        }

        let mut tool = LocalCliTool::new(
            "markitdown",
            &detected_script.to_string_lossy(),
            PackageManager::Pip,
        );
        tool.package_name = Some("markitdown".to_string());

        let (bin, argv) = build_pty_uninstall_args(&tool).unwrap();

        assert_eq!(bin, python.to_string_lossy());
        assert_eq!(argv, vec!["-m", "pip", "uninstall", "-y", "markitdown"]);
    }

    #[test]
    fn windows_user_python_candidates_map_roaming_scripts_to_local_programs_python() {
        let detected =
            Path::new(r"C:\Users\Bruce\AppData\Roaming\Python\Python314\Scripts\bdc.exe");
        let candidates = windows_user_python_candidates_from_scripts_path(
            detected,
            Some(PathBuf::from(r"C:\Users\Bruce\AppData\Local")),
        );

        assert_eq!(
            candidates
                .iter()
                .map(|path| path.to_string_lossy().replace('\\', "/"))
                .collect::<Vec<_>>(),
            vec!["C:/Users/Bruce/AppData/Local/Programs/Python/Python314/python.exe"]
        );
    }

    #[test]
    fn build_pty_args_prefers_package_manager_next_to_detected_cli() {
        let dir = tempfile::tempdir().unwrap();
        let bin_dir = dir.path().join("bin");
        std::fs::create_dir_all(&bin_dir).unwrap();
        let npm = bin_dir.join(if cfg!(windows) { "npm.cmd" } else { "npm" });
        std::fs::write(&npm, b"").unwrap();

        let mut tool = LocalCliTool::new(
            "mmdc",
            &bin_dir.join("mmdc").to_string_lossy(),
            PackageManager::Npm,
        );
        tool.package_name = Some("@mermaid-js/mermaid-cli".to_string());

        let (bin, argv) = build_pty_update_args(&tool).unwrap();
        assert_eq!(bin, npm.to_string_lossy());
        assert_eq!(argv, vec!["install", "-g", "@mermaid-js/mermaid-cli"]);
    }

    #[test]
    fn build_pty_args_do_not_generate_sudo_commands() {
        let managers = [
            PackageManager::Npm,
            PackageManager::Pnpm,
            PackageManager::Pip,
            PackageManager::Brew,
            PackageManager::Scoop,
            PackageManager::Choco,
        ];

        for manager in managers {
            let mut tool = LocalCliTool::new("tool", "/usr/local/bin/tool", manager);
            tool.package_name = Some("tool".to_string());
            let (update_bin, update_args) = build_pty_update_args(&tool).unwrap();
            let (uninstall_bin, uninstall_args) = build_pty_uninstall_args(&tool).unwrap();
            assert_ne!(update_bin, "sudo");
            assert_ne!(uninstall_bin, "sudo");
            assert!(!update_args.iter().any(|arg| arg == "sudo"));
            assert!(!uninstall_args.iter().any(|arg| arg == "sudo"));
        }
    }

    #[test]
    fn build_pty_uninstall_args_for_supported_managers() {
        let cases = [
            (
                PackageManager::Npm,
                "npm",
                vec!["uninstall", "-g", "@mermaid-js/mermaid-cli"],
            ),
            (
                PackageManager::Pnpm,
                "pnpm",
                vec!["remove", "-g", "@mermaid-js/mermaid-cli"],
            ),
            (
                PackageManager::Pip,
                "python3",
                vec!["-m", "pip", "uninstall", "-y", "bruce-doc-converter"],
            ),
            (
                PackageManager::Brew,
                "brew",
                vec!["uninstall", "agent-skills-guard"],
            ),
            (
                PackageManager::Scoop,
                "scoop",
                vec!["uninstall", "agent-skills-guard"],
            ),
            (
                PackageManager::Choco,
                "choco",
                vec!["uninstall", "agent-skills-guard", "-y"],
            ),
        ];

        for (manager, expected_bin, expected_args) in cases {
            let mut tool = LocalCliTool::new("tool", "/usr/bin/tool", manager.clone());
            tool.package_name = Some(expected_args.last().unwrap().to_string());
            if matches!(manager, PackageManager::Npm) {
                tool.package_name = Some("@mermaid-js/mermaid-cli".to_string());
            }
            if matches!(manager, PackageManager::Pnpm) {
                tool.package_name = Some("@mermaid-js/mermaid-cli".to_string());
            }
            if matches!(manager, PackageManager::Pip) {
                tool.package_name = Some("bruce-doc-converter".to_string());
            }
            if matches!(manager, PackageManager::Choco) {
                tool.package_name = Some("agent-skills-guard".to_string());
            }

            let (bin, argv) = build_pty_uninstall_args(&tool).unwrap();
            assert_eq!(command_name(&bin), expected_bin);
            assert_eq!(argv, expected_args);
        }
    }

    #[test]
    fn build_pty_args_returns_none_without_package_name() {
        let tool = LocalCliTool::new("mmdc", "/usr/bin/mmdc", PackageManager::Npm);
        assert!(build_pty_update_args(&tool).is_none());
    }

    #[test]
    fn build_pty_args_returns_none_for_unknown() {
        let mut tool = LocalCliTool::new("git", "/usr/bin/git", PackageManager::Unknown);
        tool.package_name = Some("git".to_string());
        assert!(build_pty_update_args(&tool).is_none());
    }

    #[test]
    fn sanitizes_npm_pty_log() {
        let raw = "\u{1b}[?9001h\u{1b}[?1004h\u{1b}[?25l\u{1b}[2J\u{1b}[m\u{1b}[H\u{1b}]0;npm\u{7}\u{1b}[?25h\u{1b}[1mnpm\u{1b}[22m \u{1b}[33mwarn \u{1b}[94mUnknown env config \"_jsr-registry\". This will stop working in the next major version of npm.\r\n\u{1b}]0;npm install @openai/codex\u{7}\u{1b}[m⠙\u{1b}[K\r⠹\u{1b}[K\r\u{1b}[Kadded 1 package in 2s\r\n";

        let log = sanitize_terminal_log(raw);

        assert!(!log.contains('\u{1b}'));
        assert!(!log.contains("]0;"));
        assert!(!log.contains('⠙'));
        assert!(log.contains(
            "npm warn Unknown env config \"_jsr-registry\". This will stop working in the next major version of npm."
        ));
        assert!(log.contains("added 1 package in 2s"));
    }

    #[test]
    fn sanitizes_carriage_return_progress_without_dropping_crlf_lines() {
        let raw = "first line\r\nInstalling 1%\rInstalling 100%\r\nDone\r\n";

        assert_eq!(
            sanitize_terminal_log(raw),
            "first line\nInstalling 100%\nDone"
        );
    }

    #[test]
    fn removes_block_character_banner_lines() {
        let raw = "opencode\r\n█▀▀█ █▀▀█ █▀▀█ █▀▀▄ █▀▀▀ █▀▀█ █▀▀█ █▀▀█\r\nopencode installed\r\n";

        let log = sanitize_terminal_log(raw);

        assert_eq!(log, "opencode\nopencode installed");
    }

    #[test]
    fn native_self_updaters_are_never_uninstalled_as_packages() {
        let mut grok = LocalCliTool::new(
            "grok",
            r"C:\Users\test\.grok\bin\grok.exe",
            PackageManager::Native,
        );
        grok.package_name = Some("grok".to_string());

        let (bin, args) = build_pty_update_args(&grok).unwrap();
        assert_eq!(bin, grok.detected_path);
        assert_eq!(args, vec!["update"]);
        assert!(build_pty_uninstall_args(&grok).is_none());
    }

    #[test]
    fn nonzero_update_is_only_success_when_version_reaches_latest() {
        assert!(update_command_succeeded(
            false,
            Some("1.0.0"),
            Some("1.2.0"),
            Some("1.2.0")
        ));
        assert!(!update_command_succeeded(
            false,
            Some("1.0.0"),
            Some("1.2.0"),
            Some("1.0.0")
        ));
        assert!(!update_command_succeeded(
            false,
            Some("1.0.0"),
            Some("1.2.0"),
            None
        ));
    }
}
