use crate::models::{detect_manager_from_path, LocalCliTool, PackageManager};
use regex::Regex;
use serde::Deserialize;
use std::{
    collections::{HashMap, HashSet},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::LazyLock,
    time::Duration,
};

static PNPM_SHIM_PACKAGE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"node_modules[/\\](@[^/\\]+[/\\][^/\\]+|[^/\\]+)[/\\]"#)
        .expect("pnpm shim package regex should compile")
});

pub fn tool_id_from_path(path: &Path) -> String {
    let stem = path
        .file_stem()
        .unwrap_or_else(|| path.file_name().unwrap_or_default());
    stem.to_string_lossy().to_lowercase()
}

pub fn is_executable(path: &Path) -> bool {
    if !path.is_file() {
        return false;
    }

    #[cfg(windows)]
    {
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .unwrap_or("")
            .to_lowercase();
        matches!(ext.as_str(), "exe" | "cmd")
    }

    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        path.metadata()
            .map(|m| m.permissions().mode() & 0o111 != 0)
            .unwrap_or(false)
    }
}

pub fn is_supported_cli_path(path: &Path) -> bool {
    detect_manager_from_path(path) != PackageManager::Unknown
}

pub fn scan_dir_for_executables(dir: &Path) -> Vec<PathBuf> {
    if !dir.is_dir() {
        return vec![];
    }
    std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| is_executable(p))
        .collect()
}

pub fn scan_path_for_executables() -> Vec<PathBuf> {
    let mut path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    path_dirs.extend(common_cli_search_dirs(dirs::home_dir()));

    let bins = scan_path_dirs_for_supported_executables(path_dirs);
    let brew_installed_on_request = brew_installed_on_request_formulae();
    filter_brew_executables_to_installed_on_request(bins, brew_installed_on_request.as_ref())
}

fn common_cli_search_dirs(home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut dirs = vec![
        PathBuf::from("/opt/homebrew/bin"),
        PathBuf::from("/usr/local/bin"),
    ];
    if let Some(home) = home {
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join("AppData").join("Local").join("pnpm"));
        dirs.push(home.join("AppData").join("Local").join("pnpm").join("bin"));
        dirs.push(home.join("AppData").join("Roaming").join("pnpm"));
        dirs.push(home.join("Library").join("pnpm").join("bin"));
        dirs.push(home.join(".local").join("share").join("pnpm").join("bin"));
        dirs.push(home.join(".pnpm-global").join("bin"));
    }
    dirs
}

pub fn scan_path_dirs_for_supported_executables(path_dirs: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut candidates = Vec::new();

    for dir in path_dirs {
        for bin in scan_dir_for_executables(&dir) {
            if !is_supported_cli_path(&bin) {
                continue;
            }
            candidates.push(bin);
        }
    }

    dedupe_supported_executables(candidates)
}

fn dedupe_supported_executables(paths: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut result = Vec::new();
    let mut seen_keys = std::collections::HashSet::new();

    let mut paths = paths;
    paths.sort_by_key(|path| executable_preference_rank(path));

    for path in paths {
        let key = executable_dedupe_key(&path);
        if seen_keys.insert(key) {
            result.push(path);
        }
    }

    result
}

fn brew_installed_on_request_formulae() -> Option<HashSet<String>> {
    let brew = find_brew_command()?;
    brew_installed_on_request_formulae_with(|args| brew_stdout(&brew, args))
}

fn brew_installed_on_request_formulae_with<F>(mut run: F) -> Option<HashSet<String>>
where
    F: FnMut(&[&str]) -> Option<String>,
{
    run(&["list", "--formula", "--installed-on-request"])
        .and_then(|stdout| parse_brew_list_output(&stdout))
        .or_else(|| run(&["leaves"]).and_then(|stdout| parse_brew_list_output(&stdout)))
}

fn find_brew_command() -> Option<PathBuf> {
    which::which("brew").ok().or_else(|| {
        ["/opt/homebrew/bin/brew", "/usr/local/bin/brew"]
            .into_iter()
            .map(PathBuf::from)
            .find(|path| path.is_file())
    })
}

fn brew_stdout(brew: &Path, args: &[&str]) -> Option<String> {
    let mut command = Command::new(brew);
    command
        .env("HOMEBREW_NO_AUTO_UPDATE", "1")
        .env("HOMEBREW_NO_INSTALL_CLEANUP", "1")
        .env("HOMEBREW_NO_ANALYTICS", "1")
        .args(args);
    let output = command_output_timeout(command, SUBPROCESS_TIMEOUT).ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn parse_brew_list_output(stdout: &str) -> Option<HashSet<String>> {
    Some(
        stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .map(ToOwned::to_owned)
            .collect(),
    )
}

fn parse_brew_formula_executable_paths(stdout: &str) -> Vec<PathBuf> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(PathBuf::from)
        .filter(|path| is_executable(path) && is_likely_cli_binary(path))
        .collect()
}

fn is_likely_cli_binary(path: &Path) -> bool {
    let normalized = path.to_string_lossy().replace('\\', "/");
    normalized.contains("/bin/")
        || normalized.contains("/sbin/")
        || normalized.contains("/libexec/bin/")
        || normalized.contains("/libexec/gnubin/")
}

fn brew_executable_paths_for_formula_with<F>(
    formula: &str,
    run: &mut F,
    linked_names: Option<&HashSet<String>>,
) -> Vec<PathBuf>
where
    F: FnMut(&[&str]) -> Option<String>,
{
    let mut paths = Vec::new();
    if let Some(prefix) = run(&["--prefix", formula]) {
        let prefix = PathBuf::from(prefix.trim());
        for subdir in &["bin", "sbin", "libexec/bin", "libexec/gnubin"] {
            paths.extend(scan_dir_for_executables(&prefix.join(subdir)));
        }
    }

    if paths.is_empty() {
        let list_args = ["list", "--formula", formula];
        paths = run(&list_args)
            .map(|stdout| parse_brew_formula_executable_paths(&stdout))
            .unwrap_or_default();
    }

    dedupe_paths(&mut paths);

    // Only include binaries that Homebrew actually links into <prefix>/bin/.
    // This filters out internal test/development scripts (e.g. ffmpeg's 40+ test tools,
    // imagemagick's *-config helpers, pipx's bundled python wrappers).
    if let Some(allowed) = linked_names {
        paths.retain(|p| {
            p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|name| allowed.contains(name))
        });
    }

    paths.sort();
    paths
}

fn brew_tools_from_formulae_with<F>(formulae: &HashSet<String>, mut run: F) -> Vec<LocalCliTool>
where
    F: FnMut(&[&str]) -> Option<String>,
{
    let brew_prefix = run(&["--prefix"]).map(|stdout| PathBuf::from(stdout.trim()));
    let linked_binaries = brew_prefix
        .as_ref()
        .map(|prefix| brew_linked_binary_names(prefix))
        .unwrap_or_default();

    // 批量获取所有版本（一次子进程代替 N 次）
    let all_versions = run(&["list", "--versions"])
        .map(|stdout| parse_brew_list_all_versions_output(&stdout))
        .unwrap_or_default();

    // 批量获取所有描述（一次子进程代替 N 次）
    let formula_refs: Vec<&str> = formulae.iter().map(|s| s.as_str()).collect();
    let mut desc_args = vec!["desc", "--formula"];
    desc_args.extend(formula_refs.iter().copied());
    let all_descriptions = run(&desc_args)
        .map(|stdout| parse_brew_desc_all_output(&stdout))
        .unwrap_or_default();

    let mut formulae_sorted = formulae.iter().cloned().collect::<Vec<_>>();
    formulae_sorted.sort();

    let mut tools = Vec::new();
    for formula in formulae_sorted {
        let version = all_versions.get(&formula).cloned();
        let description = all_descriptions.get(&formula).cloned();

        let linked_names = linked_binaries.get(&formula);

        let mut seen_ids: HashSet<String> = HashSet::new();
        let mut formula_tools: Vec<LocalCliTool> = Vec::new();
        for path in brew_executable_paths_for_formula_with(&formula, &mut run, linked_names) {
            let id = tool_id_from_path(&path);
            if !seen_ids.insert(id.clone()) {
                continue;
            }
            let mut tool = LocalCliTool::new(&id, &path.to_string_lossy(), PackageManager::Brew);
            tool.package_name = Some(formula.clone());
            tool.current_version = version.clone();
            tool.description = description.clone();
            formula_tools.push(tool);
        }

        if formula_tools.is_empty() {
            continue;
        }

        if formula_tools.len() == 1 {
            tools.push(formula_tools.pop().unwrap());
        } else {
            tools.push(merge_package_tools(formula_tools, &PackageManager::Brew));
        }
    }

    tools.sort_by(|a, b| a.id.cmp(&b.id));
    tools
}

/// Merge multiple tools from the same package into a single entry.
/// Uses the package name as the display id and collects all binary names
/// into `bundled_tool_ids`. The detected_path points to the best representative
/// binary (one matching the package name, or the first one found).
fn merge_package_tools(mut tools: Vec<LocalCliTool>, manager: &PackageManager) -> LocalCliTool {
    let pkg_name = tools[0]
        .package_name
        .clone()
        .unwrap_or_else(|| tools[0].id.clone());
    let pkg_base = pkg_name
        .rsplit('/')
        .next()
        .unwrap_or(&pkg_name)
        .to_lowercase();

    tools.sort_by(|a, b| a.id.cmp(&b.id));
    let best_idx = tools
        .iter()
        .position(|t| t.id == pkg_base)
        .or_else(|| tools.iter().position(|t| t.id.starts_with(&pkg_base)))
        .unwrap_or(0);

    let mut bundled: Vec<String> = tools.iter().map(|t| t.id.clone()).collect();
    let representative = tools.swap_remove(best_idx);
    if let Some(pos) = bundled.iter().position(|id| id == &representative.id) {
        bundled.remove(pos);
    }

    let mut merged = LocalCliTool::new(&pkg_name, &representative.detected_path, manager.clone());
    merged.package_name = Some(pkg_name);
    merged.current_version = representative.current_version;
    merged.description = representative.description;
    merged.bundled_tool_ids = bundled;
    merged
}

fn filter_brew_executables_to_installed_on_request(
    paths: Vec<PathBuf>,
    installed_on_request: Option<&HashSet<String>>,
) -> Vec<PathBuf> {
    let Some(installed_on_request) = installed_on_request else {
        return paths;
    };

    paths
        .into_iter()
        .filter(|path| {
            if detect_manager_from_path(path) != PackageManager::Brew {
                return true;
            }

            brew_formula_name_from_path(path)
                .is_some_and(|formula| installed_on_request.contains(&formula))
        })
        .collect()
}

fn brew_formula_name_from_path(path: &Path) -> Option<String> {
    std::fs::canonicalize(path)
        .ok()
        .and_then(|p| brew_formula_name_from_cellar_path(&p))
        .or_else(|| brew_formula_name_from_cellar_path(path))
}

fn brew_formula_name_from_cellar_path(path: &Path) -> Option<String> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    normalized
        .split_once("/Cellar/")
        .and_then(|(_, rest)| rest.split('/').next())
        .filter(|name| !name.is_empty())
        .map(ToOwned::to_owned)
}

fn brew_linked_binary_names(brew_prefix: &Path) -> HashMap<String, HashSet<String>> {
    let bin_dir = brew_prefix.join("bin");
    let Ok(entries) = std::fs::read_dir(&bin_dir) else {
        return HashMap::new();
    };
    let mut result: HashMap<String, HashSet<String>> = HashMap::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_symlink() {
            continue;
        }
        let Ok(real) = std::fs::canonicalize(&path) else {
            continue;
        };
        let Some(formula) = brew_formula_name_from_cellar_path(&real) else {
            continue;
        };
        if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            result.entry(formula).or_default().insert(name.to_string());
        }
    }
    result
}

fn executable_dedupe_key(path: &Path) -> String {
    let id = tool_id_from_path(path);
    if detect_manager_from_path(path) == PackageManager::Pip && is_pip_launcher_id(&id) {
        let parent = path
            .parent()
            .map(|p| {
                let s = p.to_string_lossy().replace('\\', "/");
                if cfg!(any(target_os = "windows", target_os = "macos")) {
                    s.to_lowercase()
                } else {
                    s
                }
            })
            .unwrap_or_default();
        return format!("pip:{}", parent);
    }

    id
}

fn executable_preference_rank(path: &Path) -> u8 {
    let id = tool_id_from_path(path);
    if detect_manager_from_path(path) != PackageManager::Pip || !is_pip_launcher_id(&id) {
        return 10;
    }

    if id == "pip" {
        0
    } else if id == "pip3" {
        1
    } else {
        2
    }
}

fn is_pip_launcher_id(id: &str) -> bool {
    id == "pip"
        || id == "pip3"
        || id
            .strip_prefix("pip3.")
            .is_some_and(|suffix| !suffix.is_empty() && suffix.chars().all(|c| c.is_ascii_digit()))
}

#[derive(Debug, Deserialize)]
struct PackageListEntry {
    version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct NpmListOutput {
    dependencies: Option<HashMap<String, PackageListEntry>>,
}

#[derive(Debug, Deserialize)]
struct PnpmListRoot {
    dependencies: Option<HashMap<String, PackageListEntry>>,
}

#[derive(Debug, Deserialize)]
struct NodePackageJson {
    name: Option<String>,
    version: Option<String>,
    description: Option<String>,
    bin: Option<NodeBinField>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
#[allow(dead_code)]
enum NodeBinField {
    String(String),
    Object(HashMap<String, serde_json::Value>),
}

#[derive(Debug, Default)]
struct PipShowOutput {
    summary: Option<String>,
    location: Option<PathBuf>,
    files: Vec<String>,
}

const SUBPROCESS_TIMEOUT: Duration = Duration::from_secs(15);

fn run_command_stdout_timeout(command: &str, args: &[&str], timeout: Duration) -> Option<String> {
    let output = spawn_command_timeout(command, args, timeout).ok()?;
    if !output.status.success() {
        return None;
    }
    String::from_utf8(output.stdout).ok()
}

fn run_command_stdout(command: &str, args: &[&str]) -> Option<String> {
    run_command_stdout_timeout(command, args, SUBPROCESS_TIMEOUT)
}

fn resolve_command_path(command: &str) -> Option<PathBuf> {
    // Try which first — respects PATH and PATHEXT on Windows.
    if let Ok(path) = which::which(command) {
        return Some(path);
    }
    // Fallback: search known install directories for GUI apps that don't inherit shell PATH
    // (e.g. macOS apps launched from Finder, Windows apps launched outside a terminal).
    let names: Vec<String> = if cfg!(windows) {
        vec![
            format!("{}.cmd", command),
            format!("{}.exe", command),
            command.to_string(),
        ]
    } else {
        vec![command.to_string()]
    };
    for dir in common_cli_search_dirs(dirs::home_dir()) {
        for name in &names {
            let path = dir.join(name);
            if path.is_file() {
                return Some(path);
            }
        }
    }
    None
}

fn spawn_command_timeout(
    command: &str,
    args: &[&str],
    timeout: Duration,
) -> std::io::Result<Output> {
    let program = resolve_command_path(command).unwrap_or_else(|| PathBuf::from(command));
    super::process::run_command_timeout_sync(
        &program,
        args,
        &[],
        timeout,
        super::process::DEFAULT_MAX_OUTPUT_BYTES,
    )
}

fn command_output_timeout(command: Command, timeout: Duration) -> std::io::Result<Output> {
    super::process::run_std_command_timeout(
        command,
        timeout,
        super::process::DEFAULT_MAX_OUTPUT_BYTES,
    )
}

fn command_global_node_modules(command: &str) -> Option<PathBuf> {
    run_command_stdout(command, &["root", "-g"]).map(|stdout| PathBuf::from(stdout.trim()))
}

fn command_global_bin_dir(command: &str) -> Option<PathBuf> {
    run_command_stdout(command, &["bin", "-g"])
        .map(|stdout| stdout.trim().to_string())
        .filter(|stdout| !stdout.is_empty() && stdout != "undefined")
        .map(PathBuf::from)
}

fn npm_global_bin_dir_for_packages(
    node_modules_root: &Path,
    dependencies: &HashMap<String, PackageListEntry>,
) -> Option<PathBuf> {
    command_global_bin_dir("npm")
        .or_else(|| {
            run_command_stdout("npm", &["prefix", "-g"])
                .map(|stdout| stdout.trim().to_string())
                .filter(|stdout| !stdout.is_empty() && stdout != "undefined")
                .map(|prefix| {
                    let expected_bins = expected_node_bin_names(node_modules_root, dependencies);
                    npm_bin_dir_from_prefix(&PathBuf::from(prefix), &expected_bins)
                })
        })
        .or_else(|| npm_bin_dir_from_node_modules_root(node_modules_root))
}

fn npm_bin_dir_from_prefix(prefix: &Path, expected_bins: &[String]) -> PathBuf {
    let bin_dir = prefix.join("bin");

    if contains_expected_shim(&bin_dir, expected_bins) {
        return bin_dir;
    }
    if contains_expected_shim(prefix, expected_bins) {
        return prefix.to_path_buf();
    }
    if bin_dir.is_dir() {
        return bin_dir;
    }

    prefix.to_path_buf()
}

fn npm_bin_dir_from_node_modules_root(node_modules_root: &Path) -> Option<PathBuf> {
    let parent = node_modules_root.parent()?;
    if parent
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("lib"))
    {
        return parent.parent().map(|prefix| prefix.join("bin"));
    }
    Some(parent.to_path_buf())
}

fn pnpm_global_bin_dir_for_packages(
    node_modules_root: &Path,
    dependencies: &HashMap<String, PackageListEntry>,
) -> Option<PathBuf> {
    command_global_bin_dir("pnpm")
        .or_else(|| {
            run_command_stdout("pnpm", &["config", "get", "global-bin-dir"])
                .map(|stdout| stdout.trim().to_string())
                .filter(|stdout| !stdout.is_empty() && stdout != "undefined")
                .map(PathBuf::from)
        })
        .or_else(|| {
            let expected_bins = expected_node_bin_names(node_modules_root, dependencies);
            pnpm_bin_dir_from_node_modules_root(node_modules_root, &expected_bins)
        })
}

fn pnpm_bin_dir_from_node_modules_root(
    node_modules_root: &Path,
    expected_bins: &[String],
) -> Option<PathBuf> {
    let global_version_dir = node_modules_root.parent()?;
    let global_dir = global_version_dir.parent()?;
    if !global_dir
        .file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.eq_ignore_ascii_case("global"))
    {
        return node_modules_root.parent().map(Path::to_path_buf);
    }

    let pnpm_home = global_dir.parent()?;
    let bin_dir = pnpm_home.join("bin");

    if contains_expected_shim(&bin_dir, expected_bins) {
        return Some(bin_dir);
    }
    if contains_expected_shim(pnpm_home, expected_bins) {
        return Some(pnpm_home.to_path_buf());
    }

    if bin_dir.is_dir() {
        return Some(bin_dir);
    }

    Some(pnpm_home.to_path_buf())
}

fn expected_node_bin_names(
    node_modules_root: &Path,
    dependencies: &HashMap<String, PackageListEntry>,
) -> Vec<String> {
    let mut names = Vec::new();
    for listed_name in dependencies.keys() {
        let Some(package_json) = read_node_package_json(node_modules_root, listed_name) else {
            continue;
        };
        let Some(bin_field) = package_json.bin.as_ref() else {
            continue;
        };
        let package_name = package_json.name.as_deref().unwrap_or(listed_name);
        names.extend(node_package_bin_names(package_name, bin_field));
    }
    names
}

fn contains_expected_shim(bin_dir: &Path, expected_bins: &[String]) -> bool {
    bin_dir.is_dir()
        && expected_bins
            .iter()
            .any(|bin| shim_path(bin_dir, bin).is_file())
}

fn shim_path(bin_dir: &Path, binary_name: &str) -> PathBuf {
    // npm/pnpm create .cmd shims on Windows; .ps1 variants exist but are not on PATH by default.
    #[cfg(windows)]
    {
        bin_dir.join(format!("{}.cmd", binary_name))
    }

    #[cfg(not(windows))]
    {
        bin_dir.join(binary_name)
    }
}

fn node_package_json_path(node_modules_root: &Path, package_name: &str) -> PathBuf {
    package_name
        .split('/')
        .fold(node_modules_root.to_path_buf(), |acc, part| acc.join(part))
        .join("package.json")
}

fn node_package_bin_names(package_name: &str, bin: &NodeBinField) -> Vec<String> {
    match bin {
        NodeBinField::String(_) => package_name
            .rsplit('/')
            .next()
            .filter(|name| !name.is_empty())
            .map(|name| vec![name.to_string()])
            .unwrap_or_default(),
        NodeBinField::Object(entries) => entries.keys().cloned().collect(),
    }
}

fn read_node_package_json(node_modules_root: &Path, package_name: &str) -> Option<NodePackageJson> {
    let path = node_package_json_path(node_modules_root, package_name);
    let content = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&content).ok()
}

fn node_tools_from_dependencies(
    node_modules_root: &Path,
    bin_dir: &Path,
    dependencies: HashMap<String, PackageListEntry>,
    manager: PackageManager,
) -> Vec<LocalCliTool> {
    let mut tools = Vec::new();

    for (listed_name, listed_entry) in dependencies {
        let Some(package_json) = read_node_package_json(node_modules_root, &listed_name) else {
            continue;
        };
        let Some(bin_field) = package_json.bin.as_ref() else {
            continue;
        };

        let package_name = package_json.name.as_deref().unwrap_or(&listed_name);
        let version = package_json.version.or(listed_entry.version);
        let description = package_json.description;
        let mut package_tools = Vec::new();

        for bin_name in node_package_bin_names(package_name, bin_field) {
            let detected_path = shim_path(bin_dir, &bin_name);
            let mut tool = LocalCliTool::new(
                &tool_id_from_path(&detected_path),
                &detected_path.to_string_lossy(),
                manager.clone(),
            );
            tool.current_version = version.clone();
            tool.package_name = Some(package_name.to_string());
            tool.description = description.clone();
            package_tools.push(tool);
        }

        match package_tools.len() {
            0 => {}
            1 => tools.push(package_tools.remove(0)),
            _ => tools.push(merge_package_tools(package_tools, &manager)),
        }
    }

    tools.sort_by(|a, b| a.id.cmp(&b.id));
    tools
}

#[cfg(test)]
fn npm_tools_from_list_output(
    node_modules_root: &Path,
    bin_dir: &Path,
    output: &str,
) -> Vec<LocalCliTool> {
    let Ok(parsed) = serde_json::from_str::<NpmListOutput>(output) else {
        return vec![];
    };
    let Some(dependencies) = parsed.dependencies else {
        return vec![];
    };

    node_tools_from_dependencies(
        node_modules_root,
        bin_dir,
        dependencies,
        PackageManager::Npm,
    )
}

fn npm_tools_from_list_output_with_bin_fallback(
    node_modules_root: &Path,
    output: &str,
) -> Vec<LocalCliTool> {
    let Ok(parsed) = serde_json::from_str::<NpmListOutput>(output) else {
        return vec![];
    };
    let Some(dependencies) = parsed.dependencies else {
        return vec![];
    };
    let Some(bin_dir) = npm_global_bin_dir_for_packages(node_modules_root, &dependencies) else {
        return vec![];
    };

    node_tools_from_dependencies(
        node_modules_root,
        &bin_dir,
        dependencies,
        PackageManager::Npm,
    )
}

#[cfg(test)]
fn pnpm_tools_from_list_output(
    node_modules_root: &Path,
    bin_dir: &Path,
    output: &str,
) -> Vec<LocalCliTool> {
    let Ok(parsed) = serde_json::from_str::<Vec<PnpmListRoot>>(output) else {
        return vec![];
    };
    let Some(dependencies) = parsed.into_iter().next().and_then(|root| root.dependencies) else {
        return vec![];
    };

    node_tools_from_dependencies(
        node_modules_root,
        bin_dir,
        dependencies,
        PackageManager::Pnpm,
    )
}

fn pnpm_tools_from_list_output_with_bin_fallback(
    node_modules_root: &Path,
    output: &str,
) -> Vec<LocalCliTool> {
    let Ok(parsed) = serde_json::from_str::<Vec<PnpmListRoot>>(output) else {
        return vec![];
    };
    let Some(dependencies) = parsed.into_iter().next().and_then(|root| root.dependencies) else {
        return vec![];
    };
    let Some(bin_dir) = pnpm_global_bin_dir_for_packages(node_modules_root, &dependencies) else {
        return vec![];
    };

    node_tools_from_dependencies(
        node_modules_root,
        &bin_dir,
        dependencies,
        PackageManager::Pnpm,
    )
}

fn parse_pip_show_output(output: &str) -> PipShowOutput {
    let mut parsed = PipShowOutput::default();
    let mut in_files = false;

    for line in output.lines() {
        if in_files {
            if line.starts_with(' ') || line.starts_with('\t') {
                let file = line.trim();
                if !file.is_empty() {
                    parsed.files.push(file.to_string());
                }
                continue;
            }
            in_files = false;
        }

        if line == "Files:" {
            in_files = true;
            continue;
        }

        if let Some(summary) = line.strip_prefix("Summary:") {
            let summary = summary.trim();
            if !summary.is_empty() {
                parsed.summary = Some(summary.to_string());
            }
        } else if let Some(location) = line.strip_prefix("Location:") {
            let location = location.trim();
            if !location.is_empty() {
                parsed.location = Some(PathBuf::from(location));
            }
        }
    }

    parsed
}

fn pip_script_roots_from_location(location: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let normalized = location.to_string_lossy().replace('\\', "/").to_lowercase();

    if normalized.ends_with("/site-packages") {
        if let Some(parent) = location.parent() {
            roots.push(parent.join("Scripts"));
            roots.push(parent.join("bin"));

            if parent
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| {
                    name.eq_ignore_ascii_case("Lib") || name.eq_ignore_ascii_case("lib")
                })
            {
                if let Some(env_root) = parent.parent() {
                    roots.push(env_root.join("Scripts"));
                    roots.push(env_root.join("bin"));
                }
            } else if parent
                .file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.to_lowercase().starts_with("python"))
            {
                if let Some(lib_root) = parent.parent() {
                    if lib_root
                        .file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.eq_ignore_ascii_case("lib"))
                    {
                        if let Some(env_root) = lib_root.parent() {
                            roots.push(env_root.join("bin"));
                            roots.push(env_root.join("Scripts"));
                        }
                    }
                }
            }
        }
    }

    roots
}

fn common_pip_script_roots(home: Option<PathBuf>) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    if let Some(home) = home {
        roots.push(home.join(".local").join("bin"));
    }

    if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
        let python = appdata.join("Python");
        if let Ok(entries) = std::fs::read_dir(python) {
            for entry in entries.flatten() {
                roots.push(entry.path().join("Scripts"));
            }
        }
    }

    roots
}

pub fn parse_version(output: &str) -> Option<String> {
    // Optional "v" prefix then semver triple — use a capture group to exclude the "v"
    let re = Regex::new(r"v?(\d+\.\d+\.\d+)").ok()?;
    re.captures(output)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().to_string())
}

pub fn detect_version(path: &Path) -> Option<String> {
    detect_version_for_manager(path, &detect_manager_from_path(path))
}

pub fn detect_version_for_manager(path: &Path, manager: &PackageManager) -> Option<String> {
    match manager {
        PackageManager::Npm => detect_npm_version(path),
        PackageManager::Pnpm => detect_pnpm_version(path),
        PackageManager::Pip => detect_pip_version(path),
        PackageManager::Brew => detect_brew_version(path),
        PackageManager::Scoop => detect_scoop_version(path),
        PackageManager::Choco => detect_choco_version(path),
        PackageManager::Native => {
            let output = spawn_command_timeout(
                &path.to_string_lossy(),
                &["--version"],
                Duration::from_secs(5),
            )
            .ok()?;
            let text = format!(
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            parse_version(&text)
        }
        PackageManager::Unknown => None,
    }
}

pub fn binary_file_stat(path: &Path) -> Option<(i64, i64)> {
    let meta = std::fs::metadata(path).ok()?;
    let mtime = meta
        .modified()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs() as i64;
    Some((mtime, meta.len() as i64))
}

pub fn discover_local_cli_tools() -> Vec<LocalCliTool> {
    discover_local_cli_tools_with_cached_versions(&HashMap::new())
}

pub type CachedNativeVersions = HashMap<String, (Option<i64>, Option<i64>, Option<String>)>;

/// 并发直读各包管理器元数据，并复用未变更 native 二进制的版本缓存。
pub fn discover_local_cli_tools_with_cached_versions(
    cached_versions: &CachedNativeVersions,
) -> Vec<LocalCliTool> {
    let (npm, pnpm, pip, brew, scoop_choco) = std::thread::scope(|s| {
        let h_npm = s.spawn(discover_npm_tools);
        let h_pnpm = s.spawn(discover_pnpm_tools);
        let h_pip = s.spawn(discover_pip_tools);
        let h_brew = s.spawn(discover_brew_tools);
        let h_sc = s.spawn(discover_scoop_choco_tools);
        (
            h_npm.join().unwrap_or_default(),
            h_pnpm.join().unwrap_or_default(),
            h_pip.join().unwrap_or_default(),
            h_brew.join().unwrap_or_default(),
            h_sc.join().unwrap_or_default(),
        )
    });

    let mut tools =
        Vec::with_capacity(npm.len() + pnpm.len() + pip.len() + brew.len() + scoop_choco.len() + 8);
    tools.extend(npm);
    tools.extend(pnpm);
    tools.extend(pip);
    tools.extend(brew);
    tools.extend(scoop_choco);
    let native_tools = discover_known_native_cli_tools(&tools, cached_versions);
    tools.extend(native_tools);
    tools.sort_by(|a, b| a.id.cmp(&b.id));
    tools
}

struct KnownNativeCli {
    id: &'static str,
    description: &'static str,
    relative_paths: &'static [&'static str],
}

const KNOWN_NATIVE_CLIS: &[KnownNativeCli] = &[
    KnownNativeCli {
        id: "grok",
        description: "Grok CLI",
        relative_paths: &[".grok/bin/grok.exe", ".grok/bin/grok"],
    },
    KnownNativeCli {
        id: "claude",
        description: "Claude Code",
        relative_paths: &[".local/bin/claude.exe", ".local/bin/claude"],
    },
    KnownNativeCli {
        id: "gemini",
        description: "Gemini CLI",
        relative_paths: &[],
    },
    KnownNativeCli {
        id: "opencode",
        description: "OpenCode",
        relative_paths: &[],
    },
    KnownNativeCli {
        id: "codex",
        description: "Codex CLI",
        relative_paths: &[],
    },
];

fn discover_known_native_cli_tools(
    existing: &[LocalCliTool],
    cached_versions: &CachedNativeVersions,
) -> Vec<LocalCliTool> {
    let existing_ids = existing
        .iter()
        .map(|tool| tool.id.to_ascii_lowercase())
        .collect::<HashSet<_>>();
    let home = dirs::home_dir();
    let mut tools = Vec::new();

    for spec in KNOWN_NATIVE_CLIS {
        if existing_ids.contains(spec.id) {
            continue;
        }

        let mut candidates = Vec::new();
        if let Some(home) = home.as_ref() {
            candidates.extend(spec.relative_paths.iter().map(|path| home.join(path)));
        }
        if let Ok(path) = which::which(spec.id) {
            candidates.push(path);
        }
        dedupe_paths(&mut candidates);

        let Some(path) = candidates.into_iter().find(|path| {
            if !path.is_file() || detect_manager_from_path(path) != PackageManager::Unknown {
                return false;
            }
            let normalized = path
                .to_string_lossy()
                .replace('\\', "/")
                .to_ascii_lowercase();
            !normalized.contains("/.vscode/extensions/")
        }) else {
            continue;
        };

        let path_str = path.to_string_lossy().to_string();
        let mut tool = LocalCliTool::new(spec.id, &path_str, PackageManager::Native);
        // 二进制文件 (mtime, size) 未变化且 DB 已有版本号时直接复用，跳过 --version 子进程
        let cached_version = binary_file_stat(&path).and_then(|(mtime, size)| {
            cached_versions
                .get(&path_str)
                .filter(|(cm, cs, _)| *cm == Some(mtime) && *cs == Some(size))
                .and_then(|(_, _, v)| v.clone())
        });
        tool.current_version =
            cached_version.or_else(|| detect_version_for_manager(&path, &PackageManager::Native));
        tool.package_name = Some(spec.id.to_string());
        tool.description = Some(spec.description.to_string());
        if spec.id == "grok" {
            let agent = path.with_file_name(if cfg!(windows) { "agent.exe" } else { "agent" });
            if agent.is_file() {
                tool.bundled_tool_ids.push("agent".to_string());
            }
        }
        tools.push(tool);
    }

    tools
}

/// 直接扫描全局 node_modules 目录读取每个包的 package.json，无需执行 npm/pnpm ls -g 子进程。
fn discover_node_tools_from_dir(
    node_modules_root: &Path,
    bin_dir: &Path,
    manager: PackageManager,
) -> Vec<LocalCliTool> {
    let Ok(entries) = std::fs::read_dir(node_modules_root) else {
        return vec![];
    };
    let mut dependencies = HashMap::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with('.') {
            continue;
        }
        let path = entry.path();
        if name.starts_with('@') {
            if let Ok(scoped) = std::fs::read_dir(&path) {
                for sub in scoped.flatten() {
                    let sub_name = sub.file_name().to_string_lossy().to_string();
                    if sub.path().join("package.json").is_file() {
                        dependencies.insert(
                            format!("{name}/{sub_name}"),
                            PackageListEntry { version: None },
                        );
                    }
                }
            }
        } else if path.join("package.json").is_file() {
            dependencies.insert(name, PackageListEntry { version: None });
        }
    }
    node_tools_from_dependencies(node_modules_root, bin_dir, dependencies, manager)
}

/// 实时定位所有存在的 npm 全局 `(node_modules, bin)` 目录：优先从当前活动 `which npm` 推导，
/// 兼容 nvm / fnm / volta 等版本管理器及运行期新安装目录。
fn locate_npm_global_dirs_all() -> Vec<(PathBuf, PathBuf)> {
    let mut candidates: Vec<(PathBuf, PathBuf)> = Vec::new();
    if let Ok(npm_bin) = which::which("npm") {
        if let Some(bin_dir) = npm_bin.parent() {
            if cfg!(windows) {
                candidates.push((bin_dir.join("node_modules"), bin_dir.to_path_buf()));
            } else if let Some(prefix) = bin_dir.parent() {
                candidates.push((
                    prefix.join("lib").join("node_modules"),
                    bin_dir.to_path_buf(),
                ));
            }
        }
    }
    if let Some(prefix) = std::env::var_os("NPM_CONFIG_PREFIX").map(PathBuf::from) {
        if cfg!(windows) {
            candidates.push((prefix.join("node_modules"), prefix));
        } else {
            candidates.push((prefix.join("lib").join("node_modules"), prefix.join("bin")));
        }
    }
    #[cfg(windows)]
    {
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            let npm = appdata.join("npm");
            candidates.push((npm.join("node_modules"), npm));
        }
        if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            let npm = local.join("npm");
            candidates.push((npm.join("node_modules"), npm));
        }
    }
    #[cfg(not(windows))]
    {
        if let Some(home) = dirs::home_dir() {
            let g = home.join(".npm-global");
            candidates.push((g.join("lib").join("node_modules"), g.join("bin")));
        }
        for prefix in ["/opt/homebrew", "/usr/local"] {
            let p = PathBuf::from(prefix);
            candidates.push((p.join("lib").join("node_modules"), p.join("bin")));
        }
    }

    let mut seen_nm = HashSet::new();
    let mut found: Vec<(PathBuf, PathBuf)> = candidates
        .into_iter()
        .filter(|(nm, _)| nm.is_dir() && seen_nm.insert(nm.clone()))
        .collect();
    if found.is_empty() {
        if let Some(nm) = command_global_node_modules("npm") {
            if let Some(bin) = npm_bin_dir_from_node_modules_root(&nm) {
                found.push((nm, bin));
            }
        }
    }
    found
}

/// 实时定位所有存在的 pnpm 全局 `(node_modules, bin)` 目录（无永久缓存，兼容运行期切换环境）。
fn locate_pnpm_global_dirs_all() -> Vec<(PathBuf, PathBuf)> {
    let mut homes: Vec<PathBuf> = Vec::new();
    if let Some(h) = std::env::var_os("PNPM_HOME").map(PathBuf::from) {
        homes.push(h);
    }
    if let Ok(pnpm_bin) = which::which("pnpm") {
        if let Some(home) = pnpm_home_from_bin_path(&pnpm_bin) {
            homes.push(home);
        }
    }
    if let Some(_home) = dirs::home_dir() {
        #[cfg(windows)]
        {
            if let Some(local) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
                homes.push(local.join("pnpm"));
            }
            if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
                homes.push(appdata.join("pnpm"));
            }
        }
        #[cfg(not(windows))]
        {
            homes.push(_home.join("Library").join("pnpm"));
            homes.push(_home.join(".local").join("share").join("pnpm"));
            homes.push(_home.join(".pnpm-global"));
        }
    }
    dedupe_paths(&mut homes);

    let mut found = Vec::new();
    let mut seen_nm = HashSet::new();
    for pnpm_home in homes {
        let global = pnpm_home.join("global");
        let bin = if pnpm_home.join("bin").is_dir() {
            pnpm_home.join("bin")
        } else {
            pnpm_home.clone()
        };
        if let Ok(entries) = std::fs::read_dir(&global) {
            let mut version_dirs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir() && is_pnpm_global_version_dir(p))
                .collect();
            version_dirs.sort_by_key(|p| {
                p.file_name()
                    .and_then(|n| n.to_str())
                    .and_then(|s| s.parse::<u64>().ok())
                    .unwrap_or(0)
            });
            if let Some(latest) = version_dirs.pop() {
                let nm = latest.join("node_modules");
                if nm.is_dir() && seen_nm.insert(nm.clone()) {
                    found.push((nm, bin.clone()));
                }
            }
        }
        let direct_nm = global.join("node_modules");
        if direct_nm.is_dir() && seen_nm.insert(direct_nm.clone()) {
            found.push((direct_nm, bin));
        }
    }
    if found.is_empty() {
        if let Some(nm) = command_global_node_modules("pnpm") {
            if let Some(bin) = pnpm_bin_dir_from_node_modules_root(&nm, &[]) {
                found.push((nm, bin));
            }
        }
    }
    found
}

fn discover_npm_tools() -> Vec<LocalCliTool> {
    let dirs = locate_npm_global_dirs_all();
    if !dirs.is_empty() {
        let mut tools = Vec::new();
        let mut seen = HashSet::new();
        for (nm, bin) in dirs {
            for tool in discover_node_tools_from_dir(&nm, &bin, PackageManager::Npm) {
                if seen.insert(tool.detected_path.clone()) {
                    tools.push(tool);
                }
            }
        }
        if !tools.is_empty() {
            tools.sort_by(|a, b| a.id.cmp(&b.id));
            return tools;
        }
    }
    let Some(node_modules_root) = command_global_node_modules("npm") else {
        return vec![];
    };
    let Some(output) = run_command_stdout("npm", &["ls", "-g", "--depth=0", "--json"]) else {
        return vec![];
    };

    npm_tools_from_list_output_with_bin_fallback(&node_modules_root, &output)
}

fn discover_pnpm_tools() -> Vec<LocalCliTool> {
    let dirs = locate_pnpm_global_dirs_all();
    if !dirs.is_empty() {
        let mut tools = Vec::new();
        let mut seen = HashSet::new();
        for (nm, bin) in dirs {
            for tool in discover_node_tools_from_dir(&nm, &bin, PackageManager::Pnpm) {
                if seen.insert(tool.detected_path.clone()) {
                    tools.push(tool);
                }
            }
        }
        if !tools.is_empty() {
            tools.sort_by(|a, b| a.id.cmp(&b.id));
            return tools;
        }
    }
    let Some(node_modules_root) = command_global_node_modules("pnpm") else {
        return vec![];
    };
    let Some(output) = run_command_stdout("pnpm", &["ls", "-g", "--depth=0", "--json"]) else {
        return vec![];
    };

    pnpm_tools_from_list_output_with_bin_fallback(&node_modules_root, &output)
}

fn find_pip_site_packages() -> Vec<PathBuf> {
    let mut results: Vec<PathBuf> = Vec::new();
    // 优先从活动 python/python3 二进制推导对应环境的 site-packages（兼容 pyenv/conda/venv/自定义路径）
    for py in if cfg!(windows) {
        ["python", "python3"]
    } else {
        ["python3", "python"]
    } {
        if let Ok(py_bin) = which::which(py) {
            let resolved = std::fs::canonicalize(&py_bin).unwrap_or(py_bin);
            if let Some(parent) = resolved.parent() {
                // Windows: <root>\python.exe -> <root>\Lib\site-packages
                let win_sp = parent.join("Lib").join("site-packages");
                if win_sp.is_dir() && !results.contains(&win_sp) {
                    results.push(win_sp);
                }
                // Unix: <root>/bin/python3 -> <root>/lib/python3.*/site-packages
                if let Some(env_root) = parent.parent() {
                    collect_python_site_packages_under(
                        &env_root.join("lib"),
                        &["site-packages"],
                        &mut results,
                    );
                }
            }
        }
    }
    fallback_pip_site_packages(&mut results);
    if results.is_empty() {
        if let Some(stdout) = run_command_stdout("pip", &["show", "pip"]) {
            let show = parse_pip_show_output(&stdout);
            if let Some(location) = show.location {
                if location.is_dir() && !results.contains(&location) {
                    results.push(location);
                }
            }
        }
    }
    results
}

fn fallback_pip_site_packages(out: &mut Vec<PathBuf>) {
    #[cfg(windows)]
    {
        // Python.org user installer: %LOCALAPPDATA%\Programs\Python\Python3XX\Lib\site-packages
        if let Some(local_appdata) = std::env::var_os("LOCALAPPDATA").map(PathBuf::from) {
            collect_python_site_packages_under(
                &local_appdata.join("Programs").join("Python"),
                &["Lib", "site-packages"],
                out,
            );
        }
        // pip install --user packages: %APPDATA%\Python\Python3XX\site-packages
        if let Some(appdata) = std::env::var_os("APPDATA").map(PathBuf::from) {
            collect_python_site_packages_under(&appdata.join("Python"), &["site-packages"], out);
        }
    }

    #[cfg(not(windows))]
    {
        if let Some(home) = dirs::home_dir() {
            collect_python_site_packages_under(
                &home.join(".local").join("lib"),
                &["site-packages"],
                out,
            );
        }
        for prefix in &["/usr/local/lib", "/usr/lib"] {
            collect_python_site_packages_under(&PathBuf::from(prefix), &["site-packages"], out);
        }
    }
}

fn collect_python_site_packages_under(parent: &Path, sub_path: &[&str], out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(parent) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_lowercase();
        if name.starts_with("python") {
            let mut path = entry.path();
            for sub in sub_path {
                path = path.join(sub);
            }
            if path.is_dir() && !out.contains(&path) {
                out.push(path);
            }
        }
    }
}

fn console_script_names(entry_points_content: &str) -> Vec<String> {
    let mut in_console_scripts = false;
    let mut names = Vec::new();
    for line in entry_points_content.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('[') {
            in_console_scripts = trimmed == "[console_scripts]";
            continue;
        }
        if in_console_scripts && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if let Some(name) = trimmed.split('=').next() {
                let name = name.trim().to_string();
                if !name.is_empty() {
                    names.push(name);
                }
            }
        }
    }
    names
}

fn find_script_in_roots(roots: &[PathBuf], script_name: &str) -> Option<PathBuf> {
    for root in roots {
        // On Windows, pip installs .exe launchers; .cmd shims may also exist.
        #[cfg(windows)]
        for candidate in &[
            root.join(format!("{}.exe", script_name)),
            root.join(format!("{}.cmd", script_name)),
            root.join(script_name),
        ] {
            if candidate.exists() {
                return Some(candidate.clone());
            }
        }

        #[cfg(not(windows))]
        {
            let candidate = root.join(script_name);
            if candidate.exists() {
                return Some(candidate);
            }
        }
    }
    None
}

fn pip_tools_from_dist_info(site_packages: &Path, script_roots: &[PathBuf]) -> Vec<LocalCliTool> {
    let Ok(entries) = std::fs::read_dir(site_packages) else {
        return vec![];
    };

    let mut tools = Vec::new();
    let mut seen_paths: HashSet<PathBuf> = HashSet::new();

    for entry in entries.flatten() {
        let dist_info_path = entry.path();
        let dir_name = entry.file_name().to_string_lossy().to_lowercase();
        if !dir_name.ends_with(".dist-info") {
            continue;
        }

        let Ok(entry_points_content) =
            std::fs::read_to_string(dist_info_path.join("entry_points.txt"))
        else {
            continue;
        };

        let script_names = console_script_names(&entry_points_content);
        if script_names.is_empty() {
            continue;
        }

        let (version, meta_name, summary) =
            read_pip_metadata_triplet(&dist_info_path.join("METADATA"));
        let package_name = meta_name.or_else(|| pip_dist_name_from_dir(&dist_info_path));

        for script_name in script_names {
            let Some(path) = find_script_in_roots(script_roots, &script_name) else {
                continue;
            };
            if !seen_paths.insert(path.clone()) {
                continue;
            }
            let mut tool = LocalCliTool::new(
                &tool_id_from_path(&path),
                &path.to_string_lossy(),
                PackageManager::Pip,
            );
            tool.current_version = version.clone();
            tool.package_name = package_name.clone();
            tool.description = summary.clone();
            tools.push(tool);
        }
    }

    tools.sort_by(|a, b| a.id.cmp(&b.id));
    tools
}

fn discover_pip_tools() -> Vec<LocalCliTool> {
    let mut all_tools: Vec<LocalCliTool> = Vec::new();
    let mut seen_paths: HashSet<String> = HashSet::new();

    let site_packages_dirs = find_pip_site_packages();
    let leaf_names = pip_leaf_package_names(&site_packages_dirs);

    for site_packages in &site_packages_dirs {
        let mut script_roots = pip_script_roots_from_location(site_packages);
        script_roots.extend(common_pip_script_roots(dirs::home_dir()));
        dedupe_paths(&mut script_roots);

        for tool in pip_tools_from_dist_info(site_packages, &script_roots) {
            if !is_pip_tool_visible(&tool, &leaf_names) {
                continue;
            }
            if seen_paths.insert(tool.detected_path.clone()) {
                all_tools.push(tool);
            }
        }
    }

    all_tools.sort_by(|a, b| a.id.cmp(&b.id));
    all_tools
}

fn is_pip_tool_visible(tool: &LocalCliTool, leaf_names: &HashSet<String>) -> bool {
    let Some(ref pkg_name) = tool.package_name else {
        return true;
    };
    if leaf_names.contains(&pkg_name.to_lowercase()) {
        return true;
    }
    // Always show when the tool id matches the package name (e.g. pip package → pip tool).
    // These are typically primary CLI tools even if depended on by other packages.
    tool.id == pkg_name.to_lowercase()
}

/// 单遍读取 pip METADATA 的 Version / Name / Summary，避免同一文件打开 3 次
fn read_pip_metadata_triplet(path: &Path) -> (Option<String>, Option<String>, Option<String>) {
    let Ok(content) = std::fs::read_to_string(path) else {
        return (None, None, None);
    };
    let (mut version, mut name, mut summary) = (None, None, None);
    for line in content.lines() {
        if line.is_empty() {
            break;
        }
        if version.is_none() {
            if let Some(v) = line.strip_prefix("Version:") {
                let v = v.trim();
                if !v.is_empty() {
                    version = Some(v.to_string());
                }
                continue;
            }
        }
        if name.is_none() {
            if let Some(n) = line.strip_prefix("Name:") {
                let n = n.trim();
                if !n.is_empty() {
                    name = Some(n.to_string());
                }
                continue;
            }
        }
        if summary.is_none() {
            if let Some(s) = line.strip_prefix("Summary:") {
                let s = s.trim();
                if !s.is_empty() && s != "UNKNOWN" {
                    summary = Some(s.to_string());
                }
            }
        }
        if version.is_some() && name.is_some() && summary.is_some() {
            break;
        }
    }
    (version, name, summary)
}

fn read_brew_formula_desc_from_rb(version_dir: &Path, formula: &str) -> Option<String> {
    let rb = version_dir.join(".brew").join(format!("{formula}.rb"));
    let content = std::fs::read_to_string(rb).ok()?;
    for line in content.lines().take(25) {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("desc ") {
            let unquoted = rest.trim().trim_matches('"').trim_matches('\'');
            if !unquoted.is_empty() {
                return Some(unquoted.to_string());
            }
        }
    }
    None
}

/// 直接读取 Homebrew Cellar 元数据：同时扫描 `<prefix>/bin` 与 `<prefix>/sbin` 的软链接，
/// 直接从软链接目标提取当前活动 `<formula>/<version>` 目录（避免字典序选错版本），零子进程。
fn discover_brew_tools_from_cellar(prefix: &Path) -> Option<Vec<LocalCliTool>> {
    let cellar = prefix.join("Cellar");
    if !cellar.is_dir() {
        return None;
    }

    // (formula, version) -> Vec<link_path>
    let mut active_formula_bins: HashMap<(String, String), Vec<PathBuf>> = HashMap::new();
    for subdir in ["bin", "sbin"] {
        let bin_dir = prefix.join(subdir);
        let Ok(entries) = std::fs::read_dir(&bin_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let link_path = entry.path();
            let Ok(target) = std::fs::read_link(&link_path) else {
                continue;
            };
            let target_str = target.to_string_lossy().replace('\\', "/");
            if let Some(pos) = target_str.find("Cellar/") {
                let mut segs = target_str[pos + "Cellar/".len()..].split('/');
                let Some(formula) = segs.next().filter(|s| !s.is_empty()) else {
                    continue;
                };
                let Some(version) = segs.next().filter(|s| !s.is_empty()) else {
                    continue;
                };
                active_formula_bins
                    .entry((formula.to_string(), version.to_string()))
                    .or_default()
                    .push(link_path);
            }
        }
    }

    let mut tools = Vec::new();
    for ((formula, version), bins) in active_formula_bins {
        let version_dir = cellar.join(&formula).join(&version);
        let receipt_path = version_dir.join("INSTALL_RECEIPT.json");
        let Ok(receipt_raw) = std::fs::read_to_string(&receipt_path) else {
            continue;
        };
        let Ok(receipt_json) = serde_json::from_str::<serde_json::Value>(&receipt_raw) else {
            continue;
        };
        if receipt_json["installed_on_request"].as_bool() != Some(true) {
            continue;
        }

        let desc = read_brew_formula_desc_from_rb(&version_dir, &formula);
        let tap = receipt_json["source"]["tap"]
            .as_str()
            .map(str::trim)
            .filter(|t| !t.is_empty());
        let qualified_formula = match tap {
            Some(t) if !t.eq_ignore_ascii_case("homebrew/core") => format!("{t}/{formula}"),
            _ => formula.clone(),
        };

        let mut formula_tools = Vec::new();
        for bin_path in &bins {
            let mut tool = LocalCliTool::new(
                &tool_id_from_path(bin_path),
                &bin_path.to_string_lossy(),
                PackageManager::Brew,
            );
            tool.current_version = Some(version.clone());
            tool.package_name = Some(qualified_formula.clone());
            tool.description = desc.clone();
            formula_tools.push(tool);
        }
        match formula_tools.len() {
            0 => {}
            1 => tools.push(formula_tools.remove(0)),
            _ => tools.push(merge_package_tools(formula_tools, &PackageManager::Brew)),
        }
    }

    tools.sort_by(|a, b| a.id.cmp(&b.id));
    Some(tools)
}

fn discover_brew_tools() -> Vec<LocalCliTool> {
    let mut prefixes: Vec<PathBuf> = Vec::new();
    if let Some(p) = std::env::var_os("HOMEBREW_PREFIX").map(PathBuf::from) {
        prefixes.push(p);
    }
    prefixes.push(PathBuf::from("/opt/homebrew"));
    prefixes.push(PathBuf::from("/usr/local"));
    prefixes.push(PathBuf::from("/home/linuxbrew/.linuxbrew"));
    dedupe_paths(&mut prefixes);

    // 遍历所有存在的 Homebrew prefix（兼容 Intel + Apple Silicon 双前缀共存）并去重
    let mut combined = Vec::new();
    let mut seen_paths = HashSet::new();
    let mut any_cellar = false;
    for prefix in prefixes {
        if let Some(tools) = discover_brew_tools_from_cellar(&prefix) {
            any_cellar = true;
            for tool in tools {
                if seen_paths.insert(tool.detected_path.clone()) {
                    combined.push(tool);
                }
            }
        }
    }
    if any_cellar {
        combined.sort_by(|a, b| a.id.cmp(&b.id));
        return combined;
    }

    let Some(brew) = find_brew_command() else {
        return vec![];
    };
    let Some(installed_on_request) =
        brew_installed_on_request_formulae_with(|args| brew_stdout(&brew, args))
    else {
        return vec![];
    };

    brew_tools_from_formulae_with(&installed_on_request, |args| brew_stdout(&brew, args))
}

fn collect_scoop_bin_value(val: &serde_json::Value, bins: &mut Vec<(String, Option<String>)>) {
    match val {
        serde_json::Value::String(s) => bins.push((s.clone(), None)),
        serde_json::Value::Array(arr) => {
            for item in arr {
                match item {
                    serde_json::Value::String(s) => bins.push((s.clone(), None)),
                    serde_json::Value::Array(tuple) => {
                        if let Some(rel) = tuple.first().and_then(|v| v.as_str()) {
                            let alias = tuple.get(1).and_then(|v| v.as_str()).map(str::to_string);
                            bins.push((rel.to_string(), alias));
                        }
                    }
                    _ => {}
                }
            }
        }
        _ => {}
    }
}

fn extract_scoop_manifest_bins(manifest: &serde_json::Value) -> Vec<(String, Option<String>)> {
    let mut bins = Vec::new();
    collect_scoop_bin_value(&manifest["bin"], &mut bins);
    if let Some(arch_map) = manifest["architecture"].as_object() {
        let preferred: &[&str] = if cfg!(target_arch = "aarch64") {
            &["arm64", "64bit", "32bit"]
        } else if cfg!(target_pointer_width = "64") {
            &["64bit", "arm64", "32bit"]
        } else {
            &["32bit", "64bit", "arm64"]
        };
        for arch in preferred {
            if let Some(section) = arch_map.get(*arch) {
                collect_scoop_bin_value(&section["bin"], &mut bins);
            }
        }
    }
    bins
}

/// 正向 O(K) 扫描 Scoop apps/*/current/manifest.json（优先解析 `bin` 字段并联动 shims/）。
fn discover_scoop_tools_direct() -> Option<Vec<LocalCliTool>> {
    let apps_dir = scoop_apps_dir()?;
    let shims_dir = apps_dir.parent()?.join("shims");
    let entries = std::fs::read_dir(&apps_dir).ok()?;
    let mut result = Vec::new();

    for entry in entries.flatten() {
        let app_name = entry.file_name().to_string_lossy().to_string();
        if app_name.eq_ignore_ascii_case("scoop") {
            continue;
        }
        let current = entry.path().join("current");
        if !current.is_dir() {
            continue;
        }
        let manifest_json = ["manifest.json", "install.json"].iter().find_map(|f| {
            std::fs::read_to_string(current.join(f))
                .ok()
                .and_then(|s| serde_json::from_str::<serde_json::Value>(&s).ok())
        });
        let version = manifest_json
            .as_ref()
            .and_then(|j| j["version"].as_str())
            .map(str::to_string);
        let description = manifest_json
            .as_ref()
            .and_then(|j| j["description"].as_str())
            .map(str::to_string);

        let mut candidate_bins: Vec<PathBuf> = Vec::new();
        if let Some(ref manifest) = manifest_json {
            for (rel, alias) in extract_scoop_manifest_bins(manifest) {
                let rel_path = current.join(rel.replace('\\', "/"));
                let shim_stem = alias
                    .as_deref()
                    .or_else(|| rel_path.file_stem().and_then(|s| s.to_str()));
                if let Some(stem) = shim_stem {
                    let shim = [
                        shims_dir.join(format!("{stem}.exe")),
                        shims_dir.join(format!("{stem}.cmd")),
                        shims_dir.join(stem),
                    ]
                    .into_iter()
                    .find(|p| p.is_file());
                    if let Some(s) = shim {
                        candidate_bins.push(s);
                        continue;
                    }
                }
                if is_executable(&rel_path) {
                    candidate_bins.push(rel_path);
                }
            }
        }
        if candidate_bins.is_empty() {
            for subdir in ["bin", ""] {
                let dir = if subdir.is_empty() {
                    current.clone()
                } else {
                    current.join(subdir)
                };
                let Ok(bin_entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for bin_entry in bin_entries.flatten() {
                    let p = bin_entry.path();
                    if !is_executable(&p) {
                        continue;
                    }
                    let detected = p
                        .file_name()
                        .map(|n| shims_dir.join(n))
                        .filter(|shim| shim.is_file())
                        .unwrap_or(p);
                    candidate_bins.push(detected);
                }
            }
        }
        dedupe_paths(&mut candidate_bins);

        let mut group = Vec::new();
        for detected in candidate_bins {
            let mut tool = LocalCliTool::new(
                &tool_id_from_path(&detected),
                &detected.to_string_lossy(),
                PackageManager::Scoop,
            );
            tool.current_version = version.clone();
            tool.package_name = Some(app_name.clone());
            tool.description = description.clone();
            group.push(tool);
        }
        match group.len() {
            0 => {}
            1 => result.push(group.remove(0)),
            _ => result.push(merge_package_tools(group, &PackageManager::Scoop)),
        }
    }
    Some(result)
}

/// 正向 O(K) 扫描 Chocolatey lib/*/*.nuspec，递归扫描 tools/（深度上限 3）。
fn discover_choco_tools_direct() -> Option<Vec<LocalCliTool>> {
    let lib_dir = choco_lib_dir()?;
    let choco_bin = lib_dir.parent()?.join("bin");
    let entries = std::fs::read_dir(&lib_dir).ok()?;
    let mut result = Vec::new();

    for entry in entries.flatten() {
        let pkg_dir = entry.path();
        if !pkg_dir.is_dir() {
            continue;
        }
        let pkg_name = entry.file_name().to_string_lossy().to_string();
        let nuspec_path = pkg_dir.join(format!("{pkg_name}.nuspec"));
        let nuspec_xml = std::fs::read_to_string(&nuspec_path).ok();
        let version = nuspec_xml
            .as_deref()
            .and_then(|x| extract_xml_tag_text(x, "version"));
        let description = nuspec_xml.as_deref().and_then(|x| {
            extract_xml_tag_text(x, "summary").or_else(|| extract_xml_tag_text(x, "description"))
        });

        let tools_dir = pkg_dir.join("tools");
        if !tools_dir.is_dir() {
            continue;
        }
        let mut group = Vec::new();
        let mut seen = HashSet::new();
        for tool_entry in walkdir::WalkDir::new(&tools_dir)
            .max_depth(3)
            .into_iter()
            .flatten()
        {
            let p = tool_entry.path().to_path_buf();
            if !is_executable(&p) {
                continue;
            }
            let detected = p
                .file_name()
                .map(|n| choco_bin.join(n))
                .filter(|shim| shim.is_file())
                .unwrap_or(p);
            if !seen.insert(detected.clone()) {
                continue;
            }
            let mut tool = LocalCliTool::new(
                &tool_id_from_path(&detected),
                &detected.to_string_lossy(),
                PackageManager::Choco,
            );
            tool.current_version = version.clone();
            tool.package_name = Some(pkg_name.clone());
            tool.description = description.clone();
            group.push(tool);
        }
        match group.len() {
            0 => {}
            1 => result.push(group.remove(0)),
            _ => result.push(merge_package_tools(group, &PackageManager::Choco)),
        }
    }
    Some(result)
}

fn discover_scoop_choco_tools() -> Vec<LocalCliTool> {
    let mut result = Vec::new();
    let scoop_direct = discover_scoop_tools_direct();
    let choco_direct = discover_choco_tools_direct();

    let need_scoop_fallback = scoop_direct.is_none();
    let need_choco_fallback = choco_direct.is_none();

    if let Some(tools) = scoop_direct {
        result.extend(tools);
    }
    let mut seen_choco_paths: HashSet<String> = HashSet::new();
    if let Some(tools) = choco_direct {
        for tool in tools {
            seen_choco_paths.insert(tool.detected_path.to_ascii_lowercase());
            result.push(tool);
        }
    }

    // 即使 Choco 直读成功，仍补充扫描 chocolatey/bin/ 下未覆盖的 installer 型 shim，按路径去重合并
    let supplement_choco_shims = !need_choco_fallback;
    if supplement_choco_shims {
        if let Some(choco_bin) = choco_lib_dir().and_then(|d| d.parent().map(|p| p.join("bin"))) {
            if let Ok(entries) = std::fs::read_dir(&choco_bin) {
                for entry in entries.flatten() {
                    let p = entry.path();
                    if !is_executable(&p) {
                        continue;
                    }
                    let key = p.to_string_lossy().to_ascii_lowercase();
                    if seen_choco_paths.insert(key) {
                        result.push(tool_from_path(&p, PackageManager::Choco));
                    }
                }
            }
        }
    }

    if need_scoop_fallback || need_choco_fallback || supplement_choco_shims {
        let tools: Vec<LocalCliTool> = supported_path_executables()
            .into_iter()
            .filter_map(|path| {
                let manager = detect_manager_from_path(&path);
                let matched = (need_scoop_fallback && manager == PackageManager::Scoop)
                    || ((need_choco_fallback || supplement_choco_shims)
                        && manager == PackageManager::Choco
                        && !seen_choco_paths
                            .contains(&path.to_string_lossy().to_ascii_lowercase()));
                matched.then(|| tool_from_path(&path, manager))
            })
            .collect();

        let mut grouped: HashMap<(PackageManager, String), Vec<LocalCliTool>> = HashMap::new();
        for tool in tools {
            let pkg = tool.package_name.clone().unwrap_or_else(|| tool.id.clone());
            grouped
                .entry((tool.manager.clone(), pkg.to_lowercase()))
                .or_default()
                .push(tool);
        }

        for ((manager, _pkg_lower), group) in grouped {
            if group.len() == 1 {
                result.push(group.into_iter().next().unwrap());
            } else {
                result.push(merge_package_tools(group, &manager));
            }
        }
    }

    result.sort_by(|a, b| a.id.cmp(&b.id));
    result
}

fn supported_path_executables() -> Vec<PathBuf> {
    let mut path_dirs: Vec<PathBuf> = std::env::var_os("PATH")
        .map(|p| std::env::split_paths(&p).collect())
        .unwrap_or_default();
    path_dirs.extend(common_cli_search_dirs(dirs::home_dir()));
    scan_path_dirs_for_supported_executables(path_dirs)
}

fn tool_from_path(path: &Path, manager: PackageManager) -> LocalCliTool {
    let id = tool_id_from_path(path);
    let package_name = resolve_package_name(path, &manager);
    let description = resolve_description(path, &manager);
    let mut tool = LocalCliTool::new(&id, &path.to_string_lossy(), manager);
    tool.current_version = detect_version(path);
    tool.package_name = package_name;
    tool.description = description;
    tool
}

// Deduplicates script-root search directories; distinct from dedupe_supported_executables which deduplicates tools by identity.
fn dedupe_paths(paths: &mut Vec<PathBuf>) {
    let mut seen = HashSet::new();
    paths.retain(|path| seen.insert(path.clone()));
}

fn scoop_apps_dir() -> Option<PathBuf> {
    if let Some(scoop) = std::env::var_os("SCOOP").map(PathBuf::from) {
        let dir = scoop.join("apps");
        if dir.is_dir() {
            return Some(dir);
        }
    }
    let home = dirs::home_dir()?;
    let dir = home.join("scoop").join("apps");
    dir.is_dir().then_some(dir)
}

fn build_scoop_binary_app_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(apps_dir) = scoop_apps_dir() else {
        return map;
    };
    let Ok(entries) = std::fs::read_dir(&apps_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let app_name = entry.file_name().to_string_lossy().to_lowercase();
        if app_name == "scoop" {
            continue;
        }
        let current = entry.path().join("current");
        for subdir in &["bin", ""] {
            let subdir_path;
            let dir = if subdir.is_empty() {
                &current
            } else {
                subdir_path = current.join(subdir);
                &subdir_path
            };
            let Ok(dir_entries) = std::fs::read_dir(dir) else {
                continue;
            };
            for bin_entry in dir_entries.flatten() {
                if !is_executable(&bin_entry.path()) {
                    continue;
                }
                if let Some(name) = bin_entry.path().file_stem().and_then(|n| n.to_str()) {
                    map.entry(name.to_lowercase())
                        .or_insert_with(|| app_name.clone());
                }
            }
        }
    }
    map
}

fn choco_lib_dir() -> Option<PathBuf> {
    if let Some(choco) = std::env::var_os("ChocolateyInstall").map(PathBuf::from) {
        let dir = choco.join("lib");
        if dir.is_dir() {
            return Some(dir);
        }
    }
    [
        "C:\\ProgramData\\chocolatey\\lib",
        "C:\\ProgramData\\choco\\lib",
    ]
    .iter()
    .map(PathBuf::from)
    .find(|p| p.is_dir())
}

fn build_choco_binary_package_map() -> HashMap<String, String> {
    let mut map = HashMap::new();
    let Some(lib_dir) = choco_lib_dir() else {
        return map;
    };
    let Ok(entries) = std::fs::read_dir(&lib_dir) else {
        return map;
    };
    for entry in entries.flatten() {
        let pkg_name = entry.file_name().to_string_lossy().to_lowercase();
        let tools_dir = entry.path().join("tools");
        let Ok(tool_entries) = std::fs::read_dir(&tools_dir) else {
            continue;
        };
        for tool_entry in tool_entries.flatten() {
            if !is_executable(&tool_entry.path()) {
                continue;
            }
            if let Some(name) = tool_entry.path().file_stem().and_then(|n| n.to_str()) {
                map.entry(name.to_lowercase())
                    .or_insert_with(|| pkg_name.clone());
            }
        }
    }
    map
}

fn scoop_app_current_dir_from_path(path: &Path) -> Option<PathBuf> {
    let normalized = path.to_string_lossy().replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    let apps_idx = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("apps"))?;
    if parts.len() <= apps_idx + 2 {
        return None;
    }

    let version_segment = parts[apps_idx + 2];
    let candidate = PathBuf::from(parts[..=apps_idx + 2].join("/"));
    if version_segment.eq_ignore_ascii_case("current")
        || candidate.join("manifest.json").is_file()
        || candidate.join("install.json").is_file()
    {
        return Some(candidate);
    }
    None
}

fn scoop_app_current_dir_from_shim(path: &Path) -> Option<PathBuf> {
    let shim_file = path.with_extension("shim");
    if let Ok(content) = std::fs::read_to_string(&shim_file) {
        for raw_line in content.lines() {
            let line = raw_line.trim_start_matches('\u{feff}').trim();
            if let Some((key, value)) = line.split_once('=') {
                if key.trim().eq_ignore_ascii_case("path") {
                    let target = value.trim().trim_matches('"').trim_matches('\'');
                    if let Some(current) = scoop_app_current_dir_from_path(Path::new(target)) {
                        return Some(current);
                    }
                }
            }
        }
    }

    let normalized = path.to_string_lossy().replace('\\', "/");
    let lower = normalized.to_ascii_lowercase();
    let shims_pos = lower.find("/scoop/shims/")?;
    let apps_root = PathBuf::from(&normalized[..shims_pos])
        .join("scoop")
        .join("apps");
    let stem = path.file_stem()?.to_str()?.to_lowercase();
    let direct = apps_root.join(&stem).join("current");
    if direct.is_dir() {
        return Some(direct);
    }
    let app_name = build_scoop_binary_app_map().remove(&stem)?;
    let mapped = apps_root.join(app_name).join("current");
    mapped.is_dir().then_some(mapped)
}

fn detect_scoop_version(path: &Path) -> Option<String> {
    let current =
        scoop_app_current_dir_from_path(path).or_else(|| scoop_app_current_dir_from_shim(path))?;
    for manifest_name in ["manifest.json", "install.json"] {
        let manifest = current.join(manifest_name);
        if let Some(version) = read_package_json_field(&manifest, "version") {
            return Some(version);
        }
    }
    None
}

fn choco_package_dir_from_path(path: &Path) -> Option<PathBuf> {
    for ancestor in path.ancestors() {
        if ancestor
            .parent()
            .and_then(|parent| parent.file_name())
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.eq_ignore_ascii_case("lib"))
        {
            return Some(ancestor.to_path_buf());
        }
    }
    None
}

fn detect_choco_version(path: &Path) -> Option<String> {
    let package_dir =
        choco_package_dir_from_path(path).or_else(|| choco_package_dir_for_binary(path))?;
    let package_name = package_dir.file_name()?.to_str()?;
    let nuspec = package_dir.join(format!("{package_name}.nuspec"));
    let content = std::fs::read_to_string(nuspec).ok()?;
    extract_xml_tag_text(&content, "version")
}

fn choco_lib_dirs_for_binary(path: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let normalized = path.to_string_lossy().replace('\\', "/");
    let parts = normalized.split('/').collect::<Vec<_>>();
    if let Some(bin_idx) = parts
        .iter()
        .position(|part| part.eq_ignore_ascii_case("bin"))
    {
        if bin_idx > 0
            && (parts[bin_idx - 1].eq_ignore_ascii_case("chocolatey")
                || parts[bin_idx - 1].eq_ignore_ascii_case("choco"))
        {
            let root = parts[..bin_idx].join("/");
            dirs.push(PathBuf::from(root).join("lib"));
        }
    }
    if let Some(dir) = choco_lib_dir() {
        dirs.push(dir);
    }
    dedupe_paths(&mut dirs);
    dirs
}

fn choco_package_dir_for_binary(path: &Path) -> Option<PathBuf> {
    let binary_name = path.file_stem()?.to_str()?.to_lowercase();
    for lib_dir in choco_lib_dirs_for_binary(path) {
        let Ok(entries) = std::fs::read_dir(&lib_dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let package_dir = entry.path();
            let tools_dir = package_dir.join("tools");
            let Ok(tool_entries) = std::fs::read_dir(&tools_dir) else {
                continue;
            };
            for tool_entry in tool_entries.flatten() {
                if tool_entry
                    .path()
                    .file_stem()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.eq_ignore_ascii_case(&binary_name))
                {
                    return Some(package_dir);
                }
            }
        }
    }
    None
}

fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    let start_tag = format!("<{tag}>");
    let end_tag = format!("</{tag}>");
    let start = xml.find(&start_tag)? + start_tag.len();
    let end = xml[start..].find(&end_tag)?;
    let value = xml[start..start + end].trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn resolve_scoop_app_name(path: &Path) -> Option<String> {
    let binary_name = path.file_stem()?.to_str()?.to_lowercase();
    build_scoop_binary_app_map()
        .get(&binary_name)
        .cloned()
        .or_else(|| Some(tool_id_from_path(path)))
}

fn resolve_choco_package_name(path: &Path) -> Option<String> {
    let binary_name = path.file_stem()?.to_str()?.to_lowercase();
    build_choco_binary_package_map()
        .get(&binary_name)
        .cloned()
        .or_else(|| Some(tool_id_from_path(path)))
}

fn resolve_package_name(path: &Path, manager: &PackageManager) -> Option<String> {
    match manager {
        PackageManager::Npm => resolve_npm_package_name(path),
        PackageManager::Pnpm => resolve_pnpm_package_name(path),
        PackageManager::Pip => resolve_pip_package_name(path),
        PackageManager::Brew => Some(tool_id_from_path(path)),
        PackageManager::Scoop => resolve_scoop_app_name(path),
        PackageManager::Choco => resolve_choco_package_name(path),
        PackageManager::Native => None,
        PackageManager::Unknown => None,
    }
}

fn resolve_description(path: &Path, manager: &PackageManager) -> Option<String> {
    match manager {
        PackageManager::Npm => resolve_npm_description(path),
        PackageManager::Pnpm => resolve_pnpm_description(path),
        PackageManager::Pip => resolve_pip_description(path),
        PackageManager::Brew => resolve_brew_description(path),
        PackageManager::Native => None,
        _ => None,
    }
}

pub fn resolve_description_for_path(path: &Path) -> Option<String> {
    let manager = detect_manager_from_path(path);
    resolve_description(path, &manager)
}

fn resolve_npm_description(path: &Path) -> Option<String> {
    let npm_global = npm_global_root(path)?;
    let package_name = resolve_npm_package_name(path)?;
    let pkg_json_path = node_package_json_path(&npm_global.join("node_modules"), &package_name);
    read_package_json_field(&pkg_json_path, "description")
}

fn resolve_pnpm_description(path: &Path) -> Option<String> {
    let pkg_json_path = pnpm_package_json_path(path)?;
    read_package_json_field(&pkg_json_path, "description")
}

fn resolve_pip_description(path: &Path) -> Option<String> {
    let id = tool_id_from_path(path);
    for dist_info in pip_metadata_dirs_for_script(path) {
        if !pip_dist_matches_script(&dist_info, &id) {
            continue;
        }
        if let Some(summary) = read_metadata_field(&dist_info.join("METADATA"), "Summary") {
            return Some(summary);
        }
    }
    None
}

fn resolve_npm_package_name(path: &Path) -> Option<String> {
    let npm_global = if let Some(root) = npm_global_root(path) {
        root
    } else {
        return Some(tool_id_from_path(path));
    };

    let id = tool_id_from_path(path);
    let pkg_json_path = node_package_json_path(&npm_global.join("node_modules"), &id);
    if pkg_json_path.exists() {
        if let Ok(content) = std::fs::read_to_string(&pkg_json_path) {
            if let Ok(json) = serde_json::from_str::<serde_json::Value>(&content) {
                if let Some(name) = json["name"].as_str() {
                    return Some(name.to_string());
                }
            }
        }
    }

    #[cfg(windows)]
    {
        if let Some(content) = read_npm_shim_content(path) {
            if let Some(name) = extract_npm_package_from_shim(&content) {
                return Some(name);
            }
        }
    }

    Some(id)
}

fn npm_global_root(path: &Path) -> Option<PathBuf> {
    let s = path.to_string_lossy().replace('\\', "/");
    let lower = s.to_lowercase();
    lower
        .find("/npm/")
        .map(|pos| PathBuf::from(s[..pos + 5].to_string()))
}

fn read_package_json_field(path: &Path, field: &str) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    let json = serde_json::from_str::<serde_json::Value>(&content).ok()?;
    json[field].as_str().map(|value| value.to_string())
}

fn detect_npm_version(path: &Path) -> Option<String> {
    let npm_global = npm_global_root(path)?;
    let package_name = resolve_npm_package_name(path)?;
    read_package_json_field(
        &node_package_json_path(&npm_global.join("node_modules"), &package_name),
        "version",
    )
}

fn detect_brew_version(path: &Path) -> Option<String> {
    let formula = brew_formula_name_from_path(path)?;
    let brew = find_brew_command()?;
    let output = brew_stdout(&brew, &["list", "--versions", &formula])?;
    parse_brew_list_versions_output(&output)
}

fn resolve_brew_description(path: &Path) -> Option<String> {
    let formula = brew_formula_name_from_path(path)?;
    let brew = find_brew_command()?;
    let output = brew_stdout(&brew, &["desc", "--formula", &formula])?;
    parse_brew_desc_output(&output)
}

fn parse_brew_list_versions_output(output: &str) -> Option<String> {
    output
        .split_whitespace()
        .skip(1)
        .last()
        .map(ToOwned::to_owned)
        .filter(|version| !version.is_empty())
}

fn parse_brew_desc_output(output: &str) -> Option<String> {
    output
        .trim()
        .split_once(':')
        .map(|(_, desc)| desc.trim().to_string())
        .filter(|desc| !desc.is_empty())
}

fn parse_brew_list_all_versions_output(stdout: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let mut parts = line.split_whitespace();
        let Some(formula) = parts.next() else {
            continue;
        };
        let Some(version) = parts.last() else {
            continue;
        };
        map.insert(formula.to_string(), version.to_string());
    }
    map
}

fn parse_brew_desc_all_output(stdout: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in stdout.lines() {
        let Some((formula, desc)) = line.split_once(": ") else {
            continue;
        };
        let desc = desc.trim();
        if !desc.is_empty() {
            map.insert(formula.trim().to_string(), desc.to_string());
        }
    }
    map
}

fn resolve_pnpm_package_name(path: &Path) -> Option<String> {
    let pkg_json_path = pnpm_package_json_path(path)?;
    read_package_json_field(&pkg_json_path, "name").or_else(|| Some(tool_id_from_path(path)))
}

fn detect_pnpm_version(path: &Path) -> Option<String> {
    let pkg_json_path = pnpm_package_json_path(path)?;
    read_package_json_field(&pkg_json_path, "version")
}

fn pnpm_package_json_path(path: &Path) -> Option<PathBuf> {
    let id = tool_id_from_path(path);

    if let Some(name) = extract_pnpm_package_from_shim(path) {
        for root in pnpm_global_node_modules_roots(path) {
            let pkg_json_path = node_package_json_path(&root, &name);
            if pkg_json_path.exists() {
                return Some(pkg_json_path);
            }
        }
    }

    for pkg_json_path in pnpm_global_package_json_paths(path) {
        let Some(name) = read_package_json_field(&pkg_json_path, "name") else {
            continue;
        };
        if name == id || name.rsplit('/').next() == Some(id.as_str()) {
            return Some(pkg_json_path);
        }
    }

    None
}

fn extract_pnpm_package_from_shim(path: &Path) -> Option<String> {
    let content = std::fs::read_to_string(path).ok()?;
    PNPM_SHIM_PACKAGE_RE
        .captures_iter(&content)
        .filter_map(|c| c.get(1))
        .map(|m| m.as_str().replace('\\', "/"))
        .filter(|name| !name.starts_with(".pnpm/"))
        .last()
}

fn pnpm_home_from_bin_path(path: &Path) -> Option<PathBuf> {
    let parent = path.parent()?;
    let parent_name = parent
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();

    if parent_name.eq_ignore_ascii_case("bin") {
        return parent.parent().map(Path::to_path_buf);
    }

    if parent_name.eq_ignore_ascii_case("pnpm") || parent_name.eq_ignore_ascii_case(".pnpm-global")
    {
        return Some(parent.to_path_buf());
    }

    None
}

fn pnpm_global_node_modules_roots(path: &Path) -> Vec<PathBuf> {
    let Some(home) = pnpm_home_from_bin_path(path) else {
        return vec![];
    };

    let mut roots = vec![home.join("global").join("node_modules")];
    let global = home.join("global");
    if let Ok(entries) = std::fs::read_dir(global) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() && is_pnpm_global_version_dir(&path) {
                roots.push(path.join("node_modules"));
            }
        }
    }
    roots
}

fn is_pnpm_global_version_dir(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| !name.is_empty() && name.chars().all(|c| c.is_ascii_digit()))
}

fn pnpm_global_package_json_paths(path: &Path) -> Vec<PathBuf> {
    let mut result = Vec::new();
    for root in pnpm_global_node_modules_roots(path) {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let package_dir = entry.path();
            let package_name = entry.file_name().to_string_lossy().to_string();
            if package_name.starts_with('@') {
                if let Ok(scoped_entries) = std::fs::read_dir(package_dir) {
                    for scoped_entry in scoped_entries.flatten() {
                        result.push(scoped_entry.path().join("package.json"));
                    }
                }
            } else {
                result.push(package_dir.join("package.json"));
            }
        }
    }
    result
}

#[cfg(windows)]
fn read_npm_shim_content(path: &Path) -> Option<String> {
    let ext = path.extension().and_then(|e| e.to_str())?.to_lowercase();
    if ext == "cmd" || ext == "bat" {
        std::fs::read_to_string(path).ok()
    } else {
        None
    }
}

#[cfg(windows)]
fn extract_npm_package_from_shim(content: &str) -> Option<String> {
    PNPM_SHIM_PACKAGE_RE
        .captures(content)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().replace('\\', "/"))
}

fn resolve_pip_package_name(path: &Path) -> Option<String> {
    let id = tool_id_from_path(path);
    for dist_info in pip_metadata_dirs_for_script(path) {
        if !pip_dist_matches_script(&dist_info, &id) {
            continue;
        }

        if let Some(name) = read_metadata_field(&dist_info.join("METADATA"), "Name") {
            return Some(name);
        }

        if let Some(name) = pip_dist_name_from_dir(&dist_info) {
            return Some(name);
        }
    }

    Some(id)
}

fn pip_metadata_roots_for_script(path: &Path) -> Vec<PathBuf> {
    let Some(parent) = path.parent() else {
        return vec![];
    };

    let mut roots = vec![parent.to_path_buf()];

    let parent_name = parent
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or_default();
    if parent_name.eq_ignore_ascii_case("scripts") {
        if let Some(python_root) = parent.parent() {
            roots.push(python_root.join("Lib").join("site-packages"));
            roots.push(python_root.join("lib").join("site-packages"));
        }
    }

    if parent_name.eq_ignore_ascii_case("bin") {
        if let Some(env_root) = parent.parent() {
            let lib_root = env_root.join("lib");
            if let Ok(entries) = std::fs::read_dir(&lib_root) {
                for entry in entries.flatten() {
                    let name = entry.file_name().to_string_lossy().to_lowercase();
                    if name.starts_with("python") {
                        roots.push(entry.path().join("site-packages"));
                    }
                }
            }
        }
    }

    roots
}

fn pip_metadata_dirs_for_script(path: &Path) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for root in pip_metadata_roots_for_script(path) {
        if !root.is_dir() {
            continue;
        }
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_lowercase();
            if (name.ends_with(".dist-info") || name.ends_with(".egg-info"))
                && seen.insert(path.clone())
            {
                dirs.push(path);
            }
        }
    }

    dirs
}

fn pip_dist_matches_script(dist_info: &Path, id: &str) -> bool {
    if let Ok(record) = std::fs::read_to_string(dist_info.join("RECORD")) {
        if record
            .lines()
            .any(|line| pip_record_line_references_script(line, id))
        {
            return true;
        }
    }

    if let Ok(entry_points) = std::fs::read_to_string(dist_info.join("entry_points.txt")) {
        if entry_points
            .lines()
            .any(|line| entry_point_line_references_script(line, id))
        {
            return true;
        }
    }

    false
}

fn pip_record_line_references_script(line: &str, id: &str) -> bool {
    let record_path = line
        .split(',')
        .next()
        .unwrap_or_default()
        .replace('\\', "/")
        .to_lowercase();
    let file_name = record_path.rsplit('/').next().unwrap_or_default();
    let id = id.to_lowercase();

    file_name == id
        || file_name == format!("{}.exe", id)
        || file_name == format!("{}.cmd", id)
        || file_name == format!("{}.py", id)
        || record_path.ends_with(&format!("{}/__main__.py", id))
}

fn entry_point_line_references_script(line: &str, id: &str) -> bool {
    let line = line.trim().to_lowercase();
    let id = id.to_lowercase();
    line.strip_prefix(&id)
        .is_some_and(|rest| rest.trim_start().starts_with('='))
}

fn read_metadata_field(metadata_path: &Path, field: &str) -> Option<String> {
    let meta = std::fs::read_to_string(metadata_path).ok()?;
    read_metadata_field_from_str(&meta, field)
}

fn read_metadata_field_from_str(meta: &str, field: &str) -> Option<String> {
    let prefix = format!("{}: ", field);
    meta.lines().find_map(|line| {
        line.strip_prefix(&prefix).and_then(|value| {
            let value = value.trim();
            (!value.is_empty()).then(|| value.to_string())
        })
    })
}

fn pip_leaf_package_names(site_packages_dirs: &[PathBuf]) -> HashSet<String> {
    let mut required: HashSet<String> = HashSet::new();
    let mut all_names: HashSet<String> = HashSet::new();

    for sp in site_packages_dirs {
        let Ok(entries) = std::fs::read_dir(sp) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let dir_name = entry.file_name().to_string_lossy().to_lowercase();
            if !dir_name.ends_with(".dist-info") && !dir_name.ends_with(".egg-info") {
                continue;
            }
            let Ok(meta) = std::fs::read_to_string(path.join("METADATA")) else {
                continue;
            };

            if let Some(name) = read_metadata_field_from_str(&meta, "Name") {
                all_names.insert(name.to_lowercase());
            }

            for line in meta.lines() {
                if let Some(dep) = line.strip_prefix("Requires-Dist: ") {
                    let dep_name = pip_dep_name(dep);
                    if !dep_name.is_empty() {
                        required.insert(dep_name);
                    }
                }
            }
        }
    }

    all_names.retain(|name| !required.contains(name));
    all_names
}

fn pip_dep_name(requires_dist: &str) -> String {
    requires_dist
        .split(|c: char| {
            c == ' '
                || c == ';'
                || c == '('
                || c == ')'
                || c == '>'
                || c == '<'
                || c == '='
                || c == '~'
                || c == '!'
        })
        .next()
        .unwrap_or("")
        .trim()
        .split('[')
        .next()
        .unwrap_or("")
        .trim()
        .to_lowercase()
}

fn pip_dist_name_from_dir(dist_info: &Path) -> Option<String> {
    let file_name = dist_info.file_name()?.to_string_lossy();
    let dist_name = file_name
        .trim_end_matches(".dist-info")
        .trim_end_matches(".egg-info");
    dist_name
        .rfind('-')
        .map(|dash| dist_name[..dash].to_string())
}

fn detect_pip_version(path: &Path) -> Option<String> {
    let id = tool_id_from_path(path);
    for dist_info in pip_metadata_dirs_for_script(path) {
        if !pip_dist_matches_script(&dist_info, &id) {
            continue;
        }
        if let Some(version) = read_metadata_field(&dist_info.join("METADATA"), "Version") {
            return Some(version);
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    #[cfg(not(windows))]
    use std::sync::Mutex;
    use std::time::Duration;

    #[cfg(not(windows))]
    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn parse_brew_list_all_versions_output_builds_map() {
        let output = "ripgrep 14.1.1\npython@3.13 3.13.7 3.13.8\ngit 2.47.0\n";
        let map = parse_brew_list_all_versions_output(output);
        assert_eq!(map.get("ripgrep").map(|s| s.as_str()), Some("14.1.1"));
        assert_eq!(map.get("python@3.13").map(|s| s.as_str()), Some("3.13.8"));
        assert_eq!(map.get("git").map(|s| s.as_str()), Some("2.47.0"));
    }

    #[test]
    fn parse_brew_desc_all_output_builds_map() {
        let output = "ripgrep: Recursively search directories for a regex pattern\ngit: Distributed revision control system\n";
        let map = parse_brew_desc_all_output(output);
        assert_eq!(
            map.get("ripgrep").map(|s| s.as_str()),
            Some("Recursively search directories for a regex pattern")
        );
        assert_eq!(
            map.get("git").map(|s| s.as_str()),
            Some("Distributed revision control system")
        );
    }

    #[test]
    fn build_scoop_binary_app_map_returns_hashmap() {
        let map = build_scoop_binary_app_map();
        let _ = map.len(); // 环境中可能无 scoop，空 map 也是正确的
    }

    #[test]
    fn build_choco_binary_package_map_returns_hashmap() {
        let map = build_choco_binary_package_map();
        let _ = map.len();
    }

    #[test]
    fn run_command_stdout_timeout_returns_none_on_timeout() {
        #[cfg(windows)]
        let result = run_command_stdout_timeout(
            "ping",
            &["-n", "5", "127.0.0.1"],
            Duration::from_millis(50),
        );
        #[cfg(not(windows))]
        let result = run_command_stdout_timeout("sleep", &["5"], Duration::from_millis(50));
        assert!(result.is_none());
    }

    #[test]
    fn run_command_stdout_timeout_kills_timed_out_process() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("marker.txt");
        let marker_arg = marker.to_string_lossy().to_string();

        #[cfg(windows)]
        let command = format!("ping -n 3 127.0.0.1 > nul & echo done > \"{}\"", marker_arg);
        #[cfg(windows)]
        let result =
            run_command_stdout_timeout("cmd", &["/c", &command], Duration::from_millis(50));

        #[cfg(not(windows))]
        let result = run_command_stdout_timeout(
            "sh",
            &["-c", "sleep 1; echo done > \"$1\"", "sh", &marker_arg],
            Duration::from_millis(50),
        );

        assert!(result.is_none());
        std::thread::sleep(Duration::from_secs(2));
        assert!(!marker.exists());
    }

    #[test]
    fn run_command_stdout_timeout_returns_output_when_fast() {
        #[cfg(windows)]
        let result =
            run_command_stdout_timeout("cmd", &["/c", "echo hello"], Duration::from_secs(5));
        #[cfg(not(windows))]
        let result = run_command_stdout_timeout("echo", &["hello"], Duration::from_secs(5));
        assert!(result.is_some());
    }

    fn write_executable(path: &Path, content: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, content).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    fn test_executable_name(name: &str) -> String {
        if cfg!(windows) {
            format!("{name}.exe")
        } else {
            name.to_string()
        }
    }

    #[cfg(not(windows))]
    struct PathEnvGuard {
        original_path: Option<std::ffi::OsString>,
    }

    #[cfg(not(windows))]
    impl PathEnvGuard {
        fn prepend(bin_dir: &Path) -> Self {
            let original_path = std::env::var_os("PATH");
            let mut paths = vec![bin_dir.to_path_buf()];
            paths.extend(
                original_path
                    .as_ref()
                    .map(|value| std::env::split_paths(value).collect::<Vec<_>>())
                    .unwrap_or_default(),
            );
            let joined = std::env::join_paths(paths).unwrap();
            unsafe { std::env::set_var("PATH", joined) };
            Self { original_path }
        }
    }

    #[cfg(not(windows))]
    impl Drop for PathEnvGuard {
        fn drop(&mut self) {
            if let Some(value) = self.original_path.take() {
                unsafe { std::env::set_var("PATH", value) };
            } else {
                unsafe { std::env::remove_var("PATH") };
            }
        }
    }

    #[test]
    fn scan_dir_finds_executables() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("my-tool");
        write_executable(&bin, b"#!/bin/sh\necho hello");
        let found = scan_dir_for_executables(dir.path());
        #[cfg(unix)]
        assert!(found.iter().any(|p| p.file_name().unwrap() == "my-tool"));
        // On Windows the file has no .exe/.cmd extension so won't be found — that's expected
        let _ = found;
    }

    #[test]
    fn parse_version_from_various_outputs() {
        assert_eq!(
            parse_version("bruce-doc-converter 0.3.1"),
            Some("0.3.1".to_string())
        );
        assert_eq!(parse_version("1.2.3\n"), Some("1.2.3".to_string()));
        assert_eq!(parse_version("v2.0.0-beta.1"), Some("2.0.0".to_string()));
        assert_eq!(parse_version("usage: tool [options]"), None);
    }

    #[test]
    fn parse_version_from_known_native_cli_outputs() {
        for (output, expected) in [
            ("2.1.223 (Claude Code)", "2.1.223"),
            ("codex-cli 0.146.1", "0.146.1"),
            ("grok 1.0.0 (3cd0d0cbce)", "1.0.0"),
        ] {
            assert_eq!(parse_version(output).as_deref(), Some(expected));
        }
    }

    #[test]
    fn parse_brew_list_versions_output_reads_installed_version() {
        assert_eq!(
            parse_brew_list_versions_output("ripgrep 14.1.1\n"),
            Some("14.1.1".to_string())
        );
        assert_eq!(
            parse_brew_list_versions_output("python@3.13 3.13.7 3.13.8\n"),
            Some("3.13.8".to_string())
        );
        assert_eq!(parse_brew_list_versions_output("ripgrep\n"), None);
    }

    #[test]
    fn parse_brew_desc_output_reads_description() {
        assert_eq!(
            parse_brew_desc_output("ripgrep: Search tool like grep and The Silver Searcher\n"),
            Some("Search tool like grep and The Silver Searcher".to_string())
        );
        assert_eq!(parse_brew_desc_output("ripgrep:"), None);
        assert_eq!(parse_brew_desc_output(""), None);
    }

    #[test]
    fn npm_list_output_discovers_top_level_packages_and_bins() {
        let dir = tempfile::tempdir().unwrap();
        let node_modules = dir.path().join("node_modules");
        let bin = dir.path().join("bin");
        let typescript = node_modules.join("typescript");
        let scoped = node_modules.join("@scope").join("pkg");
        fs::create_dir_all(&typescript).unwrap();
        fs::create_dir_all(&scoped).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            typescript.join("package.json"),
            r#"{"name":"typescript","version":"5.4.0","description":"TypeScript","bin":{"tsc":"./bin/tsc","tsserver":"./bin/tsserver"}}"#,
        )
        .unwrap();
        fs::write(
            scoped.join("package.json"),
            r#"{"name":"@scope/pkg","version":"1.0.0","description":"Scoped CLI","bin":"./cli.js"}"#,
        )
        .unwrap();

        let tools = npm_tools_from_list_output(
            &node_modules,
            &bin,
            r#"{"dependencies":{"typescript":{"version":"5.4.0"},"@scope/pkg":{"version":"1.0.0"}}}"#,
        );

        assert_eq!(tools.len(), 2);
        assert!(tools.iter().any(|tool| {
            tool.id == "typescript"
                && tool.manager == PackageManager::Npm
                && tool.package_name.as_deref() == Some("typescript")
                && tool.current_version.as_deref() == Some("5.4.0")
                && tool.description.as_deref() == Some("TypeScript")
                && tool.detected_path == shim_path(&bin, "tsc").to_string_lossy().as_ref()
                && tool.bundled_tool_ids == vec!["tsserver".to_string()]
        }));
        assert!(tools.iter().any(|tool| {
            tool.id == "pkg"
                && tool.package_name.as_deref() == Some("@scope/pkg")
                && tool.current_version.as_deref() == Some("1.0.0")
                && tool.description.as_deref() == Some("Scoped CLI")
                && tool.detected_path == shim_path(&bin, "pkg").to_string_lossy().as_ref()
        }));
    }

    #[test]
    #[cfg(not(windows))]
    fn discover_npm_tools_uses_global_bin_dir_not_node_modules_parent() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let command_dir = dir.path().join("commands");
        let prefix = dir.path().join("homebrew");
        let node_modules = prefix.join("lib").join("node_modules");
        let bin = prefix.join("bin");
        let package = node_modules.join("my-tool");
        fs::create_dir_all(&command_dir).unwrap();
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"my-tool","version":"1.2.3","description":"My tool","bin":{"my-tool":"./cli.js"}}"#,
        )
        .unwrap();
        write_executable(&bin.join("my-tool"), b"#!/bin/sh\n");

        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "root -g") printf '%s\n' '{}' ;;
  "prefix -g") printf '%s\n' '{}' ;;
  "ls -g")
    cat <<'JSON'
{{"dependencies":{{"my-tool":{{"version":"1.2.3"}}}}}}
JSON
    ;;
  *) exit 1 ;;
esac
"#,
            node_modules.display(),
            prefix.display()
        );
        write_executable(&command_dir.join("npm"), script.as_bytes());
        let _path = PathEnvGuard::prepend(&command_dir);

        let tools = discover_npm_tools();

        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].detected_path,
            bin.join("my-tool").to_string_lossy().as_ref()
        );
        assert_eq!(tools[0].manager, PackageManager::Npm);
    }

    #[test]
    #[cfg(not(windows))]
    fn discover_npm_tools_falls_back_to_prefix_when_shim_is_not_in_bin_subdir() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let command_dir = dir.path().join("commands");
        let prefix = dir.path().join("AppData").join("Roaming").join("npm");
        let node_modules = prefix.join("node_modules");
        let package = node_modules.join("my-tool");
        fs::create_dir_all(&command_dir).unwrap();
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(prefix.join("bin")).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"my-tool","version":"1.2.3","description":"My tool","bin":{"my-tool":"./cli.js"}}"#,
        )
        .unwrap();
        write_executable(&prefix.join("my-tool"), b"#!/bin/sh\n");

        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "root -g") printf '%s\n' '{}' ;;
  "bin -g") exit 1 ;;
  "prefix -g") printf '%s\n' '{}' ;;
  "ls -g")
    cat <<'JSON'
{{"dependencies":{{"my-tool":{{"version":"1.2.3"}}}}}}
JSON
    ;;
  *) exit 1 ;;
esac
"#,
            node_modules.display(),
            prefix.display()
        );
        write_executable(&command_dir.join("npm"), script.as_bytes());
        let _path = PathEnvGuard::prepend(&command_dir);

        let tools = discover_npm_tools();

        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].detected_path,
            prefix.join("my-tool").to_string_lossy().as_ref()
        );
        assert_eq!(tools[0].manager, PackageManager::Npm);
    }

    #[test]
    #[cfg(not(windows))]
    fn discover_pnpm_tools_uses_global_bin_dir_not_node_modules_parent() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let command_dir = dir.path().join("commands");
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let node_modules = pnpm_home.join("global").join("5").join("node_modules");
        let bin = pnpm_home.join("bin");
        let package = node_modules.join("@scope").join("my-tool");
        fs::create_dir_all(&command_dir).unwrap();
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"@scope/my-tool","version":"2.3.4","description":"My pnpm tool","bin":{"my-tool":"./cli.js"}}"#,
        )
        .unwrap();
        write_executable(&bin.join("my-tool"), b"#!/bin/sh\n");

        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "root -g") printf '%s\n' '{}' ;;
  "bin -g") printf '%s\n' '{}' ;;
  "ls -g")
    cat <<'JSON'
[{{"name":"global","version":"0.0.0","dependencies":{{"@scope/my-tool":{{"version":"2.3.4"}}}}}}]
JSON
    ;;
  *) exit 1 ;;
esac
"#,
            node_modules.display(),
            bin.display()
        );
        write_executable(&command_dir.join("pnpm"), script.as_bytes());
        let _path = PathEnvGuard::prepend(&command_dir);

        let tools = discover_pnpm_tools();

        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].detected_path,
            bin.join("my-tool").to_string_lossy().as_ref()
        );
        assert_eq!(tools[0].manager, PackageManager::Pnpm);
    }

    #[test]
    #[cfg(not(windows))]
    fn discover_pnpm_tools_falls_back_to_pnpm_home_when_shim_is_not_in_bin_subdir() {
        let _guard = ENV_LOCK.lock().unwrap();
        let dir = tempfile::tempdir().unwrap();
        let command_dir = dir.path().join("commands");
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let node_modules = pnpm_home.join("global").join("5").join("node_modules");
        let bin = pnpm_home.join("bin");
        let package = node_modules.join("typescript");
        fs::create_dir_all(&command_dir).unwrap();
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"typescript","version":"5.9.3","description":"TypeScript","bin":{"tsc":"./bin/tsc"}}"#,
        )
        .unwrap();
        write_executable(&pnpm_home.join("tsc"), b"#!/bin/sh\n");

        let script = format!(
            r#"#!/bin/sh
case "$1 $2" in
  "root -g") printf '%s\n' '{}' ;;
  "bin -g") exit 1 ;;
  "config get") printf 'undefined\n' ;;
  "ls -g")
    cat <<'JSON'
[{{"name":"global","version":"0.0.0","dependencies":{{"typescript":{{"version":"5.9.3"}}}}}}]
JSON
    ;;
  *) exit 1 ;;
esac
"#,
            node_modules.display()
        );
        write_executable(&command_dir.join("pnpm"), script.as_bytes());
        let _path = PathEnvGuard::prepend(&command_dir);

        let tools = discover_pnpm_tools();

        assert_eq!(tools.len(), 1);
        assert_eq!(
            tools[0].detected_path,
            pnpm_home.join("tsc").to_string_lossy().as_ref()
        );
        assert_eq!(tools[0].manager, PackageManager::Pnpm);
    }

    #[test]
    fn npm_list_output_merges_npm_and_npx_from_same_package() {
        let dir = tempfile::tempdir().unwrap();
        let node_modules = dir.path().join("node_modules");
        let bin = dir.path().join("bin");
        let npm = node_modules.join("npm");
        fs::create_dir_all(&npm).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            npm.join("package.json"),
            r#"{"name":"npm","version":"11.14.1","description":"a package manager for JavaScript","bin":{"npm":"./bin/npm-cli.js","npx":"./bin/npx-cli.js"}}"#,
        )
        .unwrap();

        let tools = npm_tools_from_list_output(
            &node_modules,
            &bin,
            r#"{"dependencies":{"npm":{"version":"11.14.1"}}}"#,
        );

        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].id, "npm");
        assert_eq!(tools[0].manager, PackageManager::Npm);
        assert_eq!(tools[0].package_name.as_deref(), Some("npm"));
        assert_eq!(tools[0].current_version.as_deref(), Some("11.14.1"));
        assert_eq!(
            tools[0].description.as_deref(),
            Some("a package manager for JavaScript")
        );
        assert_eq!(
            tools[0].detected_path,
            shim_path(&bin, "npm").to_string_lossy().as_ref()
        );
        assert_eq!(tools[0].bundled_tool_ids, vec!["npx".to_string()]);
    }

    #[test]
    fn npm_list_output_returns_empty_for_invalid_json() {
        let dir = tempfile::tempdir().unwrap();

        let tools = npm_tools_from_list_output(dir.path(), dir.path(), "{not-json");

        assert!(tools.is_empty());
    }

    #[test]
    fn pnpm_list_output_uses_array_shape() {
        let dir = tempfile::tempdir().unwrap();
        let node_modules = dir.path().join("node_modules");
        let bin = dir.path().join("bin");
        let package = node_modules.join("@mermaid-js").join("mermaid-cli");
        fs::create_dir_all(&package).unwrap();
        fs::create_dir_all(&bin).unwrap();
        fs::write(
            package.join("package.json"),
            r#"{"name":"@mermaid-js/mermaid-cli","version":"11.0.0","description":"Mermaid CLI","bin":{"mmdc":"./src/cli.js"}}"#,
        )
        .unwrap();

        let tools = pnpm_tools_from_list_output(
            &node_modules,
            &bin,
            r#"[{"name":"global","version":"0.0.0","dependencies":{"@mermaid-js/mermaid-cli":{"version":"11.0.0"}}}]"#,
        );

        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].id, "mmdc");
        assert_eq!(tools[0].manager, PackageManager::Pnpm);
        assert_eq!(
            tools[0].package_name.as_deref(),
            Some("@mermaid-js/mermaid-cli")
        );
        assert_eq!(tools[0].current_version.as_deref(), Some("11.0.0"));
        assert_eq!(tools[0].description.as_deref(), Some("Mermaid CLI"));
    }

    #[test]
    fn pnpm_list_output_returns_empty_without_dependencies() {
        let dir = tempfile::tempdir().unwrap();

        assert!(pnpm_tools_from_list_output(dir.path(), dir.path(), "[]").is_empty());
        assert!(
            pnpm_tools_from_list_output(dir.path(), dir.path(), r#"[{"name":"global"}]"#)
                .is_empty()
        );
    }

    #[test]
    fn console_script_names_parses_entry_points_txt() {
        let content = "[console_scripts]\nbdc = bruce_doc_converter.cli:main\nmarkitdown = markitdown.__main__:main\n\n[other_section]\nsomething = else\n";
        let names = console_script_names(content);
        assert_eq!(names, vec!["bdc", "markitdown"]);
    }

    #[test]
    fn console_script_names_returns_empty_when_no_console_scripts_section() {
        let content = "[gui_scripts]\napp = myapp:main\n";
        assert!(console_script_names(content).is_empty());
    }

    #[test]
    fn pip_tools_from_dist_info_discovers_console_scripts() {
        let dir = tempfile::tempdir().unwrap();
        let site_packages = dir.path().join("site-packages");
        let scripts = dir.path().join("Scripts");
        let dist_info = site_packages.join("bruce_doc_converter-0.3.1.dist-info");
        fs::create_dir_all(&dist_info).unwrap();
        fs::create_dir_all(&scripts).unwrap();
        fs::write(
            dist_info.join("entry_points.txt"),
            "[console_scripts]\nbdc = bruce_doc_converter.cli:main\n",
        )
        .unwrap();
        fs::write(
            dist_info.join("METADATA"),
            "Name: bruce-doc-converter\nVersion: 0.3.1\nSummary: Document converter\n",
        )
        .unwrap();

        #[cfg(windows)]
        let script_path = {
            fs::write(scripts.join("bdc.exe"), b"").unwrap();
            scripts.join("bdc.exe")
        };
        #[cfg(not(windows))]
        let script_path = {
            write_executable(&scripts.join("bdc"), b"#!/bin/sh\n");
            scripts.join("bdc")
        };

        let tools = pip_tools_from_dist_info(&site_packages, &[scripts]);

        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].id, "bdc");
        assert_eq!(
            tools[0].package_name.as_deref(),
            Some("bruce-doc-converter")
        );
        assert_eq!(tools[0].current_version.as_deref(), Some("0.3.1"));
        assert_eq!(tools[0].description.as_deref(), Some("Document converter"));
        assert_eq!(
            tools[0].detected_path,
            script_path.to_string_lossy().as_ref()
        );
    }

    #[test]
    fn pip_tools_from_dist_info_skips_packages_without_entry_points_file() {
        let dir = tempfile::tempdir().unwrap();
        let site_packages = dir.path().join("site-packages");
        let dist_info = site_packages.join("requests-2.28.0.dist-info");
        fs::create_dir_all(&dist_info).unwrap();
        fs::write(
            dist_info.join("METADATA"),
            "Name: requests\nVersion: 2.28.0\n",
        )
        .unwrap();

        let tools = pip_tools_from_dist_info(&site_packages, &[]);
        assert!(tools.is_empty());
    }

    #[test]
    fn pip_tools_from_dist_info_skips_scripts_missing_from_disk() {
        let dir = tempfile::tempdir().unwrap();
        let site_packages = dir.path().join("site-packages");
        let dist_info = site_packages.join("ghost_tool-1.0.0.dist-info");
        fs::create_dir_all(&dist_info).unwrap();
        fs::write(
            dist_info.join("entry_points.txt"),
            "[console_scripts]\nghost = ghost_tool:main\n",
        )
        .unwrap();
        fs::write(
            dist_info.join("METADATA"),
            "Name: ghost-tool\nVersion: 1.0.0\n",
        )
        .unwrap();

        let tools = pip_tools_from_dist_info(&site_packages, &[dir.path().to_path_buf()]);
        assert!(tools.is_empty());
    }

    #[test]
    fn collect_python_site_packages_under_finds_python_version_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let python_dir = dir.path().join("Python");
        let py313_site = python_dir
            .join("Python313")
            .join("Lib")
            .join("site-packages");
        let py314_site = python_dir
            .join("Python314")
            .join("Lib")
            .join("site-packages");
        let other_dir = python_dir.join("other").join("Lib").join("site-packages");
        fs::create_dir_all(&py313_site).unwrap();
        fs::create_dir_all(&py314_site).unwrap();
        fs::create_dir_all(&other_dir).unwrap();

        let mut out = Vec::new();
        collect_python_site_packages_under(&python_dir, &["Lib", "site-packages"], &mut out);

        assert!(out.contains(&py313_site));
        assert!(out.contains(&py314_site));
        assert!(!out.contains(&other_dir));
    }

    #[test]
    fn brew_request_formulae_prefers_installed_on_request() {
        let calls = std::cell::RefCell::new(Vec::new());

        let formulae = brew_installed_on_request_formulae_with(|args| {
            calls
                .borrow_mut()
                .push(args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
            if args == ["list", "--formula", "--installed-on-request"] {
                Some("ripgrep\npandoc\n".to_string())
            } else {
                panic!("brew leaves should not be called when installed-on-request succeeds");
            }
        });

        assert_eq!(
            formulae,
            Some(
                ["ripgrep".to_string(), "pandoc".to_string()]
                    .into_iter()
                    .collect()
            )
        );
        assert_eq!(
            calls.into_inner(),
            vec![vec![
                "list".to_string(),
                "--formula".to_string(),
                "--installed-on-request".to_string()
            ]]
        );
    }

    #[test]
    fn brew_request_formulae_falls_back_to_leaves() {
        let calls = std::cell::RefCell::new(Vec::new());

        let formulae = brew_installed_on_request_formulae_with(|args| {
            calls
                .borrow_mut()
                .push(args.iter().map(|arg| arg.to_string()).collect::<Vec<_>>());
            if args == ["list", "--formula", "--installed-on-request"] {
                None
            } else if args == ["leaves"] {
                Some("node\n".to_string())
            } else {
                None
            }
        });

        assert_eq!(formulae, Some(["node".to_string()].into_iter().collect()));
        assert_eq!(calls.into_inner().len(), 2);
    }

    #[test]
    fn brew_tools_are_discovered_from_formula_file_lists() {
        let dir = tempfile::tempdir().unwrap();
        let homebrew = dir.path().join("opt").join("homebrew");
        let rg = homebrew
            .join("Cellar")
            .join("ripgrep")
            .join("14.1.1")
            .join("bin")
            .join(if cfg!(windows) { "rg.cmd" } else { "rg" });
        let fd = homebrew
            .join("Cellar")
            .join("fd")
            .join("10.0.0")
            .join("bin")
            .join(if cfg!(windows) { "fd.cmd" } else { "fd" });
        let dependency = homebrew
            .join("Cellar")
            .join("openssl@3")
            .join("3.5.4")
            .join("bin")
            .join(if cfg!(windows) {
                "openssl.cmd"
            } else {
                "openssl"
            });
        write_executable(&rg, b"#!/bin/sh\n");
        write_executable(&fd, b"#!/bin/sh\n");
        write_executable(&dependency, b"#!/bin/sh\n");
        let formulae = ["ripgrep".to_string(), "fd".to_string()]
            .into_iter()
            .collect::<HashSet<_>>();

        let tools = brew_tools_from_formulae_with(&formulae, |args| match args {
            ["list", "--formula", "ripgrep"] => Some(format!(
                "{}\n{}/README.md\n",
                rg.to_string_lossy(),
                rg.parent().unwrap().parent().unwrap().to_string_lossy()
            )),
            ["list", "--formula", "fd"] => Some(fd.to_string_lossy().to_string()),
            // batch versions call (no formula name)
            ["list", "--versions"] => Some("ripgrep 14.1.1\nfd 10.0.0\n".to_string()),
            // batch desc call (all formulas in one call)
            ["desc", "--formula", ..] => {
                Some("ripgrep: Search tool\nfd: Find entries\n".to_string())
            }
            _ => None,
        });

        let ids = tools
            .iter()
            .map(|tool| tool.id.as_str())
            .collect::<HashSet<_>>();
        assert_eq!(ids, ["rg", "fd"].into_iter().collect());
        assert!(!tools
            .iter()
            .any(|tool| tool.detected_path == dependency.to_string_lossy().as_ref()));
        assert!(tools.iter().any(|tool| {
            tool.id == "rg"
                && tool.manager == PackageManager::Brew
                && tool.package_name.as_deref() == Some("ripgrep")
                && tool.current_version.as_deref() == Some("14.1.1")
                && tool.description.as_deref() == Some("Search tool")
                && tool.detected_path == rg.to_string_lossy().as_ref()
        }));
    }

    #[test]
    fn brew_tools_merge_multiple_binaries_from_same_formula() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir.path().join("prefix");
        let bin_dir = prefix.join("bin");
        let cellar_bin = prefix
            .join("Cellar")
            .join("ffmpeg")
            .join("8.1_1")
            .join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&cellar_bin).unwrap();

        let ffmpeg_bin = cellar_bin.join(test_executable_name("ffmpeg"));
        let ffplay_bin = cellar_bin.join(test_executable_name("ffplay"));
        let ffprobe_bin = cellar_bin.join(test_executable_name("ffprobe"));
        write_executable(&ffmpeg_bin, b"#!/bin/sh\n");
        write_executable(&ffplay_bin, b"#!/bin/sh\n");
        write_executable(&ffprobe_bin, b"#!/bin/sh\n");

        let ffmpeg_link = bin_dir.join(test_executable_name("ffmpeg"));
        let ffplay_link = bin_dir.join(test_executable_name("ffplay"));
        let ffprobe_link = bin_dir.join(test_executable_name("ffprobe"));

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&ffmpeg_bin, &ffmpeg_link).unwrap();
            std::os::unix::fs::symlink(&ffplay_bin, &ffplay_link).unwrap();
            std::os::unix::fs::symlink(&ffprobe_bin, &ffprobe_link).unwrap();
        }
        #[cfg(windows)]
        {
            if std::os::windows::fs::symlink_file(&ffmpeg_bin, &ffmpeg_link).is_err() {
                return;
            }
            let _ = std::os::windows::fs::symlink_file(&ffplay_bin, &ffplay_link);
            let _ = std::os::windows::fs::symlink_file(&ffprobe_bin, &ffprobe_link);
        }

        let prefix_str = prefix.to_string_lossy().to_string();
        let formulae = ["ffmpeg".to_string()].into_iter().collect::<HashSet<_>>();

        let tools = brew_tools_from_formulae_with(&formulae, |args| match args {
            ["--prefix"] => Some(prefix_str.clone()),
            ["--prefix", "ffmpeg"] => {
                Some(cellar_bin.parent().unwrap().to_string_lossy().to_string())
            }
            ["list", "--versions"] => Some("ffmpeg 8.1_1\n".to_string()),
            ["desc", "--formula", ..] => {
                Some("ffmpeg: Play, record, convert, and stream audio and video\n".to_string())
            }
            _ => None,
        });

        assert_eq!(tools.len(), 1);
        let merged = &tools[0];
        assert_eq!(merged.id, "ffmpeg");
        assert_eq!(merged.manager, PackageManager::Brew);
        assert_eq!(merged.package_name.as_deref(), Some("ffmpeg"));
        assert_eq!(merged.current_version.as_deref(), Some("8.1_1"));
        assert_eq!(
            merged.description.as_deref(),
            Some("Play, record, convert, and stream audio and video")
        );
        assert_eq!(merged.detected_path, ffmpeg_bin.to_string_lossy().as_ref());
        assert_eq!(merged.bundled_tool_ids.len(), 2);
        assert!(merged.bundled_tool_ids.contains(&"ffplay".to_string()));
        assert!(merged.bundled_tool_ids.contains(&"ffprobe".to_string()));
    }

    #[test]
    fn brew_tools_fall_back_to_prefix_bin_when_file_list_has_no_executables() {
        let dir = tempfile::tempdir().unwrap();
        let prefix = dir
            .path()
            .join("opt")
            .join("homebrew")
            .join("Cellar")
            .join("pandoc")
            .join("3.7.0.2");
        let pandoc = prefix.join("bin").join(if cfg!(windows) {
            "pandoc.cmd"
        } else {
            "pandoc"
        });
        write_executable(&pandoc, b"#!/bin/sh\n");
        let formulae = ["pandoc".to_string()].into_iter().collect::<HashSet<_>>();

        let tools = brew_tools_from_formulae_with(&formulae, |args| match args {
            ["list", "--formula", "pandoc"] => Some(format!(
                "{}/INSTALL_RECEIPT.json\n",
                prefix.to_string_lossy()
            )),
            ["--prefix", "pandoc"] => Some(prefix.to_string_lossy().to_string()),
            ["list", "--versions", "pandoc"] => Some("pandoc 3.7.0.2\n".to_string()),
            ["desc", "--formula", "pandoc"] => Some("pandoc: Markup converter\n".to_string()),
            _ => None,
        });

        assert_eq!(tools.len(), 1);
        assert_eq!(tools[0].id, "pandoc");
        assert_eq!(tools[0].detected_path, pandoc.to_string_lossy().as_ref());
        assert_eq!(tools[0].package_name.as_deref(), Some("pandoc"));
    }

    #[test]
    fn brew_metadata_parsers_match_homebrew_commands_used_by_scanner() {
        let version_output = "ffmpeg 8.1_1\n";
        let desc_output = "ffmpeg: Play, record, convert, and stream audio and video\n";

        assert_eq!(
            parse_brew_list_versions_output(version_output),
            Some("8.1_1".to_string())
        );
        assert_eq!(
            parse_brew_desc_output(desc_output),
            Some("Play, record, convert, and stream audio and video".to_string())
        );
    }

    #[test]
    fn tool_id_strips_extension_on_windows() {
        assert_eq!(
            tool_id_from_path(std::path::Path::new("bruce-doc-converter.cmd")),
            "bruce-doc-converter"
        );
        assert_eq!(
            tool_id_from_path(std::path::Path::new("pandoc.exe")),
            "pandoc"
        );
        assert_eq!(tool_id_from_path(std::path::Path::new("mmdc")), "mmdc");
    }

    #[test]
    fn supported_cli_path_rejects_windows_system_binaries() {
        let path = std::path::Path::new(r"C:\Windows\System32\WerFault.exe");
        assert!(!is_supported_cli_path(path));
    }

    #[test]
    fn scan_path_only_returns_supported_cli_locations() {
        let dir = tempfile::tempdir().unwrap();
        let unsupported = dir.path().join("WerFault.exe");
        write_executable(&unsupported, b"");

        let supported_dir = tempfile::tempdir().unwrap();
        let supported_root = supported_dir
            .path()
            .join("AppData")
            .join("Roaming")
            .join("npm");
        fs::create_dir_all(&supported_root).unwrap();
        let supported = supported_root.join("bruce-doc-converter.cmd");
        write_executable(&supported, b"@echo off\r\necho 1.0.0\r\n");

        let found = scan_path_dirs_for_supported_executables(vec![
            dir.path().to_path_buf(),
            supported_root.clone(),
        ]);

        assert_eq!(found, vec![supported]);
    }

    #[test]
    fn scan_path_dedupes_pip_aliases_per_python_environment() {
        let dir = tempfile::tempdir().unwrap();
        let py314_scripts = dir.path().join("Python314").join("Scripts");
        let py313_scripts = dir.path().join("Python313").join("Scripts");
        fs::create_dir_all(&py314_scripts).unwrap();
        fs::create_dir_all(&py313_scripts).unwrap();

        for name in ["pip.exe", "pip3.exe", "pip3.14.exe"] {
            write_executable(&py314_scripts.join(name), b"");
        }
        for name in ["pip3.exe", "pip3.13.exe"] {
            write_executable(&py313_scripts.join(name), b"");
        }

        let found = scan_path_dirs_for_supported_executables(vec![
            py314_scripts.clone(),
            py313_scripts.clone(),
        ]);
        let file_names = found
            .iter()
            .map(|path| path.file_name().unwrap().to_string_lossy().to_string())
            .collect::<Vec<_>>();

        assert_eq!(found.len(), 2);
        assert!(found.contains(&py314_scripts.join("pip.exe")));
        assert!(found.contains(&py313_scripts.join("pip3.exe")));
        assert!(!file_names.iter().any(|name| name == "pip3.13.exe"));
    }

    #[test]
    fn filters_brew_executables_to_installed_on_request_formulae() {
        let paths = vec![
            PathBuf::from("/opt/homebrew/Cellar/ripgrep/14.1.1/bin/rg"),
            PathBuf::from("/opt/homebrew/Cellar/openssl@3/3.5.4/bin/openssl"),
            PathBuf::from("/Users/example/.local/bin/bdc"),
        ];
        let installed_on_request = ["ripgrep".to_string()].into_iter().collect();

        let found =
            filter_brew_executables_to_installed_on_request(paths, Some(&installed_on_request));

        assert_eq!(
            found,
            vec![
                PathBuf::from("/opt/homebrew/Cellar/ripgrep/14.1.1/bin/rg"),
                PathBuf::from("/Users/example/.local/bin/bdc"),
            ]
        );
    }

    #[test]
    fn filter_brew_executables_drops_unresolved_brew_paths_when_filter_available() {
        let paths = vec![
            PathBuf::from("/opt/homebrew/bin/not-a-cellar-link"),
            PathBuf::from("/Users/example/.local/bin/bdc"),
        ];
        let installed_on_request = ["ripgrep".to_string()].into_iter().collect();

        let found =
            filter_brew_executables_to_installed_on_request(paths, Some(&installed_on_request));

        assert_eq!(found, vec![PathBuf::from("/Users/example/.local/bin/bdc")]);
    }

    #[test]
    fn brew_formula_name_from_path_resolves_opt_homebrew_symlink() {
        let dir = tempfile::tempdir().unwrap();
        let homebrew = dir.path().join("opt").join("homebrew");
        let bin = homebrew.join("bin");
        let cellar_bin = homebrew
            .join("Cellar")
            .join("ripgrep")
            .join("14.1.1")
            .join("bin");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&cellar_bin).unwrap();
        let target = cellar_bin.join("rg");
        write_executable(&target, b"#!/bin/sh\n");
        let link = bin.join("rg");

        #[cfg(unix)]
        std::os::unix::fs::symlink(&target, &link).unwrap();
        #[cfg(windows)]
        {
            if let Err(err) = std::os::windows::fs::symlink_file(&target, &link) {
                if err.raw_os_error() == Some(1314) {
                    return;
                }
                panic!("failed to create symlink: {err}");
            }
        }

        assert_eq!(
            brew_formula_name_from_path(&link),
            Some("ripgrep".to_string())
        );
    }

    #[test]
    fn common_cli_search_dirs_include_macos_and_user_bins() {
        let home = PathBuf::from("/Users/example");
        let dirs = common_cli_search_dirs(Some(home.clone()));
        assert!(dirs.contains(&PathBuf::from("/opt/homebrew/bin")));
        assert!(dirs.contains(&PathBuf::from("/usr/local/bin")));
        assert!(dirs.contains(&home.join(".local").join("bin")));
        assert!(dirs.contains(&home.join("AppData").join("Local").join("pnpm")));
    }

    #[cfg(windows)]
    #[test]
    fn scanner_subprocesses_are_configured_without_console_windows() {
        let scanner_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(file!());
        let scanner_source = fs::read_to_string(&scanner_path).unwrap();
        let production_source = scanner_source.split("#[cfg(test)]").next().unwrap();
        let process_source =
            fs::read_to_string(scanner_path.parent().unwrap().join("process.rs")).unwrap();

        assert!(production_source.contains("super::process::run_command_timeout_sync"));
        assert!(production_source.contains("super::process::run_std_command_timeout"));
        assert!(process_source.contains("CREATE_NO_WINDOW"));
        assert!(process_source.contains(".creation_flags(CREATE_NO_WINDOW)"));
    }

    #[cfg(windows)]
    #[test]
    fn detect_version_does_not_execute_windows_cmd_shim() {
        let dir = tempfile::tempdir().unwrap();
        let npm_root = dir.path().join("AppData").join("Roaming").join("npm");
        fs::create_dir_all(&npm_root).unwrap();
        let marker = dir.path().join("executed.txt");
        let shim = npm_root.join("suspicious.cmd");
        fs::write(
            &shim,
            format!(
                "@echo off\r\necho executed > \"{}\"\r\necho 9.9.9\r\n",
                marker.display()
            ),
        )
        .unwrap();

        assert_eq!(detect_version(&shim), None);
        assert!(!marker.exists());
    }

    #[cfg(windows)]
    #[test]
    fn resolve_description_does_not_execute_windows_cmd_shim() {
        let dir = tempfile::tempdir().unwrap();
        let npm_root = dir.path().join("AppData").join("Roaming").join("npm");
        fs::create_dir_all(&npm_root).unwrap();
        let marker = dir.path().join("executed.txt");
        let shim = npm_root.join("suspicious.cmd");
        fs::write(
            &shim,
            format!(
                "@echo off\r\necho executed > \"{}\"\r\necho dangerous description\r\n",
                marker.display()
            ),
        )
        .unwrap();

        assert_eq!(resolve_description_for_path(&shim), None);
        assert!(!marker.exists());
    }

    #[test]
    fn detect_version_reads_npm_package_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let npm_root = dir.path().join("AppData").join("Roaming").join("npm");
        let package_root = npm_root.join("node_modules").join("my-tool");
        fs::create_dir_all(&package_root).unwrap();
        fs::write(
            package_root.join("package.json"),
            r#"{"name":"my-tool","version":"1.2.3"}"#,
        )
        .unwrap();
        let shim = npm_root.join("my-tool.cmd");
        fs::write(&shim, b"@echo off\r\necho should-not-run\r\n").unwrap();

        assert_eq!(detect_version(&shim), Some("1.2.3".to_string()));
    }

    #[test]
    fn detect_version_and_description_read_pnpm_global_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let bin = pnpm_home.join("bin");
        let package_root = pnpm_home
            .join("global")
            .join("5")
            .join("node_modules")
            .join("@scope")
            .join("my-tool");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&package_root).unwrap();
        fs::write(
            package_root.join("package.json"),
            r#"{"name":"@scope/my-tool","version":"2.3.4","description":"A pnpm CLI"}"#,
        )
        .unwrap();
        let shim = bin.join("my-tool");
        fs::write(&shim, b"#!/bin/sh\n").unwrap();

        assert_eq!(detect_version(&shim), Some("2.3.4".to_string()));
        assert_eq!(
            resolve_description_for_path(&shim),
            Some("A pnpm CLI".to_string())
        );
    }

    #[test]
    fn detect_version_reads_pnpm_package_from_virtual_store_shim() {
        let dir = tempfile::tempdir().unwrap();
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let bin = pnpm_home.join("bin");
        let node_modules = pnpm_home.join("global").join("5").join("node_modules");
        let package_root = node_modules.join("@scope").join("my-tool");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&package_root).unwrap();
        fs::write(
            package_root.join("package.json"),
            r#"{"name":"@scope/my-tool","version":"3.4.5"}"#,
        )
        .unwrap();
        let shim = bin.join("my-tool");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\nnode \"{}/.pnpm/@scope+my-tool@3.4.5/node_modules/@scope/my-tool/bin.js\"\n",
                node_modules.to_string_lossy()
            ),
        )
        .unwrap();

        assert_eq!(detect_version(&shim), Some("3.4.5".to_string()));
    }

    #[test]
    fn detect_version_reads_unscoped_pnpm_package_from_shim() {
        let dir = tempfile::tempdir().unwrap();
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let bin = pnpm_home.join("bin");
        let node_modules = pnpm_home.join("global").join("5").join("node_modules");
        let package_root = node_modules.join("typescript");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&package_root).unwrap();
        fs::write(
            package_root.join("package.json"),
            r#"{"name":"typescript","version":"5.9.3"}"#,
        )
        .unwrap();
        let shim = bin.join("tsserver");
        fs::write(
            &shim,
            format!(
                "#!/bin/sh\nnode \"{}/.pnpm/typescript@5.9.3/node_modules/typescript/bin/tsserver\"\n",
                node_modules.to_string_lossy()
            ),
        )
        .unwrap();

        assert_eq!(
            resolve_pnpm_package_name(&shim),
            Some("typescript".to_string())
        );
        assert_eq!(detect_version(&shim), Some("5.9.3".to_string()));
    }

    #[test]
    fn pnpm_home_from_bin_path_handles_known_layouts() {
        let dir = tempfile::tempdir().unwrap();

        let macos_home = dir.path().join("Library").join("pnpm");
        assert_eq!(
            pnpm_home_from_bin_path(&macos_home.join("bin").join("mmdc")),
            Some(macos_home)
        );

        let global_home = dir.path().join(".pnpm-global");
        assert_eq!(
            pnpm_home_from_bin_path(&global_home.join("bin").join("mmdc")),
            Some(global_home)
        );

        let roaming_home = dir.path().join("AppData").join("Roaming").join("pnpm");
        assert_eq!(
            pnpm_home_from_bin_path(&roaming_home.join("mmdc.cmd")),
            Some(roaming_home)
        );
    }

    #[test]
    fn pnpm_global_node_modules_roots_only_include_numeric_global_versions() {
        let dir = tempfile::tempdir().unwrap();
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let global = pnpm_home.join("global");
        fs::create_dir_all(global.join("5").join("node_modules")).unwrap();
        fs::create_dir_all(global.join("10").join("node_modules")).unwrap();
        fs::create_dir_all(global.join("latest").join("node_modules")).unwrap();
        fs::create_dir_all(global.join("5x").join("node_modules")).unwrap();
        fs::create_dir_all(pnpm_home.join("bin")).unwrap();

        let roots = pnpm_global_node_modules_roots(&pnpm_home.join("bin").join("mmdc"));

        assert!(roots.contains(&global.join("node_modules")));
        assert!(roots.contains(&global.join("5").join("node_modules")));
        assert!(roots.contains(&global.join("10").join("node_modules")));
        assert!(!roots.contains(&global.join("latest").join("node_modules")));
        assert!(!roots.contains(&global.join("5x").join("node_modules")));
    }

    #[test]
    fn detect_version_ignores_pnpm_packages_in_non_numeric_global_dirs() {
        let dir = tempfile::tempdir().unwrap();
        let pnpm_home = dir.path().join("Library").join("pnpm");
        let bin = pnpm_home.join("bin");
        let package_root = pnpm_home
            .join("global")
            .join("latest")
            .join("node_modules")
            .join("my-tool");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir_all(&package_root).unwrap();
        fs::write(
            package_root.join("package.json"),
            r#"{"name":"my-tool","version":"9.9.9"}"#,
        )
        .unwrap();
        let shim = bin.join("my-tool");
        fs::write(&shim, b"#!/bin/sh\n").unwrap();

        assert_eq!(detect_version(&shim), None);
    }

    #[test]
    fn detect_version_does_not_execute_pnpm_shim() {
        let dir = tempfile::tempdir().unwrap();
        let pnpm_home = dir.path().join("AppData").join("Local").join("pnpm");
        let bin = pnpm_home.join("bin");
        fs::create_dir_all(&bin).unwrap();
        let marker = dir.path().join("executed.txt");
        let shim = bin.join("suspicious.cmd");
        fs::write(
            &shim,
            format!(
                "@echo off\r\necho executed > \"{}\"\r\necho 9.9.9\r\n",
                marker.display()
            ),
        )
        .unwrap();

        assert_eq!(detect_version(&shim), None);
        assert!(!marker.exists());
    }

    #[test]
    fn detect_version_reads_pip_package_metadata() {
        let dir = tempfile::tempdir().unwrap();
        let scripts = dir.path().join("Python311").join("Scripts");
        let dist_info = scripts.join("my_tool-4.5.6.dist-info");
        fs::create_dir_all(&dist_info).unwrap();
        fs::write(scripts.join("my-tool.exe"), b"").unwrap();
        fs::write(
            dist_info.join("METADATA"),
            "Name: my-tool\nVersion: 4.5.6\n",
        )
        .unwrap();
        fs::write(dist_info.join("RECORD"), "my-tool.exe,,\n").unwrap();

        assert_eq!(
            detect_version(&scripts.join("my-tool.exe")),
            Some("4.5.6".to_string())
        );
    }

    #[test]
    fn detect_version_reads_pip_metadata_from_python_site_packages() {
        let dir = tempfile::tempdir().unwrap();
        let python_root = dir.path().join("Python314");
        let scripts = python_root.join("Scripts");
        let site_packages = python_root.join("Lib").join("site-packages");
        let dist_info = site_packages.join("bruce_doc_converter-0.1.2.dist-info");
        fs::create_dir_all(&scripts).unwrap();
        fs::create_dir_all(&dist_info).unwrap();
        fs::write(scripts.join("bdc.exe"), b"").unwrap();
        fs::write(
            dist_info.join("METADATA"),
            "Name: bruce-doc-converter\nVersion: 0.1.2\n",
        )
        .unwrap();
        fs::write(dist_info.join("RECORD"), "../../Scripts/bdc.exe,,\n").unwrap();
        fs::write(
            dist_info.join("entry_points.txt"),
            "[console_scripts]\nbdc = bruce_doc_converter.cli:main\n",
        )
        .unwrap();

        assert_eq!(
            detect_version(&scripts.join("bdc.exe")),
            Some("0.1.2".to_string())
        );
    }

    #[test]
    fn detect_version_reads_scoop_current_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let app = dir
            .path()
            .join("scoop")
            .join("apps")
            .join("ripgrep")
            .join("current");
        fs::create_dir_all(&app).unwrap();
        fs::write(app.join("manifest.json"), r#"{"version":"14.1.1"}"#).unwrap();

        let exe = app.join("rg.exe");
        fs::write(&exe, b"").unwrap();

        assert_eq!(detect_version(&exe), Some("14.1.1".to_string()));
    }

    #[test]
    fn detect_version_reads_choco_nuspec_version() {
        let dir = tempfile::tempdir().unwrap();
        let choco_root = dir.path().join("chocolatey");
        let bin_dir = choco_root.join("bin");
        let package_dir = choco_root.join("lib").join("ripgrep");
        let tools_dir = package_dir.join("tools");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::create_dir_all(&tools_dir).unwrap();
        let shim = bin_dir.join("rg.exe");
        fs::write(&shim, b"").unwrap();
        fs::write(tools_dir.join("rg.exe"), b"").unwrap();
        fs::write(
            package_dir.join("ripgrep.nuspec"),
            r#"<package><metadata><id>ripgrep</id><version>14.1.1</version></metadata></package>"#,
        )
        .unwrap();

        assert_eq!(detect_version(&shim), Some("14.1.1".to_string()));
    }

    #[test]
    fn resolve_pip_package_name_reads_console_script_owner() {
        let dir = tempfile::tempdir().unwrap();
        let python_root = dir.path().join("Python314");
        let scripts = python_root.join("Scripts");
        let site_packages = python_root.join("Lib").join("site-packages");
        let dist_info = site_packages.join("bruce_doc_converter-0.1.2.dist-info");
        fs::create_dir_all(&scripts).unwrap();
        fs::create_dir_all(&dist_info).unwrap();
        fs::write(scripts.join("bdc.exe"), b"").unwrap();
        fs::write(
            dist_info.join("METADATA"),
            "Name: bruce-doc-converter\nVersion: 0.1.2\n",
        )
        .unwrap();
        fs::write(dist_info.join("RECORD"), "../../Scripts/bdc.exe,,\n").unwrap();
        fs::write(
            dist_info.join("entry_points.txt"),
            "[console_scripts]\nbdc = bruce_doc_converter.cli:main\n",
        )
        .unwrap();

        assert_eq!(
            resolve_pip_package_name(&scripts.join("bdc.exe")),
            Some("bruce-doc-converter".to_string())
        );
    }

    #[cfg(windows)]
    #[test]
    fn extract_npm_package_from_unscoped_shim_stops_at_package_name() {
        let content = r#"@IF EXIST "%~dp0\node.exe" (
  "%~dp0\node.exe" "%~dp0\node_modules\typescript\bin\tsserver" %*
) ELSE (
  node "%~dp0\node_modules\typescript\bin\tsserver" %*
)"#;

        assert_eq!(
            extract_npm_package_from_shim(content),
            Some("typescript".to_string())
        );
    }

    #[cfg(windows)]
    #[test]
    fn extract_npm_package_from_scoped_shim_includes_scope() {
        let content = r#"@IF EXIST "%~dp0\node.exe" (
  "%~dp0\node.exe" "%~dp0\node_modules\@anthropic-ai\claude-code\cli.js" %*
) ELSE (
  node "%~dp0\node_modules\@anthropic-ai\claude-code\cli.js" %*
)"#;

        assert_eq!(
            extract_npm_package_from_shim(content),
            Some("@anthropic-ai/claude-code".to_string())
        );
    }

    #[test]
    fn pip_dep_name_extracts_package_from_requires_dist() {
        assert_eq!(pip_dep_name("numpy>=1.20"), "numpy");
        assert_eq!(pip_dep_name("requests [security] >=2.25"), "requests");
        assert_eq!(pip_dep_name("packaging"), "packaging");
        assert_eq!(
            pip_dep_name("typing_extensions; python_version < '3.10'"),
            "typing_extensions"
        );
        assert_eq!(
            pip_dep_name("importlib_metadata>=3.6; python_version < '3.10'"),
            "importlib_metadata"
        );
        assert_eq!(pip_dep_name(""), "");
    }

    #[test]
    fn pip_leaf_package_names_finds_top_level_packages() {
        let dir = tempfile::tempdir().unwrap();
        let sp = dir.path().join("site-packages");
        fs::create_dir_all(&sp).unwrap();

        // torch depends on numpy
        let torch = sp.join("torch-2.0.0.dist-info");
        fs::create_dir_all(&torch).unwrap();
        fs::write(
            torch.join("METADATA"),
            "Name: torch\nVersion: 2.0.0\nRequires-Dist: numpy>=1.20\n",
        )
        .unwrap();

        // numpy depends on nothing
        let numpy = sp.join("numpy-1.24.0.dist-info");
        fs::create_dir_all(&numpy).unwrap();
        fs::write(numpy.join("METADATA"), "Name: numpy\nVersion: 1.24.0\n").unwrap();

        // pip depends on nothing (but often depended on by others — test isolation ensures it's a leaf here)
        let pip = sp.join("pip-23.0.0.dist-info");
        fs::create_dir_all(&pip).unwrap();
        fs::write(pip.join("METADATA"), "Name: pip\nVersion: 23.0.0\n").unwrap();

        let leaves = pip_leaf_package_names(&[sp]);

        // numpy is required by torch → not a leaf
        assert!(!leaves.contains("numpy"));
        // torch is not required by anyone → leaf
        assert!(leaves.contains("torch"));
        // pip is not required by anyone (in this isolated test) → leaf
        assert!(leaves.contains("pip"));
    }

    #[test]
    fn is_pip_tool_visible_shows_leaf_and_self_named_tools() {
        let leaf_names = ["twine".to_string(), "numpy".to_string()]
            .into_iter()
            .collect::<HashSet<_>>();

        let tool = |id: &str, pkg: &str| LocalCliTool {
            id: id.to_string(),
            package_name: Some(pkg.to_string()),
            ..LocalCliTool::new(id, "", crate::models::PackageManager::Pip)
        };

        // twine is a leaf → visible
        assert!(is_pip_tool_visible(&tool("twine", "twine"), &leaf_names));
        // numpy is a leaf → its f2py tool is visible
        assert!(is_pip_tool_visible(&tool("f2py", "numpy"), &leaf_names));
        // pip is NOT a leaf, but id "pip" == package name "pip" → visible
        assert!(is_pip_tool_visible(&tool("pip", "pip"), &leaf_names));
        // bruce-doc-converter is not a leaf and id "bdc" ≠ "bruce-doc-converter" → hidden
        assert!(!is_pip_tool_visible(
            &tool("bdc", "bruce-doc-converter"),
            &leaf_names
        ));
    }

    #[test]
    fn detect_scoop_version_resolves_shim_file_and_apps_dir() {
        let temp = tempfile::tempdir().unwrap();
        let scoop_root = temp.path().join("scoop");
        let shims = scoop_root.join("shims");
        let app_current = scoop_root.join("apps").join("ripgrep").join("current");
        std::fs::create_dir_all(&shims).unwrap();
        std::fs::create_dir_all(&app_current).unwrap();

        let target_exe = app_current.join("rg.exe");
        std::fs::write(&target_exe, b"").unwrap();
        std::fs::write(app_current.join("manifest.json"), r#"{"version":"14.1.1"}"#).unwrap();

        let shim_exe = shims.join("rg.exe");
        std::fs::write(&shim_exe, b"").unwrap();
        std::fs::write(
            shims.join("rg.shim"),
            format!("path = {}\n", target_exe.display()),
        )
        .unwrap();

        assert_eq!(detect_scoop_version(&shim_exe).as_deref(), Some("14.1.1"));
    }

    #[test]
    fn extract_scoop_manifest_bins_includes_architecture_bins() {
        let manifest: serde_json::Value = serde_json::from_str(
            r#"{
                "architecture": {
                    "64bit": { "bin": [["tools/mytool.exe", "mt"]] },
                    "arm64": { "bin": "arm/mytool.exe" }
                }
            }"#,
        )
        .unwrap();
        let bins = extract_scoop_manifest_bins(&manifest);
        assert!(bins
            .iter()
            .any(|(rel, alias)| rel == "tools/mytool.exe" && alias.as_deref() == Some("mt")));
        assert!(bins.iter().any(|(rel, _)| rel == "arm/mytool.exe"));
    }
}
