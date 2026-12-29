use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManager {
    Npm,
    Pnpm,
    Pip,
    Brew,
    Scoop,
    Choco,
    Native,
    Unknown,
}

impl PackageManager {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::Pnpm => "pnpm",
            Self::Pip => "pip",
            Self::Brew => "brew",
            Self::Scoop => "scoop",
            Self::Choco => "choco",
            Self::Native => "native",
            Self::Unknown => "unknown",
        }
    }

    #[allow(clippy::should_implement_trait)]
    pub fn from_str(s: &str) -> Self {
        match s {
            "npm" => Self::Npm,
            "pnpm" => Self::Pnpm,
            "pip" => Self::Pip,
            "brew" => Self::Brew,
            "scoop" => Self::Scoop,
            "choco" => Self::Choco,
            "native" => Self::Native,
            _ => Self::Unknown,
        }
    }
}

pub fn detect_manager_from_path(path: &Path) -> PackageManager {
    // s is lowercased, so patterns below use lowercase even for mixed-case real paths
    // (e.g. "/usr/local/Cellar/" is matched as "/usr/local/cellar/")
    let s = path.to_string_lossy().to_lowercase();
    let s = s.replace('\\', "/");

    if s.contains("/appdata/local/pnpm/bin/")
        || s.contains("/appdata/local/pnpm/")
        || s.contains("/appdata/roaming/pnpm/")
        || s.contains("/library/pnpm/bin/")
        || s.contains("/.local/share/pnpm/bin/")
        || s.contains("/.pnpm-global/bin/")
    {
        return PackageManager::Pnpm;
    }

    if s.contains("/appdata/roaming/npm/")
        || s.contains("/.npm-global/bin/")
        || s.contains("/npm/bin/")
        || (s.contains("/node_modules/.bin/") && !s.contains("/local/"))
    {
        return PackageManager::Npm;
    }

    if s.contains("/opt/homebrew/")
        || s.contains("/usr/local/cellar/")
        || s.contains("/homebrew/cellar/")
    {
        return PackageManager::Brew;
    }

    if s.contains("/scoop/shims/") || s.contains("/scoop/apps/") {
        return PackageManager::Scoop;
    }

    if s.contains("/chocolatey/bin/") || s.contains("/choco/bin/") {
        return PackageManager::Choco;
    }

    if (s.contains("/scripts/") && (s.contains("python") || s.contains("/py")))
        || s.contains("/site-packages/")
    {
        return PackageManager::Pip;
    }

    PackageManager::Unknown
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalCliTool {
    pub id: String,
    pub detected_path: String,
    pub manager: PackageManager,
    pub current_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub last_checked: Option<String>,
    pub update_status: Option<String>,
    pub update_log: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub update_check_error: Option<String>,
    pub package_name: Option<String>,
    pub description: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub bundled_tool_ids: Vec<String>,
}

impl LocalCliTool {
    pub fn new(id: &str, detected_path: &str, manager: PackageManager) -> Self {
        Self {
            id: id.to_string(),
            detected_path: detected_path.to_string(),
            manager,
            current_version: None,
            latest_version: None,
            update_available: false,
            last_checked: None,
            update_status: None,
            update_log: None,
            update_check_error: None,
            package_name: None,
            description: None,
            bundled_tool_ids: Vec::new(),
        }
    }

    pub fn effective_package_name(&self) -> &str {
        self.package_name.as_deref().unwrap_or(self.id.as_str())
    }

    pub fn can_auto_update(&self) -> bool {
        self.manager != PackageManager::Unknown && self.package_name.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detect_manager_from_npm_path_windows() {
        let path =
            std::path::Path::new(r"C:\Users\user\AppData\Roaming\npm\bruce-doc-converter.cmd");
        assert_eq!(detect_manager_from_path(path), PackageManager::Npm);
    }

    #[test]
    fn detect_manager_from_pnpm_paths() {
        let windows_path = std::path::Path::new(r"C:\Users\user\AppData\Local\pnpm\bin\mmdc.cmd");
        assert_eq!(detect_manager_from_path(windows_path), PackageManager::Pnpm);

        let windows_home_path = std::path::Path::new(r"C:\Users\user\AppData\Local\pnpm\mmdc.cmd");
        assert_eq!(
            detect_manager_from_path(windows_home_path),
            PackageManager::Pnpm
        );

        let macos_path = std::path::Path::new("/Users/user/Library/pnpm/bin/mmdc");
        assert_eq!(detect_manager_from_path(macos_path), PackageManager::Pnpm);

        let linux_path = std::path::Path::new("/home/user/.local/share/pnpm/bin/mmdc");
        assert_eq!(detect_manager_from_path(linux_path), PackageManager::Pnpm);
    }

    #[test]
    fn detect_manager_does_not_match_arbitrary_pnpm_bin_segment() {
        let path = std::path::Path::new("/home/user/my-pnpm/bin/tool");
        assert_eq!(detect_manager_from_path(path), PackageManager::Unknown);
    }

    #[test]
    fn detect_manager_from_pip_path() {
        let path = std::path::Path::new(r"C:\Python311\Scripts\bruce-doc-converter.exe");
        assert_eq!(detect_manager_from_path(path), PackageManager::Pip);
    }

    #[test]
    fn detect_manager_from_brew_path() {
        let path = std::path::Path::new("/opt/homebrew/bin/pandoc");
        assert_eq!(detect_manager_from_path(path), PackageManager::Brew);
    }

    #[test]
    fn detect_manager_from_scoop_path() {
        let path = std::path::Path::new(r"C:\Users\user\scoop\shims\pandoc.exe");
        assert_eq!(detect_manager_from_path(path), PackageManager::Scoop);
    }

    #[test]
    fn detect_manager_unknown_for_system_path() {
        let path = std::path::Path::new("/usr/bin/git");
        assert_eq!(detect_manager_from_path(path), PackageManager::Unknown);
    }

    #[test]
    fn generic_local_bin_is_not_assumed_to_be_pip() {
        let path = std::path::Path::new("/home/user/.local/bin/claude");
        assert_eq!(detect_manager_from_path(path), PackageManager::Unknown);
    }
}
