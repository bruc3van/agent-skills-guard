//! 引用文件提取模块
//!
//! 从 Skill 内容中提取被引用的本地相对文件路径，支持 Markdown 链接、自然语言引用、
//! 执行型引用、@reference 指令、include/import/load 指令及本地 Python 模块 import。

use std::collections::{BTreeSet, HashSet};
use std::path::Path;

use lazy_regex::{lazy_regex, Lazy};
use regex::Regex;

static MD_LINK_RE: Lazy<Regex> = lazy_regex!(r#"\[.*?\]\(([^)]+)\)"#);
static NATURAL_LANG_RE: Lazy<Regex> =
    lazy_regex!(r#"(?i)(?:see|refer to|check|read)\s+[`"']?(\S+\.\w+)[`"']?"#);
static EXEC_REF_RE: Lazy<Regex> = lazy_regex!(r#"(?i)(?:run|execute|invoke)\s+(scripts/\S+)"#);
static AT_REFERENCE_RE: Lazy<Regex> = lazy_regex!(r#"@reference:\s*(.+)"#);
static INCLUDE_RE: Lazy<Regex> = lazy_regex!(r#"(?i)(?:include|import|load):\s*(.+)"#);
static PYTHON_IMPORT_RE: Lazy<Regex> = lazy_regex!(r#"(?m)^(?:from\s+(\S+)\s+)?import\s+(\S+)"#);

fn is_valid_file_ref(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return false;
    }
    let lower = trimmed.to_ascii_lowercase();
    if ["http://", "https://", "ftp://", "mailto:", "tel:", "data:"]
        .iter()
        .any(|prefix| lower.starts_with(prefix))
    {
        return false;
    }
    if trimmed.starts_with('#')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains("..")
        || Path::new(trimmed).is_absolute()
    {
        return false;
    }
    // 拦截 Windows 盘符绝对路径（在非 Windows 宿主上 Path::is_absolute 不会识别 C:\ 或 C:/）
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return false;
    }
    true
}

/// 枚举 Skill 根目录下的本地 Python 模块名与包目录名，直接替代硬编码标准库/第三方库排除表
fn collect_local_python_modules(dir: &Path) -> (HashSet<String>, HashSet<String>) {
    let mut py_files = HashSet::new();
    let mut pkg_dirs = HashSet::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let path = entry.path();
            if let Some(name) = entry.file_name().to_str() {
                if let Some(stem) = name.strip_suffix(".py") {
                    if ft.is_file() {
                        py_files.insert(stem.to_string());
                    }
                } else if ft.is_dir() && path.join("__init__.py").is_file() {
                    pkg_dirs.insert(name.to_string());
                }
            }
        }
    }
    (py_files, pkg_dirs)
}

pub fn extract_references(content: &str, skill_dir: Option<&Path>) -> Vec<String> {
    let mut results = BTreeSet::new();

    for re in [
        &*MD_LINK_RE,
        &*NATURAL_LANG_RE,
        &*EXEC_REF_RE,
        &*AT_REFERENCE_RE,
        &*INCLUDE_RE,
    ] {
        for cap in re.captures_iter(content) {
            let path = cap[1].trim();
            if is_valid_file_ref(path) {
                results.insert(path.to_string());
            }
        }
    }

    if let Some(dir) = skill_dir {
        let mut local_modules: Option<(HashSet<String>, HashSet<String>)> = None;
        for cap in PYTHON_IMPORT_RE.captures_iter(content) {
            let raw = cap.get(1).map(|m| m.as_str()).unwrap_or(&cap[2]);
            let module_name = raw.split('.').next().unwrap_or(raw);
            if module_name.is_empty() || module_name.contains(['/', '\\']) {
                continue;
            }
            let (py_files, pkg_dirs) =
                local_modules.get_or_insert_with(|| collect_local_python_modules(dir));
            if py_files.contains(module_name) {
                results.insert(format!("{module_name}.py"));
            }
            if pkg_dirs.contains(module_name) {
                results.insert(format!("{module_name}/__init__.py"));
            }
        }
    }

    results.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_markdown_links() {
        let content = "Please see [config.json](config.json) and [run script](scripts/run.sh).\nAlso check [docs](references/guide.md).";
        let refs = extract_references(content, None);
        assert!(refs.contains(&"config.json".to_string()));
        assert!(refs.contains(&"scripts/run.sh".to_string()));
        assert!(refs.contains(&"references/guide.md".to_string()));
    }

    #[test]
    fn test_markdown_links_exclude_urls() {
        let content = "[GitHub](https://github.com/example/repo)\n[Docs](http://docs.example.com)\n[FTP](ftp://files.example.com/data)\n[Anchor](#section)\n[Absolute](/absolute/path/to/file)";
        assert!(extract_references(content, None).is_empty());
    }

    #[test]
    fn test_natural_language_reference() {
        let content = "See config.yaml for details.\nRefer to scripts/helper.py for the helper.\nCheck `data.json`.\nRead 'references/api.md'.";
        let refs = extract_references(content, None);
        assert!(refs.contains(&"config.yaml".to_string()));
        assert!(refs.contains(&"scripts/helper.py".to_string()));
        assert!(refs.contains(&"data.json".to_string()));
        assert!(refs.contains(&"references/api.md".to_string()));
    }

    #[test]
    fn test_execution_and_directive_references() {
        let content = "Run scripts/build.sh\nExecute scripts/deploy.py --prod\nInvoke scripts/test_all.sh\n@reference: helpers/utils.py\ninclude: config/defaults.yaml\nimport: schemas/user.json\nload: templates/base.html";
        let refs = extract_references(content, None);
        for expected in [
            "scripts/build.sh",
            "scripts/deploy.py",
            "scripts/test_all.sh",
            "helpers/utils.py",
            "config/defaults.yaml",
            "schemas/user.json",
            "templates/base.html",
        ] {
            assert!(refs.contains(&expected.to_string()), "missing {expected}");
        }
    }

    #[test]
    fn test_python_import_local_module_and_external_excluded() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("my_helper.py"), "# helper").unwrap();
        fs::create_dir(dir.path().join("my_package")).unwrap();
        fs::write(dir.path().join("my_package/__init__.py"), "# init").unwrap();

        let content = "import my_helper\nfrom my_package import something\nimport os\nimport numpy\nfrom flask import Flask\n";
        let refs = extract_references(content, Some(dir.path()));
        assert_eq!(refs, vec!["my_helper.py", "my_package/__init__.py"]);
        assert!(
            extract_references("import os\nimport numpy\nimport unknown_module", None).is_empty()
        );
    }

    #[test]
    fn test_path_traversal_and_edge_cases() {
        let content = "[bad](../etc/passwd)\n[also bad](../../secret.json)\n@reference: ../../../outside/file.txt";
        assert!(extract_references(content, None).is_empty());
        assert!(!is_valid_file_ref(""));
        assert!(!is_valid_file_ref("   "));
        assert!(!is_valid_file_ref("../secret"));
        assert!(is_valid_file_ref("scripts/run.sh"));
    }

    #[test]
    fn test_results_are_sorted_and_deduplicated() {
        let refs = extract_references(
            "[b](scripts/build.sh)\n[a](config.json)\n[a2](config.json)",
            None,
        );
        assert_eq!(refs, vec!["config.json", "scripts/build.sh"]);
    }
}
