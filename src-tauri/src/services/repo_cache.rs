//! 仓库 zipball 解压缓存目录解析工具

use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// 查找 GitHub zipball 解压目录中的唯一仓库根目录（如 `{owner}-{repo}-{commit}/`）
pub fn find_repo_root(extract_dir: &Path) -> Result<PathBuf> {
    find_repo_root_with_error(extract_dir, "未找到仓库根目录")
}

pub fn find_repo_root_with_error(extract_dir: &Path, missing_err: &str) -> Result<PathBuf> {
    for entry in std::fs::read_dir(extract_dir).context("无法读取解压目录")? {
        let entry = entry.context("无法读取目录条目")?;
        if entry.file_type()?.is_dir() {
            return Ok(entry.path());
        }
    }
    anyhow::bail!("{missing_err}")
}
