use crate::models::Skill;
use crate::services::skill_manager::rename_with_retry;
use anyhow::{Context, Result};
use reqwest::Client;
use serde::Deserialize;
use std::fs::{self, File};
use std::io::Read;
#[cfg(test)]
use std::io::Write;
use std::path::{Path, PathBuf};
use zip::ZipArchive;

/// 下载压缩包的安全上限：100 MiB（压缩后大小）
const MAX_ARCHIVE_BYTES: u64 = 100 * 1024 * 1024;
/// 解压后的单文件、累计体积与条目数预算。归档内容会在安全扫描前落盘，
/// 因此不能只依赖压缩包大小限制。
const MAX_ARCHIVE_ENTRY_BYTES: u64 = 100 * 1024 * 1024;
const MAX_EXTRACTED_BYTES: u64 = 500 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 20_000;

/// GitHub 默认分支候选列表
pub const DEFAULT_BRANCHES: &[&str] = &["main", "master"];

/// 检查解压目标路径是否安全（无路径遍历）
fn is_safe_path(path: &Path, base: &Path) -> bool {
    // 规范化路径：处理 "."、连续分隔符等，但不解析符号链接
    fn normalize(p: &Path) -> PathBuf {
        let mut result = PathBuf::new();
        for component in p.components() {
            match component {
                std::path::Component::ParentDir => {
                    result.pop();
                }
                std::path::Component::CurDir => {}
                other => result.push(other),
            }
        }
        result
    }
    normalize(path).starts_with(normalize(base))
}

/// Cache cleanup may only remove a descendant of the dedicated repository cache.
pub(crate) fn repository_cache_cleanup_target(path: &Path, base: &Path) -> Result<PathBuf> {
    let base = base.canonicalize().context("CACHE_ROOT_UNAVAILABLE")?;
    let path = path.canonicalize().context("CACHE_PATH_UNAVAILABLE")?;
    if path == base || !path.starts_with(&base) {
        anyhow::bail!("UNAUTHORIZED_CACHE_REMOVAL: 路径不属于仓库缓存目录");
    }
    Ok(path)
}

/// 用同一文件系统中的 rename 提升已完整准备好的目录，并在失败时恢复旧目录。
pub(crate) fn promote_prepared_directory(prepared_dir: &Path, final_dir: &Path) -> Result<()> {
    let parent = final_dir.parent().context("无效的缓存目录")?;
    fs::create_dir_all(parent).context("无法创建缓存父目录")?;
    let backup_dir = parent.join(format!(
        ".{}.backup-{}",
        final_dir
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or("extracted"),
        uuid::Uuid::new_v4()
    ));

    let had_existing = final_dir.exists();
    if had_existing {
        rename_with_retry(final_dir, &backup_dir)
            .with_context(|| format!("无法备份旧缓存目录: {:?}", final_dir))?;
    }

    if let Err(promote_error) = rename_with_retry(prepared_dir, final_dir) {
        if had_existing {
            if let Err(restore_error) = rename_with_retry(&backup_dir, final_dir) {
                return Err(anyhow::anyhow!(
                    "无法提升新缓存目录: {}；同时无法恢复旧缓存: {}",
                    promote_error,
                    restore_error
                ));
            }
        }
        return Err(promote_error).context("无法原子替换仓库缓存目录");
    }

    if had_existing {
        if let Err(error) = fs::remove_dir_all(&backup_dir) {
            log::warn!("无法清理旧仓库缓存备份 {:?}: {}", backup_dir, error);
        }
    }
    Ok(())
}

/// GitHub Commit API 响应
#[derive(Debug, Deserialize)]
struct GitHubCommit {
    sha: String,
    #[allow(dead_code)]
    commit: GitHubCommitDetail,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitDetail {
    #[allow(dead_code)]
    author: GitHubCommitAuthor,
    #[allow(dead_code)]
    message: String,
}

#[derive(Debug, Deserialize)]
struct GitHubCommitAuthor {
    #[allow(dead_code)]
    name: String,
    #[allow(dead_code)]
    date: String,
}

/// SKILL.md 文件的 frontmatter
#[derive(Debug, Deserialize)]
struct SkillFrontmatter {
    name: String,
    description: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubRepositoryMetadata {
    default_branch: Option<String>,
}

pub struct GitHubService {
    client: Client,
    api_base: String,
}

fn push_unique_branch(branches: &mut Vec<String>, branch: &str) {
    let branch = branch.trim();
    if !branch.is_empty() && !branches.iter().any(|existing| existing == branch) {
        branches.push(branch.to_string());
    }
}

fn archive_branch_candidates(default_branch: Option<&str>) -> Vec<String> {
    let mut branches = Vec::new();

    if let Some(default_branch) = default_branch {
        push_unique_branch(&mut branches, default_branch);
    }

    for branch in DEFAULT_BRANCHES {
        push_unique_branch(&mut branches, branch);
    }

    branches
}

fn format_archive_download_error(errors: &[(String, String)]) -> String {
    if errors.is_empty() {
        return "所有分支均下载失败".to_string();
    }

    if errors.iter().all(|(_, error)| error.contains("404")) {
        return "PRIVATE_REPOSITORY_UNSUPPORTED".to_string();
    }

    let details = errors
        .iter()
        .map(|(branch, error)| format!("{}: {}", branch, error))
        .collect::<Vec<_>>()
        .join("; ");

    format!("尝试的分支均下载失败: {}", details)
}

pub enum ArchiveDownloadOutcome {
    NotModified {
        extract_dir: PathBuf,
        branch: String,
    },
    Downloaded {
        extract_dir: PathBuf,
        commit_sha: String,
        branch: String,
        etag: Option<String>,
    },
}

impl GitHubService {
    pub fn new() -> Self {
        let mut headers = reqwest::header::HeaderMap::new();
        if let Ok(token) = std::env::var("GITHUB_TOKEN") {
            let token = token.trim();
            if !token.is_empty() {
                if let Ok(mut val) =
                    reqwest::header::HeaderValue::from_str(&format!("Bearer {token}"))
                {
                    val.set_sensitive(true);
                    headers.insert(reqwest::header::AUTHORIZATION, val);
                }
            }
        }
        Self {
            client: Client::builder()
                .user_agent("agent-skills-guard")
                .default_headers(headers)
                .timeout(std::time::Duration::from_secs(30)) // 30秒超时
                .connect_timeout(std::time::Duration::from_secs(10)) // 10秒连接超时
                .build()
                .unwrap_or_else(|_| Client::new()),
            api_base: "https://api.github.com".to_string(),
        }
    }

    /// 下载文件内容（测试保留，用于验证流式下载限额）
    #[cfg(test)]
    pub async fn download_file(&self, download_url: &str) -> Result<Vec<u8>> {
        let response = self
            .client
            .get(download_url)
            .send()
            .await
            .context("网络请求失败，无法下载文件")?;

        let status = response.status();

        if !status.is_success() {
            match status.as_u16() {
                403 => {
                    if let Some(remaining) = response.headers().get("x-ratelimit-remaining") {
                        if remaining == "0" {
                            anyhow::bail!("GITHUB_RATE_LIMITED");
                        }
                    }
                    anyhow::bail!("GITHUB_REPO_FORBIDDEN");
                }
                404 => {
                    anyhow::bail!("GITHUB_REPO_NOT_FOUND: {}", download_url);
                }
                _ => {
                    anyhow::bail!("NETWORK_ERROR: HTTP {}", status);
                }
            }
        }

        const MAX_FILE_BYTES: usize = 2 * 1024 * 1024;
        let mut response = response;
        if response
            .content_length()
            .is_some_and(|n| n > MAX_FILE_BYTES as u64)
        {
            anyhow::bail!("DOWNLOAD_SIZE_LIMIT");
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response.chunk().await.context("读取文件内容失败")? {
            if bytes.len().saturating_add(chunk.len()) > MAX_FILE_BYTES {
                anyhow::bail!("DOWNLOAD_SIZE_LIMIT");
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }

    /// 解析 SKILL.md 的 frontmatter
    pub fn parse_skill_frontmatter(&self, content: &str) -> Result<(String, Option<String>)> {
        // 兼容 BOM 和前导空白（Windows 克隆常见）
        let content = content.trim_start_matches('\u{feff}').trim_start();

        // 查找 frontmatter 的边界（--- ... ---）
        let lines: Vec<&str> = content.lines().collect();

        if lines.is_empty() || lines[0] != "---" {
            anyhow::bail!("Invalid SKILL.md format: missing frontmatter");
        }

        // 找到第二个 "---"
        let end_index = lines
            .iter()
            .skip(1)
            .position(|&line| line == "---")
            .context("Invalid SKILL.md format: frontmatter not closed")?;

        // 提取 frontmatter 内容（跳过第一个 "---"）
        let frontmatter_lines = &lines[1..=end_index];
        let frontmatter_str = frontmatter_lines.join("\n");

        // 解析 YAML
        let frontmatter: SkillFrontmatter = serde_yaml::from_str(&frontmatter_str)
            .context("Failed to parse SKILL.md frontmatter as YAML")?;

        Ok((frontmatter.name, frontmatter.description))
    }

    /// 下载仓库压缩包并解压到本地缓存
    /// 返回值：(extract_dir, commit_sha)
    pub async fn download_repository_archive(
        &self,
        owner: &str,
        repo: &str,
        cache_base_dir: &Path,
    ) -> Result<(PathBuf, String)> {
        match self
            .download_repository_archive_conditional(owner, repo, cache_base_dir, None, None)
            .await?
        {
            ArchiveDownloadOutcome::Downloaded {
                extract_dir,
                commit_sha,
                ..
            } => Ok((extract_dir, commit_sha)),
            ArchiveDownloadOutcome::NotModified { extract_dir, .. } => {
                let commit_sha = self
                    .extract_commit_sha_from_cache(&extract_dir)
                    .unwrap_or_default();
                Ok((extract_dir, commit_sha))
            }
        }
    }

    /// 支持 ETag 条件请求 (`If-None-Match`) 与缓存默认分支的仓库压缩包下载，
    /// 解压与原子目录切换卸荷到 `spawn_blocking` 线程，避免阻塞 Tokio worker。
    pub async fn download_repository_archive_conditional(
        &self,
        owner: &str,
        repo: &str,
        cache_base_dir: &Path,
        cached_branch: Option<&str>,
        cached_etag: Option<&str>,
    ) -> Result<ArchiveDownloadOutcome> {
        let repo_cache_dir = cache_base_dir.join(format!("{}_{}", owner, repo));
        let extract_dir = repo_cache_dir.join("extracted");
        let repo_cache_dir_init = repo_cache_dir.clone();
        let extract_dir_init = extract_dir.clone();
        let has_valid_cache = tokio::task::spawn_blocking(move || -> Result<bool> {
            fs::create_dir_all(&repo_cache_dir_init).context("无法创建缓存目录")?;
            Ok(extract_dir_init.is_dir()
                && crate::services::repo_cache::find_repo_root(&extract_dir_init).is_ok()
                && extract_commit_sha_from_cache_static(&extract_dir_init).is_ok())
        })
        .await
        .map_err(|e| anyhow::anyhow!("缓存目录探测任务异常退出: {e}"))??;

        let normalized_cached_branch = cached_branch.map(str::trim).filter(|b| !b.is_empty());
        let used_cached_branch = normalized_cached_branch.is_some();
        let default_branch = match normalized_cached_branch {
            Some(b) => Some(b.to_string()),
            None => self.fetch_repository_default_branch(owner, repo).await?,
        };
        let mut branches = archive_branch_candidates(default_branch.as_deref());
        let mut errors = Vec::new();
        let mut response = None;
        let mut matched_branch = String::new();
        let mut tried_branches: Vec<String> = Vec::new();

        // 若缓存的默认分支已失效（全部 404），重新向 GitHub 查询最新默认分支并补试一次
        let mut refreshed_default_branch = false;
        let mut idx = 0usize;
        while idx < branches.len() {
            let branch = branches[idx].clone();
            idx += 1;
            if tried_branches.contains(&branch) {
                continue;
            }
            tried_branches.push(branch.clone());

            let url = format!(
                "{}/repos/{}/{}/zipball/{}",
                self.api_base, owner, repo, branch
            );
            log::info!("正在尝试下载仓库压缩包 (分支: {}): {}", branch, url);

            let mut req = self
                .client
                .get(&url)
                .timeout(std::time::Duration::from_secs(600));
            // 仅在当前请求分支与缓存分支一致且本地缓存完整时附加 ETag
            if has_valid_cache && normalized_cached_branch == Some(branch.as_str()) {
                if let Some(etag) = cached_etag.filter(|e| !e.trim().is_empty()) {
                    req = req.header(reqwest::header::IF_NONE_MATCH, etag);
                }
            }

            match req.send().await {
                Ok(resp) => {
                    self.check_rate_limit(&resp)?;

                    if resp.status() == reqwest::StatusCode::NOT_MODIFIED && has_valid_cache {
                        log::info!(
                            "仓库压缩包未变更 (304 Not Modified)，复用本地缓存: {}",
                            branch
                        );
                        return Ok(ArchiveDownloadOutcome::NotModified {
                            extract_dir,
                            branch,
                        });
                    }

                    if resp.status().is_success() {
                        log::info!("成功找到分支: {}", branch);
                        matched_branch = branch;
                        response = Some(resp);
                        break;
                    } else if resp.status() == reqwest::StatusCode::NOT_FOUND {
                        log::info!("分支 {} 不存在，尝试下一个分支", branch);
                        errors.push((branch, "404 Not Found".to_string()));
                        if idx >= branches.len() && used_cached_branch && !refreshed_default_branch
                        {
                            refreshed_default_branch = true;
                            if let Ok(Some(fresh)) =
                                self.fetch_repository_default_branch(owner, repo).await
                            {
                                if !tried_branches.contains(&fresh) {
                                    branches.push(fresh);
                                }
                            }
                        }
                        continue;
                    } else {
                        errors.push((branch, format!("HTTP {}", resp.status())));
                        continue;
                    }
                }
                Err(e) => {
                    log::warn!("请求分支 {} 时发生错误: {}", branch, e);
                    errors.push((branch, format!("请求失败: {}", e)));
                    continue;
                }
            }
        }

        let response =
            response.ok_or_else(|| anyhow::anyhow!(format_archive_download_error(&errors)))?;
        let response_etag = response
            .headers()
            .get(reqwest::header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string);

        if let Some(content_length) = response.content_length() {
            if content_length > MAX_ARCHIVE_BYTES {
                return Err(anyhow::anyhow!(
                    "压缩包大小 ({:.1} MB) 超过安全上限 ({:.1} MB)，可能为恶意仓库",
                    content_length as f64 / (1024.0 * 1024.0),
                    MAX_ARCHIVE_BYTES as f64 / (1024.0 * 1024.0)
                ));
            }
        }

        struct TempArchiveGuard(Option<PathBuf>);
        impl Drop for TempArchiveGuard {
            fn drop(&mut self) {
                if let Some(path) = self.0.take() {
                    let _ = fs::remove_file(path);
                }
            }
        }

        let archive_path = repo_cache_dir.join(format!(".archive.tmp-{}", uuid::Uuid::new_v4()));
        let archive_guard = TempArchiveGuard(Some(archive_path.clone()));
        let mut archive_file = tokio::fs::File::create(&archive_path)
            .await
            .context("创建临时压缩包失败")?;
        let mut response = response;
        let mut downloaded = 0u64;
        loop {
            let chunk = tokio::time::timeout(std::time::Duration::from_secs(30), response.chunk())
                .await
                .context("DOWNLOAD_STALLED")??;
            let Some(chunk) = chunk else {
                break;
            };
            downloaded = downloaded.saturating_add(chunk.len() as u64);
            if downloaded > MAX_ARCHIVE_BYTES {
                anyhow::bail!("DOWNLOAD_SIZE_LIMIT");
            }
            tokio::io::AsyncWriteExt::write_all(&mut archive_file, &chunk)
                .await
                .context("写入压缩包失败")?;
        }
        tokio::io::AsyncWriteExt::flush(&mut archive_file)
            .await
            .context("刷新压缩包失败")?;
        drop(archive_file);

        // 解压与原子替换全部属于重同步磁盘 I/O，卸荷到 blocking 线程池
        let extract_dir_blocking = extract_dir.clone();
        let repo_cache_dir_blocking = repo_cache_dir.clone();
        let archive_path_blocking = archive_path.clone();
        let commit_sha = tokio::task::spawn_blocking(move || -> Result<String> {
            let prepared_extract_dir =
                repo_cache_dir_blocking.join(format!(".extracted.tmp-{}", uuid::Uuid::new_v4()));
            let prepare_result = (|| -> Result<String> {
                extract_zip_with_limits_static(
                    &archive_path_blocking,
                    &prepared_extract_dir,
                    MAX_ARCHIVE_ENTRIES,
                    MAX_ARCHIVE_ENTRY_BYTES,
                    MAX_EXTRACTED_BYTES,
                )
                .context("解压缩失败")?;

                let commit_sha = extract_commit_sha_from_cache_static(&prepared_extract_dir)
                    .context("无法提取 commit SHA")?;

                let sha_file = prepared_extract_dir.join(".commit_sha");
                fs::write(&sha_file, &commit_sha).context("无法写入 commit SHA 元数据文件")?;
                Ok(commit_sha)
            })();

            let commit_sha = match prepare_result {
                Ok(commit_sha) => commit_sha,
                Err(error) => {
                    if prepared_extract_dir.exists() {
                        let _ = fs::remove_dir_all(&prepared_extract_dir);
                    }
                    return Err(error);
                }
            };

            if let Err(error) =
                promote_prepared_directory(&prepared_extract_dir, &extract_dir_blocking)
            {
                if prepared_extract_dir.exists() {
                    let _ = fs::remove_dir_all(&prepared_extract_dir);
                }
                return Err(error);
            }
            Ok(commit_sha)
        })
        .await
        .map_err(|e| anyhow::anyhow!("解压任务异常退出: {e}"))??;

        drop(archive_guard);
        log::info!("解压完成: {:?}, commit SHA: {}", extract_dir, commit_sha);

        Ok(ArchiveDownloadOutcome::Downloaded {
            extract_dir,
            commit_sha,
            branch: matched_branch,
            etag: response_etag,
        })
    }

    #[cfg(test)]
    fn extract_zip_with_limits(
        &self,
        archive_path: &Path,
        extract_dir: &Path,
        max_entries: usize,
        max_entry_bytes: u64,
        max_total_bytes: u64,
    ) -> Result<()> {
        extract_zip_with_limits_static(
            archive_path,
            extract_dir,
            max_entries,
            max_entry_bytes,
            max_total_bytes,
        )
    }
}

fn extract_zip_with_limits_static(
    archive_path: &Path,
    extract_dir: &Path,
    max_entries: usize,
    max_entry_bytes: u64,
    max_total_bytes: u64,
) -> Result<()> {
    let file = File::open(archive_path).context("无法打开压缩包")?;
    let mut archive = ZipArchive::new(file).context("无法读取ZIP文件")?;
    if archive.len() > max_entries {
        anyhow::bail!(
            "ZIP条目数量 ({}) 超过安全上限 ({})",
            archive.len(),
            max_entries
        );
    }

    log::info!("正在解压 {} 个文件...", archive.len());
    let mut total_written = 0u64;

    for i in 0..archive.len() {
        let mut file = archive
            .by_index(i)
            .context(format!("无法读取ZIP条目 {}", i))?;
        let outpath = match file.enclosed_name() {
            Some(path) => {
                let candidate = extract_dir.join(path);
                if !is_safe_path(&candidate, extract_dir) {
                    log::warn!("ZIP条目尝试路径遍历，跳过: {}", file.name());
                    continue;
                }
                candidate
            }
            None => continue,
        };

        if file.is_dir() {
            fs::create_dir_all(&outpath).context(format!("无法创建目录: {:?}", outpath))?;
        } else {
            if file.size() > max_entry_bytes {
                anyhow::bail!(
                    "ZIP条目声明大小超过安全上限: {} ({} bytes)",
                    file.name(),
                    file.size()
                );
            }
            if total_written.saturating_add(file.size()) > max_total_bytes {
                anyhow::bail!("ZIP累计声明大小超过安全上限");
            }
            if let Some(parent) = outpath.parent() {
                fs::create_dir_all(parent).context(format!("无法创建父目录: {:?}", parent))?;
            }
            let mut outfile =
                File::create(&outpath).context(format!("无法创建文件: {:?}", outpath))?;
            let remaining_total = max_total_bytes.saturating_sub(total_written);
            let entry_budget = max_entry_bytes.min(remaining_total);
            let entry_name = file.name().to_string();
            let written = std::io::copy(&mut (&mut file).take(entry_budget + 1), &mut outfile)
                .context(format!("无法写入文件: {:?}", outpath))?;
            if written > entry_budget {
                anyhow::bail!("ZIP条目实际解压大小超过安全上限: {}", entry_name);
            }
            total_written = total_written.saturating_add(written);
        }
    }
    Ok(())
}

fn extract_commit_sha_from_cache_static(extract_dir: &Path) -> Result<String> {
    let sha_file = extract_dir.join(".commit_sha");
    if sha_file.exists() {
        if let Ok(content) = fs::read_to_string(&sha_file) {
            let sha = content.trim().to_string();
            if !sha.is_empty() {
                log::info!("从 .commit_sha 元数据文件读取到 SHA: {}", sha);
                return Ok(sha);
            }
        }
    }

    let entries = fs::read_dir(extract_dir).context("无法读取解压目录")?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if let Some(dir_name) = path.file_name().and_then(|n| n.to_str()) {
                if let Some(sha) = dir_name.rsplit('-').next() {
                    if sha.len() >= 7 && sha.chars().all(|c| c.is_ascii_hexdigit()) {
                        return Ok(sha.to_string());
                    }
                }
            }
        }
    }
    anyhow::bail!("无法从解压目录名中提取 commit SHA")
}

impl GitHubService {
    async fn fetch_repository_default_branch(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Option<String>> {
        let url = format!("{}/repos/{}/{}", self.api_base, owner, repo);
        let response = match self
            .client
            .get(&url)
            .header("Accept", "application/vnd.github.v3+json")
            .send()
            .await
        {
            Ok(response) => response,
            Err(e) => {
                log::warn!("获取仓库默认分支失败: {}", e);
                return Ok(None);
            }
        };

        self.check_rate_limit(&response)?;

        let status = response.status();
        if !status.is_success() {
            log::warn!(
                "无法获取仓库默认分支: {}/{}, HTTP状态码: {}",
                owner,
                repo,
                status
            );
            return Ok(None);
        }

        let metadata: GitHubRepositoryMetadata = match response.json().await {
            Ok(metadata) => metadata,
            Err(e) => {
                log::warn!("解析仓库默认分支失败: {}", e);
                return Ok(None);
            }
        };

        Ok(metadata
            .default_branch
            .filter(|branch| !branch.trim().is_empty()))
    }

    /// 获取仓库默认分支的最新 commit SHA（使用 1 次 API 调用）
    /// 用于缓存复用前的 SHA 比对，判断远端是否有新提交。
    pub async fn get_repository_default_branch_sha(
        &self,
        owner: &str,
        repo: &str,
    ) -> Result<Option<String>> {
        let url = format!(
            "{}/repos/{}/{}/commits?per_page=1",
            self.api_base, owner, repo
        );

        let response = match self
            .client
            .get(&url)
            .header("Accept", "application/vnd.github.v3+json")
            .send()
            .await
        {
            Ok(r) => r,
            Err(_) => return Ok(None), // 网络错误，不阻塞缓存使用
        };

        if !response.status().is_success() {
            return Ok(None); // API 错误时不阻塞缓存使用
        }

        let commits: Vec<serde_json::Value> = match response.json().await {
            Ok(c) => c,
            Err(_) => return Ok(None),
        };

        if let Some(first) = commits.first() {
            if let Some(sha) = first.get("sha").and_then(|s| s.as_str()) {
                return Ok(Some(sha.to_string()));
            }
        }

        Ok(None)
    }

    /// 检查GitHub API限流状态
    fn check_rate_limit(&self, response: &reqwest::Response) -> Result<()> {
        if let Some(remaining) = response.headers().get("x-ratelimit-remaining") {
            if let Ok(remaining_str) = remaining.to_str() {
                log::debug!("GitHub API剩余配额: {}", remaining_str);

                if remaining_str == "0" {
                    if let Some(reset) = response.headers().get("x-ratelimit-reset") {
                        if let Ok(reset_str) = reset.to_str() {
                            if let Ok(reset_timestamp) = reset_str.parse::<i64>() {
                                let now = chrono::Utc::now().timestamp();
                                let wait_seconds = reset_timestamp - now;
                                let wait_minutes = (wait_seconds + 59) / 60;

                                return Err(anyhow::anyhow!(
                                    "GITHUB_RATE_LIMITED: {}",
                                    wait_minutes
                                ));
                            }
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// 从本地缓存扫描skills（不需要API请求）
    pub fn scan_cached_repository(
        &self,
        cache_path: &Path,
        repo_url: &str,
        scan_subdirs: bool,
    ) -> Result<Vec<Skill>> {
        use walkdir::WalkDir;

        let mut skills = Vec::new();
        let max_depth = if scan_subdirs { 10 } else { 2 };

        log::info!(
            "开始扫描本地缓存: {:?}, scan_subdirs: {}",
            cache_path,
            scan_subdirs
        );

        // GitHub zipball的根目录是 {owner}-{repo}-{commit}/
        // 需要找到这个根目录
        let root_dir = self.find_repo_root(cache_path)?;

        log::info!("找到仓库根目录: {:?}", root_dir);

        // 遍历本地文件系统
        for entry in WalkDir::new(&root_dir)
            .max_depth(max_depth)
            .into_iter()
            .filter_map(|e| e.ok())
        {
            if entry.file_type().is_dir() {
                // 检查是否包含SKILL.md
                let skill_md_path = entry.path().join("SKILL.md");
                if skill_md_path.exists() {
                    log::info!("发现skill: {:?}", entry.path());

                    // 读取并解析SKILL.md
                    match self.parse_skill_from_file(
                        &skill_md_path,
                        entry.path(),
                        &root_dir,
                        repo_url,
                    ) {
                        Ok(skill) => skills.push(skill),
                        Err(e) => log::warn!("解析skill失败 {:?}: {}", entry.path(), e),
                    }
                }
            }
        }

        log::info!("本地扫描完成，发现 {} 个skills", skills.len());

        Ok(skills)
    }

    /// 找到GitHub zipball解压后的根目录
    fn find_repo_root(&self, extract_dir: &Path) -> Result<PathBuf> {
        super::repo_cache::find_repo_root(extract_dir)
    }

    /// 从解压后的缓存目录中提取 commit SHA
    /// GitHub zipball 解压后的目录名格式：{owner}-{repo}-{commit_sha}
    pub fn extract_commit_sha_from_cache(&self, extract_dir: &Path) -> Result<String> {
        // 优先读取 .commit_sha 元数据文件（由 download_repository_archive 写入）
        let sha_file = extract_dir.join(".commit_sha");
        if sha_file.exists() {
            if let Ok(content) = fs::read_to_string(&sha_file) {
                let sha = content.trim().to_string();
                if !sha.is_empty() {
                    log::info!("从 .commit_sha 元数据文件读取到 SHA: {}", sha);
                    return Ok(sha);
                }
            }
        }

        // 回退：从解压后的子目录名解析（{owner}-{repo}-{commit_sha}）
        for entry in fs::read_dir(extract_dir).context("无法读取解压目录")? {
            let entry = entry.context("无法读取目录条目")?;
            if entry.file_type()?.is_dir() {
                // 获取目录名，格式为 {owner}-{repo}-{commit_sha}
                if let Some(dir_name) = entry.file_name().to_str() {
                    // 提取最后一个 `-` 之后的部分作为 commit SHA
                    if let Some(last_dash) = dir_name.rfind('-') {
                        let commit_sha = &dir_name[last_dash + 1..];
                        // 验证是否为合法的 SHA（至少 7 位十六进制字符）
                        if commit_sha.len() >= 7
                            && commit_sha.chars().all(|c| c.is_ascii_hexdigit())
                        {
                            return Ok(commit_sha.to_string());
                        }
                    }
                }
            }
        }

        Err(anyhow::anyhow!("无法从目录名提取 commit SHA"))
    }

    /// 从本地SKILL.md文件解析skill信息
    fn parse_skill_from_file(
        &self,
        skill_md_path: &Path,
        skill_dir: &Path,
        repo_root: &Path,
        repo_url: &str,
    ) -> Result<Skill> {
        // 读取SKILL.md内容
        let content = fs::read_to_string(skill_md_path).context("无法读取SKILL.md")?;

        // 解析frontmatter获取name和description
        let (name, description) = self.parse_skill_frontmatter(&content)?;

        // 计算相对于仓库根目录的路径
        let relative_path = skill_dir
            .strip_prefix(repo_root)
            .context("无法计算相对路径")?;

        let mut file_path = relative_path.to_string_lossy().replace('\\', "/");

        // 如果 file_path 为空（SKILL.md 在仓库根目录），设置为 "."
        if file_path.trim().is_empty() {
            log::info!("技能位于仓库根目录，设置 file_path 为 '.'");
            file_path = ".".to_string();
        }

        // 计算checksum
        let checksum = self.calculate_checksum(&content);

        let mut skill = Skill::new(name, repo_url.to_string(), file_path);
        skill.description = description;
        skill.checksum = Some(checksum);

        Ok(skill)
    }

    /// 计算文件内容的SHA256 checksum
    fn calculate_checksum(&self, content: &str) -> String {
        use sha2::{Digest, Sha256};

        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let result = hasher.finalize();

        hex::encode(result)
    }

    /// 查询某仓库路径下最新一次（在可选的 ref_sha 之前或包含 ref_sha）的提交 SHA。
    ///
    /// - `skill_path` 为 "." 或空时不带 path 过滤，等价于查询仓库最新提交。
    /// - `ref_sha` 为 Some 时，结果是「在该提交（含）之前最近一次触及该路径的提交」。
    /// - `ref_sha` 为 None 时，结果是「当前 HEAD 上最近一次触及该路径的提交」。
    ///
    /// 找不到任何提交时返回 Ok(None)；遇到 403/网络错误时返回 Err 让调用方决定。
    pub async fn fetch_latest_commit_sha_for_path(
        &self,
        owner: &str,
        repo: &str,
        skill_path: &str,
        ref_sha: Option<&str>,
    ) -> Result<Option<String>> {
        let url = format!("{}/repos/{}/{}/commits", self.api_base, owner, repo);
        let normalized_path = skill_path.replace('\\', "/");
        let path_param = if normalized_path == "." {
            ""
        } else {
            normalized_path.as_str()
        };

        // 用 reqwest 的 .query() 自动 percent-encode，避免 path/sha 含空格、`#` 等字符时拼接出错
        let mut query: Vec<(&str, &str)> = vec![("per_page", "1")];
        if !path_param.is_empty() {
            query.push(("path", path_param));
        }
        if let Some(s) = ref_sha {
            if !s.is_empty() {
                query.push(("sha", s));
            }
        }

        log::info!(
            "查询提交 SHA: {} (path={:?}, sha={:?})",
            url,
            path_param,
            ref_sha
        );

        let response = self
            .client
            .get(&url)
            .query(&query)
            .send()
            .await
            .context("查询提交信息时网络请求失败")?;

        let status = response.status();
        if !status.is_success() {
            match status.as_u16() {
                403 => {
                    self.check_rate_limit(&response)?;
                    return Err(anyhow::anyhow!("GITHUB_REPO_FORBIDDEN"));
                }
                404 => {
                    log::warn!("仓库或路径不存在: {}/{}/{}", owner, repo, skill_path);
                    return Ok(None);
                }
                _ => {
                    return Err(anyhow::anyhow!("GitHub API 返回错误: {}", status));
                }
            }
        }

        let commits: Vec<GitHubCommit> =
            response.json().await.context("解析 GitHub 提交信息失败")?;

        Ok(commits.into_iter().next().map(|c| c.sha))
    }

    /// 检查技能是否有更新。
    ///
    /// 子目录 skill 兼容策略：installed_commit_sha 历史上可能记录的是「仓库 HEAD」而非
    /// 「最近触及该子目录的提交」，会导致两者永不相等而误报更新。本函数在首轮比对未通过时
    /// 追加一次「以 installed_sha 为参考」的查询，若两次结果一致说明用户实际内容已是最新；
    /// 此时通过 `UpToDate { canonical_sha: Some(_) }` 把规范 SHA 回报给调用方，
    /// 由调用方写回数据库完成「自愈」，避免每次检查都付出 2× API 调用。
    pub async fn check_skill_update(
        &self,
        owner: &str,
        repo: &str,
        skill_path: &str,
        installed_commit_sha: Option<&str>,
    ) -> Result<SkillUpdateStatus> {
        let installed_sha = match installed_commit_sha {
            Some(sha) if !sha.is_empty() => sha,
            _ => {
                log::warn!("技能没有 installed_commit_sha，无法检查更新");
                return Ok(SkillUpdateStatus::Unknown);
            }
        };

        // Step 1: HEAD 上路径过滤后的最新提交
        let path_latest = match self
            .fetch_latest_commit_sha_for_path(owner, repo, skill_path, None)
            .await?
        {
            Some(sha) => sha,
            None => return Ok(SkillUpdateStatus::Unknown),
        };

        log::info!(
            "技能 {}/{}/{} - 已安装: {}，路径最新: {}",
            owner,
            repo,
            skill_path,
            installed_sha,
            path_latest
        );

        if shas_match(installed_sha, &path_latest) {
            log::info!("已是最新版本");
            return Ok(SkillUpdateStatus::UpToDate {
                canonical_sha: None,
            });
        }

        // Step 2: 容错。以 installed_sha 为参考查询「截至该提交时」路径上的最新提交。
        // 若与 HEAD 上路径最新一致，说明 installed_sha 是不触及该路径的较新提交，
        // 用户当前文件内容已等同 path_latest，无需更新。
        match self
            .fetch_latest_commit_sha_for_path(owner, repo, skill_path, Some(installed_sha))
            .await
        {
            Ok(Some(historical_path_latest)) => {
                if shas_match(&historical_path_latest, &path_latest) {
                    log::info!(
                        "已是最新版本 (installed_sha {} 未触及路径，建议回写为 {})",
                        installed_sha,
                        path_latest
                    );
                    // 把规范 SHA 报回去，调用方写回数据库后下次只需一次 API 调用即可判定。
                    return Ok(SkillUpdateStatus::UpToDate {
                        canonical_sha: Some(path_latest),
                    });
                }
            }
            Ok(None) => {
                log::warn!("回退查询未返回提交，按有更新处理");
            }
            Err(e) => {
                log::warn!("回退查询失败 (按有更新处理): {}", e);
            }
        }

        log::info!("检测到更新可用");
        Ok(SkillUpdateStatus::UpdateAvailable {
            latest_sha: path_latest,
        })
    }
}

/// 技能更新检查结果。
#[derive(Debug, Clone)]
pub enum SkillUpdateStatus {
    /// 已是最新版本。
    /// `canonical_sha` 是 Some 时，表示 installed_sha 与规范的 path-aware SHA 等价但形态不同
    /// （例如旧数据里记录的是仓库 HEAD），调用方应把它写回数据库以避免后续重复的回退查询。
    UpToDate { canonical_sha: Option<String> },
    /// 有更新可用。
    UpdateAvailable { latest_sha: String },
    /// 无法判断（installed_sha 缺失、仓库/路径不存在等）。
    Unknown,
}

/// 短 SHA 前缀匹配的最小长度。Git 默认短 SHA 是 7 字符，低于此阈值前缀匹配
/// 容易出现碰撞或误吞错误（例如 `installed_sha = "ab"` 会匹配任何以 ab 开头的提交）。
const MIN_SHA_PREFIX_LEN: usize = 7;

/// SHA 等价比较：兼容短 SHA（前缀），但短的一侧必须至少 [`MIN_SHA_PREFIX_LEN`] 字符。
///
/// - 任一侧为空：false
/// - 等长：要求完全相等
/// - 不等长：取短侧作前缀；短侧短于 7 字符时拒绝匹配，避免脏数据被静默接受
pub(crate) fn shas_match(a: &str, b: &str) -> bool {
    if a.is_empty() || b.is_empty() {
        return false;
    }
    let (short, long) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    if short.len() < long.len() && short.len() < MIN_SHA_PREFIX_LEN {
        return false;
    }
    long.starts_with(short)
}

impl Default for GitHubService {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zip::write::SimpleFileOptions;

    fn write_test_zip(path: &Path, entries: &[(&str, &[u8])]) {
        let file = File::create(path).unwrap();
        let mut writer = zip::ZipWriter::new(file);
        let options =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        for (name, content) in entries {
            writer.start_file(*name, options).unwrap();
            writer.write_all(content).unwrap();
        }
        writer.finish().unwrap();
    }

    #[test]
    fn cache_cleanup_rejects_root_and_external_paths() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("repositories");
        let owned = base.join("owner_repo/extracted");
        let outside = temp.path().join("outside");
        fs::create_dir_all(&owned).unwrap();
        fs::create_dir(&outside).unwrap();
        assert!(repository_cache_cleanup_target(&owned, &base).is_ok());
        assert!(repository_cache_cleanup_target(&base, &base).is_err());
        assert!(repository_cache_cleanup_target(&outside, &base).is_err());
        #[cfg(unix)]
        {
            let link = base.join("escape");
            std::os::unix::fs::symlink(&outside, &link).unwrap();
            assert!(repository_cache_cleanup_target(&link, &base).is_err());
        }
    }

    #[test]
    fn failed_cache_promotion_restores_old_tree() {
        let temp = tempfile::tempdir().unwrap();
        let final_dir = temp.path().join("extracted");
        fs::create_dir(&final_dir).unwrap();
        fs::write(final_dir.join("old.txt"), "keep").unwrap();
        assert!(promote_prepared_directory(&temp.path().join("missing"), &final_dir).is_err());
        assert_eq!(
            fs::read_to_string(final_dir.join("old.txt")).unwrap(),
            "keep"
        );
    }

    #[test]
    fn prepared_cache_promotion_replaces_old_tree_without_merging() {
        let temp = tempfile::tempdir().unwrap();
        let final_dir = temp.path().join("extracted");
        let prepared_dir = temp.path().join(".extracted.tmp-test");
        fs::create_dir_all(&final_dir).unwrap();
        fs::create_dir_all(&prepared_dir).unwrap();
        fs::write(final_dir.join("old-only.txt"), "old").unwrap();
        fs::write(prepared_dir.join("new-only.txt"), "new").unwrap();

        promote_prepared_directory(&prepared_dir, &final_dir).unwrap();

        assert!(!final_dir.join("old-only.txt").exists());
        assert_eq!(
            fs::read_to_string(final_dir.join("new-only.txt")).unwrap(),
            "new"
        );
        assert!(!prepared_dir.exists());
    }

    #[test]
    fn zip_extraction_enforces_entry_count_and_size_budgets() {
        let service = GitHubService::new();
        let temp = tempfile::tempdir().unwrap();
        let archive = temp.path().join("archive.zip");
        write_test_zip(
            &archive,
            &[("root/one.txt", b"123456"), ("root/two.txt", b"abcdef")],
        );

        let count_error = service
            .extract_zip_with_limits(&archive, &temp.path().join("count"), 1, 100, 100)
            .expect_err("entry count budget must be enforced");
        assert!(count_error.to_string().contains("ZIP条目数量"));

        let entry_error = service
            .extract_zip_with_limits(&archive, &temp.path().join("entry"), 10, 5, 100)
            .expect_err("per-entry budget must be enforced");
        assert!(entry_error.to_string().contains("条目声明大小"));

        let total_error = service
            .extract_zip_with_limits(&archive, &temp.path().join("total"), 10, 100, 10)
            .expect_err("total extraction budget must be enforced");
        assert!(total_error.to_string().contains("累计声明大小"));
    }

    #[test]
    fn archive_branch_candidates_puts_default_branch_first_without_duplicates() {
        assert_eq!(
            archive_branch_candidates(Some("main")),
            vec!["main".to_string(), "master".to_string()]
        );

        assert_eq!(
            archive_branch_candidates(Some("release")),
            vec![
                "release".to_string(),
                "main".to_string(),
                "master".to_string()
            ]
        );
    }

    #[test]
    fn archive_download_error_includes_every_attempted_branch_for_non_404_errors() {
        let error = format_archive_download_error(&[
            (
                "main".to_string(),
                "HTTP 500 Internal Server Error".to_string(),
            ),
            (
                "master".to_string(),
                "HTTP 500 Internal Server Error".to_string(),
            ),
        ]);

        assert!(error.contains("尝试的分支均下载失败"));
        assert!(error.contains("main: HTTP 500 Internal Server Error"));
        assert!(error.contains("master: HTTP 500 Internal Server Error"));
    }

    #[test]
    fn archive_download_error_reports_private_repo_unsupported_for_404s() {
        let error = format_archive_download_error(&[
            ("main".to_string(), "404 Not Found".to_string()),
            ("master".to_string(), "404 Not Found".to_string()),
        ]);

        assert_eq!(error, "PRIVATE_REPOSITORY_UNSUPPORTED");
        assert!(!error.contains("main"));
        assert!(!error.contains("master"));
    }

    #[test]
    fn shas_match_rejects_empty_inputs() {
        assert!(!shas_match("", "abcdef1234"));
        assert!(!shas_match("abcdef1234", ""));
        assert!(!shas_match("", ""));
    }

    #[test]
    fn shas_match_accepts_exact_equal_shas() {
        let sha = "abcdef1234567890abcdef1234567890abcdef12";
        assert!(shas_match(sha, sha));
    }

    #[test]
    fn shas_match_rejects_equal_length_non_equal() {
        let a = "abcdef1234567890abcdef1234567890abcdef12";
        let b = "abcdef1234567890abcdef1234567890abcdef34";
        assert!(!shas_match(a, b));
    }

    #[test]
    fn shas_match_accepts_valid_short_sha_prefix() {
        // 7 字符短 SHA 是 git 默认长度
        let installed = "abcdef1";
        let latest = "abcdef1234567890abcdef1234567890abcdef12";
        assert!(shas_match(installed, latest));
        assert!(shas_match(latest, installed)); // 顺序无关
    }

    #[test]
    fn shas_match_rejects_too_short_prefix_even_if_matching() {
        // 防止脏数据被静默吞掉：低于 7 字符的前缀不应触发匹配
        let installed = "ab";
        let latest = "abcdef1234567890abcdef1234567890abcdef12";
        assert!(!shas_match(installed, latest));
        assert!(!shas_match(latest, installed));
    }

    #[test]
    fn shas_match_rejects_short_prefix_that_does_not_match() {
        let installed = "deadbee";
        let latest = "abcdef1234567890abcdef1234567890abcdef12";
        assert!(!shas_match(installed, latest));
    }
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    fn server(
        responses: Vec<(String, Vec<u8>)>,
    ) -> (String, Arc<Mutex<Vec<String>>>, std::thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let recorded = requests.clone();
        let worker = std::thread::spawn(move || {
            for (headers, body) in responses {
                let (mut socket, _) = listener.accept().unwrap();
                socket
                    .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                    .unwrap();
                let mut request = Vec::new();
                let mut byte = [0];
                while !request.ends_with(b"\r\n\r\n") {
                    socket.read_exact(&mut byte).unwrap();
                    request.push(byte[0]);
                }
                recorded
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&request).into_owned());
                let _ = write!(
                    socket,
                    "HTTP/1.1 200 OK\r\nConnection: close\r\n{headers}\r\n"
                );
                let _ = socket.write_all(&body);
            }
        });
        (base, requests, worker)
    }
    fn response(body: Vec<u8>) -> (String, Vec<u8>) {
        (format!("Content-Length: {}\r\n", body.len()), body)
    }
    #[tokio::test]
    async fn archive_uses_nonstandard_default_branch_and_short_sha_matches() {
        let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        zip.start_file(
            "owner-repo-abcdef1/SKILL.md",
            zip::write::SimpleFileOptions::default(),
        )
        .unwrap();
        zip.write_all(b"---\nname: test\n---\nFormat text").unwrap();
        let archive = zip.finish().unwrap().into_inner();
        let (base, requests, worker) = server(vec![
            response(br#"{"default_branch":"trunk"}"#.to_vec()),
            response(archive),
        ]);
        let service = GitHubService {
            client: Client::new(),
            api_base: base,
        };
        let temp = tempfile::tempdir().unwrap();
        let (extracted, sha) = service
            .download_repository_archive("owner", "repo", temp.path())
            .await
            .unwrap();
        assert!(extracted.join("owner-repo-abcdef1/SKILL.md").exists());
        assert!(shas_match(
            &sha,
            "abcdef1234567890123456789012345678901234ab"
        ));
        worker.join().unwrap();
        assert!(requests.lock().unwrap()[1].starts_with("GET /repos/owner/repo/zipball/trunk "));
        assert!(!std::fs::read_dir(temp.path().join("owner_repo"))
            .unwrap()
            .any(|e| e.unwrap().file_type().unwrap().is_file()));
    }
    #[tokio::test]
    async fn windows_repository_paths_are_sent_with_forward_slashes() {
        let (base, requests, worker) = server(vec![response(b"[]".to_vec())]);
        let service = GitHubService {
            client: Client::new(),
            api_base: base,
        };
        service
            .fetch_latest_commit_sha_for_path("owner", "repo", r"skills\formatter", None)
            .await
            .unwrap();
        worker.join().unwrap();
        let requests = requests.lock().unwrap();
        assert!(requests[0].contains("path=skills%2Fformatter"));
        assert!(!requests[0].contains("%5C"));
    }
    #[tokio::test]
    async fn missing_content_length_does_not_bypass_file_download_budget() {
        let payload = vec![b'x'; 2 * 1024 * 1024 + 1];
        let (base, _, worker) = server(vec![(String::new(), payload)]);
        let service = GitHubService {
            client: Client::new(),
            api_base: base.clone(),
        };
        let error = service.download_file(&base).await.unwrap_err();
        assert!(error.to_string().contains("DOWNLOAD_SIZE_LIMIT"));
        worker.join().unwrap();
    }
    #[test]
    fn cleanup_rejects_parent_traversal() {
        let temp = tempfile::tempdir().unwrap();
        let base = temp.path().join("repositories");
        std::fs::create_dir(&base).unwrap();
        std::fs::create_dir(temp.path().join("outside")).unwrap();
        assert!(repository_cache_cleanup_target(&base.join("../outside"), &base).is_err());
        assert!(repository_cache_cleanup_target(&base.join("."), &base).is_err());
    }
}
