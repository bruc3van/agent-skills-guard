pub mod featured_marketplaces;
pub mod local_cli;
pub mod plugins;
pub mod security;

use crate::models::{FeaturedRepositoriesConfig, Repository, Skill, LOCAL_REPOSITORY_URL};
use crate::services::{
    AgentTool, Database, GitHubService, PluginManager, SkillManager, SkillUpdateStatus,
};
use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock, Weak};
use std::time::Instant;
use tauri::Manager;
use tauri::State;
use tokio::sync::{Mutex, Semaphore};

/// 默认扫描并行度
pub const DEFAULT_SCAN_PARALLELISM: usize = 3;
/// 最大扫描并行度
pub const MAX_SCAN_PARALLELISM: usize = 8;

pub fn clamp_scan_parallelism(scan_parallelism: Option<usize>) -> usize {
    scan_parallelism
        .unwrap_or(DEFAULT_SCAN_PARALLELISM)
        .clamp(1, MAX_SCAN_PARALLELISM)
}

/// 按并行度缓存的 Rayon 线程池。
///
/// 此前每次全量扫描都 `ThreadPoolBuilder::new().build()` 新建线程池、扫完即销毁，
/// 造成反复的线程创建/回收开销。并行度已被 `clamp_scan_parallelism` 限制在
/// 1..=MAX_SCAN_PARALLELISM，因此这里最多缓存 8 个池，每个只创建一次。
///
/// 常驻线程上限：池一旦创建就不再销毁，最坏情况是 8 个池各持有
/// 1..=8 个线程，即 1+2+…+8 = **36 个常驻线程**（仅当用户反复改动并行度设置
/// 才会达到；实际通常只有 1~2 个池）。Rayon 空闲线程阻塞在任务队列上，
/// 不消耗 CPU，每线程栈开销也有限，因此接受这一取舍。
/// 若将来上限调高，需重新评估此处。
static SCAN_THREAD_POOLS: std::sync::LazyLock<
    std::sync::Mutex<HashMap<usize, Arc<rayon::ThreadPool>>>,
> = std::sync::LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));

/// 获取（或惰性创建）指定并行度的共享扫描线程池。
pub fn scan_thread_pool(parallelism: usize) -> Result<Arc<rayon::ThreadPool>, String> {
    let mut pools = SCAN_THREAD_POOLS
        .lock()
        .map_err(|_| "[SCAN_POOL_POISONED] 扫描线程池状态异常".to_string())?;

    if let Some(pool) = pools.get(&parallelism) {
        return Ok(Arc::clone(pool));
    }

    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(parallelism)
        .thread_name(move |i| format!("asguard-scan-{parallelism}-{i}"))
        .build()
        .map_err(|e| e.to_string())?;
    let pool = Arc::new(pool);
    pools.insert(parallelism, Arc::clone(&pool));
    Ok(pool)
}

pub struct KeyedMutex {
    locks: std::sync::Mutex<HashMap<String, Weak<Mutex<()>>>>,
}

impl KeyedMutex {
    pub fn new() -> Self {
        Self {
            locks: std::sync::Mutex::new(HashMap::new()),
        }
    }

    pub async fn lock(&self, key: &str) -> tokio::sync::OwnedMutexGuard<()> {
        let mutex = {
            let mut map = self
                .locks
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if map.len() > 64 {
                map.retain(|_, weak| weak.strong_count() > 0);
            }
            if let Some(existing) = map.get(key).and_then(Weak::upgrade) {
                existing
            } else {
                let fresh = Arc::new(Mutex::new(()));
                map.insert(key.to_string(), Arc::downgrade(&fresh));
                fresh
            }
        };
        mutex.lock_owned().await
    }
}

impl Default for KeyedMutex {
    fn default() -> Self {
        Self::new()
    }
}

pub(crate) fn repo_cache_lock_key(url: &str, fallback: &str) -> String {
    Repository::from_github_url(url)
        .map(|(owner, name)| {
            format!(
                "{}/{}",
                owner.to_ascii_lowercase(),
                name.to_ascii_lowercase()
            )
        })
        .unwrap_or_else(|_| fallback.to_ascii_lowercase())
}

/// 严格全局锁序（防止死锁）：
/// `repo_cache_rwlock -> repo_cache_locks -> skills_rwlock -> skill_op_locks -> plugins_rwlock -> plugin_op_locks -> local_cli_operation`
pub struct AppState {
    pub db: Arc<Database>,
    pub skill_manager: Arc<SkillManager>,
    pub plugin_manager: Arc<PluginManager>,
    pub github: Arc<GitHubService>,
    pub cli_scan_cache: Arc<RwLock<Option<CliScanCache>>>,
    /// Serializes scans, update checks, installs, and uninstalls for local CLI tools.
    pub local_cli_operation: Arc<Mutex<()>>,
    /// 单调递增世代号：防止冷启动 SWR 后台扫描覆盖其后的 reset/rescan/update/uninstall 结果。
    pub local_cli_generation: Arc<AtomicU64>,
    /// 协调仓库缓存目录的并发读写：单仓扫描/清理/安装持读锁 + 分片锁，全量清缓存/重置持写锁。
    pub repo_cache_rwlock: Arc<tokio::sync::RwLock<()>>,
    pub repo_cache_locks: Arc<KeyedMutex>,
    /// 协调单技能操作（读锁 + `skill_op_locks`）与全表批量写操作（写锁：仓扫/本地扫描/迁移/重置）。
    pub skills_rwlock: Arc<tokio::sync::RwLock<()>>,
    pub skill_op_locks: KeyedMutex,
    /// 协调单插件操作（读锁 + `plugin_op_locks`）与全表插件同步/重置（写锁）。
    pub plugins_rwlock: Arc<tokio::sync::RwLock<()>>,
    pub plugin_op_locks: KeyedMutex,
}

pub struct CliScanCache {
    pub tools: Vec<crate::models::LocalCliTool>,
    pub scanned_at: Instant,
    pub is_stale_snapshot: bool,
}

fn skill_source_key(skill: &Skill) -> (String, String) {
    (skill.repository_url.clone(), skill.file_path.clone())
}

fn index_existing_skills_by_source(skills: &[Skill]) -> HashMap<(String, String), Skill> {
    let mut indexed = HashMap::new();
    for skill in skills.iter().cloned() {
        indexed
            .entry(skill_source_key(&skill))
            .and_modify(|current: &mut Skill| {
                // If an earlier run of the URL migration already created a duplicate,
                // keep the installed row as the source of truth. The uninstalled row
                // will then be collected as stale in the same scan transaction.
                if !current.installed && skill.installed {
                    *current = skill.clone();
                }
            })
            .or_insert(skill);
    }
    indexed
}

fn merge_scanned_skill(existing: Option<&Skill>, scanned: Skill) -> Skill {
    let Some(existing) = existing else {
        return scanned;
    };

    // checksum 变化意味着技能文件被修改，需要清除旧的安全数据以便后续重新扫描
    let checksum_changed = existing.checksum != scanned.checksum;

    let mut merged = scanned;
    // `Skill::new` derives the id from repository_url + file_path. URL normalization
    // can therefore change a freshly scanned id even though it is the same persisted
    // skill. Keep the existing opaque id so installed state and legacy references do
    // not split into a second row after migration.
    merged.id = existing.id.clone();
    merged.version = existing.version.clone();
    merged.author = existing.author.clone();
    merged.installed = existing.installed;
    merged.installed_at = existing.installed_at;
    merged.local_path = existing.local_path.clone();
    merged.local_paths = existing.local_paths.clone();
    merged.installed_commit_sha = existing.installed_commit_sha.clone();
    merged.source_path = existing.source_path.clone();
    merged.linked_tools = existing.linked_tools.clone();
    merged.is_local_only = existing.is_local_only;

    merged.staging_path = existing.staging_path.clone();
    if existing.installed {
        merged.checksum = existing.checksum.clone();
    }
    if checksum_changed && !existing.installed {
        // 文件已变化，清除旧安全数据，下次安装/更新时重新扫描
        merged.security_score = None;
        merged.security_issues = None;
        merged.security_level = None;
        merged.security_report = None;
        merged.scanned_at = None;
    } else {
        // 文件未变化，保留已有安全数据
        merged.security_score = existing.security_score;
        merged.security_issues = existing.security_issues.clone();
        merged.security_level = existing.security_level.clone();
        merged.security_report = existing.security_report.clone();
        merged.scanned_at = existing.scanned_at;
    }

    merged
}

fn collect_stale_uninstalled_skill_ids(
    existing_skills: &[Skill],
    fresh_skills: &[Skill],
) -> Vec<String> {
    let fresh_ids: HashSet<&str> = fresh_skills.iter().map(|skill| skill.id.as_str()).collect();

    existing_skills
        .iter()
        .filter(|skill| !skill.installed && !fresh_ids.contains(skill.id.as_str()))
        .map(|skill| skill.id.clone())
        .collect()
}

/// 添加仓库
#[tauri::command]
pub async fn add_repository(
    state: State<'_, AppState>,
    url: String,
    name: String,
) -> Result<String, String> {
    let url = Repository::normalize_github_url(&url).map_err(|e| e.to_string())?;
    let repo = Repository::new(url, name);
    let repo_id = repo.id.clone();
    state.db.add_repository(&repo).map_err(|e| e.to_string())?;
    Ok(repo_id)
}

/// 获取所有仓库
#[tauri::command]
pub async fn get_repositories(state: State<'_, AppState>) -> Result<Vec<Repository>, String> {
    state.db.get_repositories().map_err(|e| e.to_string())
}

/// 删除仓库（同时删除未安装的技能和清理缓存）
#[tauri::command]
pub async fn delete_repository(state: State<'_, AppState>, repo_id: String) -> Result<(), String> {
    let initial_repo = state
        .db
        .get_repository(&repo_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "[REPOSITORY_NOT_FOUND] 仓库不存在".to_string())?;
    let lock_key = repo_cache_lock_key(&initial_repo.url, &repo_id);

    // 统一锁序：repo_cache_rwlock -> repo_cache_locks -> skills_rwlock -> plugins_rwlock
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;
    let _skills_write_guard = state.skills_rwlock.write().await;
    let _plugins_write_guard = state.plugins_rwlock.write().await;

    // 拿锁后重读仓库记录，避免与并发扫描/清理缓存形成 TOCTOU
    let repo = state
        .db
        .get_repository(&repo_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "[REPOSITORY_NOT_FOUND] 仓库不存在".to_string())?;

    let repository_url = repo.url.clone();
    let cache_path = repo.cache_path.clone();
    // Validate before changing any database rows or deleting filesystem objects.
    if let Some(path) = cache_path.as_deref().filter(|p| Path::new(p).exists()) {
        let base = dirs::cache_dir()
            .ok_or("CACHE_ROOT_UNAVAILABLE")?
            .join("agent-skills-guard")
            .join("repositories");
        crate::services::github::repository_cache_cleanup_target(Path::new(path), &base)
            .map_err(|e| e.to_string())?;
    }

    // 2. 删除未安装的技能（使用事务）
    let deleted_skills_count = state
        .db
        .delete_uninstalled_skills_by_repository_url(&repository_url)
        .map_err(|e| e.to_string())?;

    log::info!(
        "删除仓库 {} 的 {} 个未安装技能",
        repo.name,
        deleted_skills_count
    );

    // 2b. 已安装技能解除与仓库的关联（保留本地安装，清空 repository_url 为 "local"）
    //     避免删除仓库后这些 skill 在 UI 中消失或显示为孤立记录
    let orphaned_skills: Vec<Skill> = state
        .db
        .get_skills()
        .map_err(|e| e.to_string())?
        .into_iter()
        .filter(|s| s.installed && s.repository_url == repository_url)
        .collect();
    let orphaned_count = orphaned_skills.len();
    for mut skill in orphaned_skills {
        skill.repository_url = LOCAL_REPOSITORY_URL.to_string();
        skill.repository_owner = None;
        if let Err(e) = state.db.save_skill(&skill) {
            log::warn!("无法解除技能 '{}' 的仓库关联: {}", skill.name, e);
        }
    }
    if orphaned_count > 0 {
        log::info!(
            "已将仓库 {} 的 {} 个已安装技能标记为本地技能",
            repo.name,
            orphaned_count
        );
    }

    let deleted_plugins_count = state
        .db
        .delete_uninstalled_plugins_by_repository_url(&repository_url)
        .map_err(|e| e.to_string())?;

    log::info!(
        "删除仓库 {} 的 {} 个未安装插件",
        repo.name,
        deleted_plugins_count
    );

    // 3. 清理缓存目录（卸荷至 blocking 线程，失败不中断）
    if let Some(cache_path_str) = cache_path {
        let cache_path_buf = std::path::PathBuf::from(&cache_path_str);
        let _ = tokio::task::spawn_blocking(move || {
            if cache_path_buf.exists() {
                match std::fs::remove_dir_all(&cache_path_buf) {
                    Ok(_) => log::info!("成功删除缓存目录: {:?}", cache_path_buf),
                    Err(e) => log::warn!(
                        "删除缓存目录失败，但不影响仓库删除: {:?}, 错误: {}",
                        cache_path_buf,
                        e
                    ),
                }
            } else {
                log::info!("缓存目录不存在，跳过清理: {:?}", cache_path_buf);
            }
        })
        .await;
    }

    // 4. 删除仓库记录
    state
        .db
        .delete_repository(&repo_id)
        .map_err(|e| e.to_string())?;

    log::info!("成功删除仓库: {}", repo.name);
    Ok(())
}

/// 扫描仓库核心逻辑（可由单仓 IPC 与并发自动扫描共用）
async fn scan_repository_inner(
    db: Arc<Database>,
    github: Arc<GitHubService>,
    repo_cache_rwlock: Arc<tokio::sync::RwLock<()>>,
    repo_cache_locks: Arc<KeyedMutex>,
    skills_rwlock: Arc<tokio::sync::RwLock<()>>,
    plugins_rwlock: Arc<tokio::sync::RwLock<()>>,
    repo_id: String,
) -> Result<Vec<Skill>, String> {
    use crate::services::github::ArchiveDownloadOutcome;
    use chrono::Utc;

    let repo = db
        .get_repository(&repo_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "[REPOSITORY_NOT_FOUND] 仓库不存在".to_string())?;

    let (owner, repo_name) = Repository::from_github_url(&repo.url).map_err(|e| e.to_string())?;
    let lock_key = repo_cache_lock_key(&repo.url, &repo_id);
    let _cache_read_guard = repo_cache_rwlock.read().await;
    let _repo_cache_guard = repo_cache_locks.lock(&lock_key).await;

    // 拿锁后重读仓库记录，避免并发 clear_repository_cache / scan_repository 导致缓存快照过期
    let repo = db
        .get_repository(&repo_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "[REPOSITORY_NOT_FOUND] 仓库不存在".to_string())?;
    let (cached_branch, cached_etag) = db
        .get_repository_http_meta(&repo_id)
        .unwrap_or((None, None));

    let cache_base_dir = dirs::cache_dir()
        .ok_or("[CACHE_DIR_UNAVAILABLE] 无法获取缓存目录".to_string())?
        .join("agent-skills-guard")
        .join("repositories");

    let mut need_download = true;
    let mut existing_cache_dir = None;

    if let Some(cache_path) = &repo.cache_path {
        let cache_path_buf = std::path::PathBuf::from(cache_path);
        if cache_path_buf.exists() && cache_path_buf.is_dir() {
            existing_cache_dir = Some(cache_path_buf);
            let cached_sha = repo.cached_commit_sha.as_deref();
            let sha_matches = match github
                .get_repository_default_branch_sha(&owner, &repo_name)
                .await
            {
                Ok(Some(remote_sha)) => {
                    if cached_sha
                        .is_some_and(|sha| crate::services::github::shas_match(sha, &remote_sha))
                    {
                        log::info!(
                            "缓存 SHA 匹配，复用缓存: {} (sha={})",
                            repo.name,
                            remote_sha
                        );
                        true
                    } else {
                        log::info!(
                            "远端有新提交 (cached={:?}, remote={})，重新下载",
                            cached_sha,
                            remote_sha
                        );
                        false
                    }
                }
                Ok(None) => {
                    log::warn!("无法获取远端 SHA，使用缓存: {}", repo.name);
                    true
                }
                Err(e) => {
                    log::warn!("检查远端 SHA 失败: {}，使用缓存", e);
                    true
                }
            };
            if sha_matches {
                need_download = false;
            }
        } else {
            log::warn!("缓存路径不存在，重新下载: {:?}", cache_path_buf);
        }
    } else {
        log::info!("首次扫描，下载仓库压缩包: {}", repo.name);
    }

    let cache_path_for_scan = if !need_download {
        existing_cache_dir.expect("existing_cache_dir must exist when !need_download")
    } else {
        match github
            .download_repository_archive_conditional(
                &owner,
                &repo_name,
                &cache_base_dir,
                cached_branch.as_deref(),
                cached_etag.as_deref(),
            )
            .await
            .map_err(|e| format!("下载仓库压缩包失败: {}", e))?
        {
            ArchiveDownloadOutcome::NotModified {
                extract_dir,
                branch,
            } => {
                if repo.cache_path.is_none() || repo.cached_commit_sha.is_none() {
                    let sha = github.extract_commit_sha_from_cache(&extract_dir).ok();
                    let _ = db.update_repository_cache(
                        &repo_id,
                        &extract_dir.to_string_lossy(),
                        Utc::now(),
                        sha.as_deref(),
                    );
                }
                let _ =
                    db.update_repository_http_meta(&repo_id, Some(&branch), cached_etag.as_deref());
                extract_dir
            }
            ArchiveDownloadOutcome::Downloaded {
                extract_dir,
                commit_sha,
                branch,
                etag,
            } => {
                db.update_repository_cache(
                    &repo_id,
                    &extract_dir.to_string_lossy(),
                    Utc::now(),
                    Some(&commit_sha),
                )
                .map_err(|e| e.to_string())?;
                let _ = db.update_repository_http_meta(&repo_id, Some(&branch), etag.as_deref());
                extract_dir
            }
        }
    };

    // 扫描缓存目录涉及大量文件遍历与 YAML 解析，卸荷到 blocking 线程池
    let github_scan = Arc::clone(&github);
    let scan_url = repo.url.clone();
    let scan_subdirs = repo.scan_subdirs;
    let skills = tokio::task::spawn_blocking(move || {
        github_scan.scan_cached_repository(&cache_path_for_scan, &scan_url, scan_subdirs)
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
    .map_err(|e| format!("扫描缓存失败: {}", e))?;

    // 写库阶段持有 skills_rwlock / plugins_rwlock 写锁，避免与单技能安装/卸载/同步并发造成整行覆盖
    let _skills_write_guard = skills_rwlock.write().await;
    let _plugins_write_guard = plugins_rwlock.write().await;
    let existing_repo_skills: Vec<Skill> = db
        .get_skills_by_repository_url(&repo.url)
        .map_err(|e| e.to_string())?;
    let existing_by_source = index_existing_skills_by_source(&existing_repo_skills);
    let merged_skills: Vec<Skill> = skills
        .into_iter()
        .filter(|skill| {
            if skill.file_path.trim().is_empty() {
                log::warn!("跳过无效技能记录：名称={}, 路径为空", skill.name);
                false
            } else {
                true
            }
        })
        .map(|skill| {
            let source_key = skill_source_key(&skill);
            merge_scanned_skill(existing_by_source.get(&source_key), skill)
        })
        .collect();

    let stale_skill_ids =
        collect_stale_uninstalled_skill_ids(&existing_repo_skills, &merged_skills);
    db.save_skills_and_delete_stale(&merged_skills, &stale_skill_ids)
        .map_err(|e| e.to_string())?;
    if !stale_skill_ids.is_empty() {
        log::info!(
            "清理仓库 {} 的 {} 个已失效未安装技能",
            repo.name,
            stale_skill_ids.len()
        );
    }

    let deleted_plugins_count = db
        .delete_uninstalled_plugins_by_repository_url(&repo.url)
        .map_err(|e| e.to_string())?;
    if deleted_plugins_count > 0 {
        log::info!(
            "清理仓库 {} 的 {} 个未安装插件",
            repo.name,
            deleted_plugins_count
        );
    }

    db.set_repository_last_scanned(&repo_id, Utc::now())
        .map_err(|e| e.to_string())?;

    Ok(merged_skills)
}

/// 扫描仓库中的 skills
#[tauri::command]
pub async fn scan_repository(
    state: State<'_, AppState>,
    repo_id: String,
) -> Result<Vec<Skill>, String> {
    scan_repository_inner(
        Arc::clone(&state.db),
        Arc::clone(&state.github),
        Arc::clone(&state.repo_cache_rwlock),
        Arc::clone(&state.repo_cache_locks),
        Arc::clone(&state.skills_rwlock),
        Arc::clone(&state.plugins_rwlock),
        repo_id,
    )
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_existing_skill_with_security() -> Skill {
        let mut existing = Skill::new(
            "Original".to_string(),
            "https://github.com/example/repo".to_string(),
            "skill-a".to_string(),
        );
        existing.description = Some("existing description".to_string());
        existing.checksum = Some("same-checksum".to_string());
        existing.installed = true;
        existing.installed_at = Some(chrono::Utc::now());
        existing.local_path = Some("/tmp/skill-a".to_string());
        existing.local_paths = Some(vec!["/tmp/skill-a".to_string(), "/tmp/skill-b".to_string()]);
        existing.security_score = Some(88);
        existing.security_level = Some("Low".to_string());
        existing.security_issues = Some(vec![crate::models::security::SecurityIssue {
            severity: crate::models::security::IssueSeverity::Medium,
            category: crate::models::security::IssueCategory::Other,
            description: "Warning: existing".to_string(),
            line_number: None,
            code_snippet: None,
            file_path: None,
            rule_id: None,
            confidence: None,
            remediation: None,
            cwe_id: None,
            threat_category: None,
            same_path_other_rule_ids: None,
            finding_kind: None,
            effective_weight: None,
        }]);
        existing.security_report = Some(crate::models::security::SecurityReport {
            skill_id: existing.id.clone(),
            score: 88,
            level: crate::models::security::SecurityLevel::Low,
            issues: existing.security_issues.clone().unwrap_or_default(),
            recommendations: vec![],
            blocked: false,
            hard_trigger_issues: vec![],
            scanned_files: vec![],
            partial_scan: false,
            skipped_files: vec![],
            metadata: None,
            kind_counts: None,
        });
        existing.installed_commit_sha = Some("abc1234".to_string());
        existing.version = Some("1.0.0".to_string());
        existing.author = Some("Bruce".to_string());
        existing.source_path = Some("/tmp/source/skill-a".to_string());
        existing.linked_tools = vec!["codex".to_string(), "claude-code".to_string()];
        existing.is_local_only = false;
        existing
    }

    #[test]
    fn merge_scanned_skill_preserves_security_when_checksum_unchanged() {
        let existing = make_existing_skill_with_security();

        let mut scanned = Skill::new(
            "Updated".to_string(),
            "https://github.com/example/repo".to_string(),
            "skill-a".to_string(),
        );
        scanned.description = Some("new description".to_string());
        scanned.checksum = Some("same-checksum".to_string());

        let merged = merge_scanned_skill(Some(&existing), scanned);

        assert_eq!(merged.name, "Updated");
        assert_eq!(merged.description.as_deref(), Some("new description"));
        assert_eq!(merged.checksum.as_deref(), Some("same-checksum"));
        assert!(merged.installed);
        assert_eq!(merged.local_path.as_deref(), Some("/tmp/skill-a"));
        assert_eq!(
            merged.local_paths,
            Some(vec!["/tmp/skill-a".to_string(), "/tmp/skill-b".to_string()])
        );
        assert_eq!(merged.security_score, Some(88));
        assert_eq!(merged.security_level.as_deref(), Some("Low"));
        assert!(merged.security_report.is_some());
        assert_eq!(merged.installed_commit_sha.as_deref(), Some("abc1234"));
        assert_eq!(merged.version.as_deref(), Some("1.0.0"));
        assert_eq!(merged.author.as_deref(), Some("Bruce"));
        assert_eq!(merged.source_path.as_deref(), Some("/tmp/source/skill-a"));
        assert_eq!(
            merged.linked_tools,
            vec!["codex".to_string(), "claude-code".to_string()]
        );
        assert!(!merged.is_local_only);
    }

    #[test]
    fn merge_scanned_skill_keeps_legacy_id_after_repository_url_migration() {
        let canonical_url = "https://github.com/example/repo";
        let mut existing = make_existing_skill_with_security();
        existing.id = "http://www.github.com/example/repo.git/::skill-a".to_string();
        existing.repository_url = canonical_url.to_string();

        let scanned = Skill::new(
            "Updated".to_string(),
            canonical_url.to_string(),
            "skill-a".to_string(),
        );
        assert_ne!(existing.id, scanned.id);
        assert_eq!(skill_source_key(&existing), skill_source_key(&scanned));

        let merged = merge_scanned_skill(Some(&existing), scanned);

        assert_eq!(merged.id, existing.id);
        assert!(merged.installed);
        assert_eq!(merged.local_path, existing.local_path);
    }

    #[test]
    fn source_index_prefers_installed_legacy_record_over_uninstalled_duplicate() {
        let mut installed = make_existing_skill_with_security();
        installed.id = "legacy-id".to_string();

        let mut duplicate = Skill::new(
            "Duplicate".to_string(),
            installed.repository_url.clone(),
            installed.file_path.clone(),
        );
        duplicate.id = "canonical-id".to_string();

        let indexed = index_existing_skills_by_source(&[duplicate.clone(), installed.clone()]);
        let selected = indexed.get(&skill_source_key(&installed)).unwrap();

        assert_eq!(selected.id, installed.id);
        assert!(selected.installed);
        let stale = collect_stale_uninstalled_skill_ids(
            &[installed.clone(), duplicate.clone()],
            &[installed],
        );
        assert_eq!(stale, vec![duplicate.id]);
    }

    #[test]
    fn repository_refresh_preserves_installed_version_report() {
        let existing = make_existing_skill_with_security();

        let mut scanned = Skill::new(
            "Updated".to_string(),
            "https://github.com/example/repo".to_string(),
            "skill-a".to_string(),
        );
        scanned.description = Some("new description".to_string());
        scanned.checksum = Some("new-checksum".to_string());

        let merged = merge_scanned_skill(Some(&existing), scanned);

        assert_eq!(merged.name, "Updated");
        assert_eq!(merged.description.as_deref(), Some("new description"));
        assert_eq!(merged.checksum.as_deref(), existing.checksum.as_deref());
        assert!(merged.installed);
        assert_eq!(merged.local_path.as_deref(), Some("/tmp/skill-a"));
        // Upstream metadata must not replace the report for installed files.
        assert_eq!(merged.security_score, existing.security_score);
        assert_eq!(merged.security_level, existing.security_level);
        assert!(merged.security_report.is_some());
        assert_eq!(merged.scanned_at, existing.scanned_at);
        // Non-security metadata should still be preserved
        assert_eq!(merged.installed_commit_sha.as_deref(), Some("abc1234"));
        assert_eq!(merged.version.as_deref(), Some("1.0.0"));
        assert_eq!(merged.author.as_deref(), Some("Bruce"));
    }

    #[test]
    fn collect_stale_uninstalled_skill_ids_only_returns_missing_uninstalled_records() {
        let mut installed = Skill::new(
            "Installed".to_string(),
            "https://github.com/example/repo".to_string(),
            "installed".to_string(),
        );
        installed.installed = true;

        let stale = Skill::new(
            "Stale".to_string(),
            "https://github.com/example/repo".to_string(),
            "stale".to_string(),
        );
        let fresh = Skill::new(
            "Fresh".to_string(),
            "https://github.com/example/repo".to_string(),
            "fresh".to_string(),
        );

        let stale_ids = collect_stale_uninstalled_skill_ids(
            &[installed.clone(), stale.clone(), fresh.clone()],
            &[installed, fresh],
        );

        assert_eq!(stale_ids, vec![stale.id]);
    }

    #[test]
    fn optional_allow_partial_scan_defaults_to_false() {
        assert!(!allow_partial_scan_or_default(None));
        assert!(!allow_partial_scan_or_default(Some(false)));
        assert!(allow_partial_scan_or_default(Some(true)));
    }

    #[test]
    fn allowed_root_check_canonicalizes_both_sides() {
        let temp = tempfile::tempdir().unwrap();
        let allowed_root = temp.path().join("allowed");
        let child = allowed_root.join("child");
        std::fs::create_dir_all(&child).unwrap();
        let canonical_child = child.canonicalize().unwrap();

        #[cfg(target_os = "windows")]
        assert!(
            !canonical_child.starts_with(&allowed_root),
            "the regression requires Windows canonical paths to use a verbatim prefix"
        );
        assert!(path_is_within_allowed_roots(
            &canonical_child,
            std::slice::from_ref(&allowed_root)
        ));
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn shell_open_path_removes_windows_verbatim_prefixes() {
        assert_eq!(
            shell_open_path(Path::new(r"\\?\C:\Users\Bruce\.agents\skills")),
            r"C:\Users\Bruce\.agents\skills"
        );
        assert_eq!(
            shell_open_path(Path::new(r"\\?\UNC\server\share\skills")),
            r"\\server\share\skills"
        );
    }
}

fn allow_partial_scan_or_default(allow_partial_scan: Option<bool>) -> bool {
    allow_partial_scan.unwrap_or(false)
}

/// 在阻塞线程池上执行一段 SkillManager 同步工作（无需全局锁，由调用方按需持有分片锁）。
async fn with_skill_manager_blocking<T, F>(state: &AppState, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce(&SkillManager) -> Result<T, String> + Send + 'static,
{
    let skill_manager = Arc::clone(&state.skill_manager);
    tokio::task::spawn_blocking(move || work(&skill_manager))
        .await
        .map_err(|e| format!("[TASK_JOIN_ERROR] Task join error: {}", e))?
}

/// 在阻塞线程池上驱动同时包含异步下载和同步扫描的 SkillManager 操作。
async fn with_skill_manager_async_blocking<T, F>(state: &AppState, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: for<'a> FnOnce(
            &'a SkillManager,
        ) -> Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>
        + Send
        + 'static,
{
    let skill_manager = Arc::clone(&state.skill_manager);
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|e| format!("[RUNTIME_UNAVAILABLE] Tokio runtime unavailable: {e}"))?;
    tokio::task::spawn_blocking(move || runtime.block_on(work(&skill_manager)))
        .await
        .map_err(|e| format!("[TASK_JOIN_ERROR] Task join error: {}", e))?
}

/// 获取所有 skills（纯只读 SQL，零磁盘遍历副作用）
#[tauri::command]
pub async fn get_skills(state: State<'_, AppState>) -> Result<Vec<Skill>, String> {
    with_skill_manager_blocking(&state, |manager| {
        manager.get_all_skills_cached().map_err(|e| e.to_string())
    })
    .await
}

/// 获取已安装的 skills（纯只读 SQL，零磁盘遍历副作用）
#[tauri::command]
pub async fn get_installed_skills(state: State<'_, AppState>) -> Result<Vec<Skill>, String> {
    with_skill_manager_blocking(&state, |manager| {
        manager
            .get_installed_skills_cached()
            .map_err(|e| e.to_string())
    })
    .await
}

/// 安装 skill（按统一锁序持有仓库缓存读锁 + 仓库分片锁 -> skills 读锁 + 单技能锁）
#[tauri::command]
pub async fn install_skill(
    state: State<'_, AppState>,
    skill_id: String,
    install_path: Option<String>,
    allow_partial_scan: Option<bool>,
) -> Result<(), String> {
    let lock_key = state
        .db
        .get_skill_by_id(&skill_id)
        .map_err(|e| e.to_string())?
        .map(|s| repo_cache_lock_key(&s.repository_url, &skill_id))
        .unwrap_or_else(|| skill_id.to_ascii_lowercase());
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .install_skill(
                    &skill_id,
                    install_path,
                    allow_partial_scan_or_default(allow_partial_scan),
                )
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 准备安装技能：下载并扫描，但不标记为已安装
#[tauri::command]
pub async fn prepare_skill_installation(
    state: State<'_, AppState>,
    skill_id: String,
    locale: String,
) -> Result<crate::models::security::SecurityReport, String> {
    let lock_key = state
        .db
        .get_skill_by_id(&skill_id)
        .map_err(|e| e.to_string())?
        .map(|s| repo_cache_lock_key(&s.repository_url, &skill_id))
        .unwrap_or_else(|| skill_id.to_ascii_lowercase());
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;

    with_skill_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .prepare_skill_installation(&skill_id, &locale)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 确认安装技能：从缓存复制到目标目录、标记为已安装并为 target_tools 创建链接
#[tauri::command]
pub async fn confirm_skill_installation(
    state: State<'_, AppState>,
    skill_id: String,
    install_path: Option<String>,
    allow_partial_scan: Option<bool>,
    target_tools: Option<Vec<String>>,
) -> Result<(), String> {
    let lock_key = state
        .db
        .get_skill_by_id(&skill_id)
        .map_err(|e| e.to_string())?
        .map(|s| repo_cache_lock_key(&s.repository_url, &skill_id))
        .unwrap_or_else(|| skill_id.to_ascii_lowercase());
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .confirm_skill_installation(
                &skill_id,
                install_path,
                allow_partial_scan_or_default(allow_partial_scan),
                target_tools.unwrap_or_default(),
            )
            .map_err(|e| e.to_string())
    })
    .await
}

/// 取消安装技能：删除已下载的文件
#[tauri::command]
pub async fn cancel_skill_installation(
    state: State<'_, AppState>,
    skill_id: String,
) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .cancel_skill_installation(&skill_id)
            .map_err(|e| e.to_string())
    })
    .await
}

/// 卸载 skill
#[tauri::command]
pub async fn uninstall_skill(state: State<'_, AppState>, skill_id: String) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .uninstall_skill(&skill_id)
            .map_err(|e| e.to_string())
    })
    .await
}

/// 卸载特定路径的技能
#[tauri::command]
pub async fn uninstall_skill_path(
    state: State<'_, AppState>,
    skill_id: String,
    path: String,
) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .uninstall_skill_path(&skill_id, &path)
            .map_err(|e| e.to_string())
    })
    .await
}

/// 删除 skill 记录
#[tauri::command]
pub async fn delete_skill(state: State<'_, AppState>, skill_id: String) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    state.db.delete_skill(&skill_id).map_err(|e| e.to_string())
}

/// 扫描本地技能目录并导入未追踪的技能
#[tauri::command]
pub async fn scan_local_skills(state: State<'_, AppState>) -> Result<Vec<Skill>, String> {
    let _skills_write_guard = state.skills_rwlock.write().await;
    with_skill_manager_blocking(&state, |manager| {
        manager.scan_local_skills().map_err(|e| e.to_string())
    })
    .await
}

/// 强制按磁盘实际状态刷新已安装技能的工具链接，并返回刷新后的已安装列表。
#[tauri::command]
pub async fn refresh_skill_links(state: State<'_, AppState>) -> Result<Vec<Skill>, String> {
    let _skills_write_guard = state.skills_rwlock.write().await;
    with_skill_manager_blocking(&state, |manager| {
        manager.refresh_skill_links().map_err(|e| e.to_string())
    })
    .await
}

/// 清理指定仓库的缓存
#[tauri::command]
pub async fn clear_repository_cache(
    state: State<'_, AppState>,
    repo_id: String,
) -> Result<(), String> {
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let repo = state
        .db
        .get_repository(&repo_id)
        .map_err(|e| e.to_string())?
        .ok_or("[REPOSITORY_NOT_FOUND] 仓库不存在")?;

    let lock_key = repo_cache_lock_key(&repo.url, &repo.id);
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;

    let repo = state
        .db
        .get_repository(&repo_id)
        .map_err(|e| e.to_string())?
        .ok_or("[REPOSITORY_NOT_FOUND] 仓库不存在")?;

    if let Some(cache_path) = &repo.cache_path {
        let cache_path_buf = std::path::PathBuf::from(cache_path);

        // 验证缓存路径是否在预期的缓存目录中
        let expected_cache_base = dirs::cache_dir()
            .ok_or("[CACHE_DIR_UNAVAILABLE] 无法获取缓存目录".to_string())?
            .join("agent-skills-guard")
            .join("repositories");

        // 删除整个仓库缓存目录（包括archive.zip和extracted/）
        if let Some(parent) = cache_path_buf.parent() {
            // 安全检查：确保路径在预期的缓存目录中
            let checked_parent = if parent.exists() {
                Some(
                    crate::services::github::repository_cache_cleanup_target(
                        parent,
                        &expected_cache_base,
                    )
                    .map_err(|e| e.to_string())?,
                )
            } else {
                None
            };

            // 先清除数据库中的缓存信息
            state
                .db
                .clear_repository_cache_metadata(&repo_id)
                .map_err(|e| e.to_string())?;

            // 然后删除文件（卸荷至 blocking 线程，即使失败也不影响数据库一致性）
            if let Some(parent) = checked_parent {
                let _ = tokio::task::spawn_blocking(move || {
                    if let Err(e) = std::fs::remove_dir_all(&parent) {
                        log::warn!(
                            "删除缓存目录失败，但数据库已清理: {:?}，错误: {}",
                            parent,
                            e
                        );
                    } else {
                        log::info!("已删除缓存目录: {:?}", parent);
                    }
                })
                .await;
            }
        }
    }

    Ok(())
}

/// 刷新仓库缓存（清理后重新扫描）
#[tauri::command]
pub async fn refresh_repository_cache(
    state: State<'_, AppState>,
    repo_id: String,
) -> Result<Vec<Skill>, String> {
    // 先清理缓存
    clear_repository_cache(state.clone(), repo_id.clone()).await?;

    // 重新扫描（会自动下载新版本）
    scan_repository(state, repo_id).await
}

/// 一键清除所有仓库缓存（但保留仓库记录）
#[tauri::command]
pub async fn clear_all_repository_caches(
    state: State<'_, AppState>,
) -> Result<ClearAllCachesResult, String> {
    let _cache_write_guard = state.repo_cache_rwlock.write().await;
    let db = Arc::clone(&state.db);
    tokio::task::spawn_blocking(move || {
        let repos = db.get_repositories().map_err(|e| e.to_string())?;
        let mut cleared_count = 0;
        let mut failed_count = 0;
        let mut total_size_freed: u64 = 0;

        let cache_base_dir = dirs::cache_dir()
            .ok_or("[CACHE_DIR_UNAVAILABLE] 无法获取缓存目录".to_string())?
            .join("agent-skills-guard")
            .join("repositories");

        if !cache_base_dir.exists() {
            return Ok(ClearAllCachesResult {
                total_repositories: repos.len(),
                cleared_count: 0,
                failed_count: 0,
                total_size_freed: 0,
            });
        }

        for repo in &repos {
            if let Some(cache_path) = &repo.cache_path {
                let cache_path_buf = std::path::PathBuf::from(cache_path);
                if let Some(parent) = cache_path_buf.parent() {
                    let checked_parent = if parent.exists() {
                        match crate::services::github::repository_cache_cleanup_target(
                            parent,
                            &cache_base_dir,
                        ) {
                            Ok(path) => Some(path),
                            Err(error) => {
                                log::warn!("{error}");
                                failed_count += 1;
                                continue;
                            }
                        }
                    } else {
                        None
                    };
                    let parent = checked_parent.as_deref().unwrap_or(parent);

                    if parent.exists() {
                        if let Ok(size) = dir_size(parent) {
                            total_size_freed += size;
                        }
                    }

                    if let Err(e) = db.clear_repository_cache_metadata(&repo.id) {
                        log::warn!("清除仓库 {} 的缓存元数据失败: {}", repo.name, e);
                        failed_count += 1;
                        continue;
                    }

                    if parent.exists() {
                        if let Err(e) = std::fs::remove_dir_all(parent) {
                            log::warn!("删除缓存目录失败: {:?}，错误: {}", parent, e);
                            failed_count += 1;
                        } else {
                            log::info!("已删除缓存目录: {:?}", parent);
                            cleared_count += 1;
                        }
                    } else {
                        cleared_count += 1;
                    }
                }
            }
        }

        log::info!(
            "清除所有缓存完成: 成功 {}, 失败 {}, 释放 {} 字节",
            cleared_count,
            failed_count,
            total_size_freed
        );

        Ok(ClearAllCachesResult {
            total_repositories: repos.len(),
            cleared_count,
            failed_count,
            total_size_freed,
        })
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

/// 获取缓存统计信息（卸荷至 blocking 线程执行目录统计）
#[tauri::command]
pub async fn get_cache_stats(state: State<'_, AppState>) -> Result<CacheStats, String> {
    let db = Arc::clone(&state.db);
    tokio::task::spawn_blocking(move || {
        let repos = db.get_repositories().map_err(|e| e.to_string())?;
        let mut total_cached = 0;
        let mut total_size: u64 = 0;

        for repo in &repos {
            if let Some(cache_path) = &repo.cache_path {
                if let Some(parent) = std::path::PathBuf::from(cache_path).parent() {
                    if parent.exists() {
                        total_cached += 1;
                        if let Ok(size) = dir_size(parent) {
                            total_size += size;
                        }
                    }
                }
            }
        }

        Ok(CacheStats {
            total_repositories: repos.len(),
            cached_repositories: total_cached,
            total_size_bytes: total_size,
        })
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

/// 计算目录大小
fn dir_size(path: &std::path::Path) -> Result<u64, std::io::Error> {
    use walkdir::WalkDir;

    let mut size = 0;

    for entry in WalkDir::new(path).into_iter().filter_map(|e| e.ok()) {
        if entry.file_type().is_file() {
            size += entry.metadata()?.len();
        }
    }

    Ok(size)
}

/// 缓存统计信息
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CacheStats {
    pub total_repositories: usize,
    pub cached_repositories: usize,
    pub total_size_bytes: u64,
}

/// 清除所有缓存的结果
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ClearAllCachesResult {
    pub total_repositories: usize,
    pub cleared_count: usize,
    pub failed_count: usize,
    pub total_size_freed: u64,
}

fn path_is_within_allowed_roots(canonical_path: &Path, allowed_paths: &[PathBuf]) -> bool {
    allowed_paths.iter().any(|allowed| {
        allowed
            .canonicalize()
            .map(|canonical_allowed| canonical_path.starts_with(canonical_allowed))
            .unwrap_or(false)
    })
}

#[cfg(target_os = "windows")]
fn shell_open_path(path: &Path) -> String {
    let value = path.to_string_lossy();
    if let Some(rest) = value.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{}", rest)
    } else if let Some(rest) = value.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        value.into_owned()
    }
}

#[cfg(not(target_os = "windows"))]
fn shell_open_path(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

/// 打开技能目录
#[tauri::command]
pub async fn open_skill_directory(
    state: State<'_, AppState>,
    local_path: String,
) -> Result<(), String> {
    use crate::services::agent_tools::AgentTool;
    use std::process::Command;

    let path = std::path::Path::new(&local_path);

    // 验证路径是否存在且为目录
    if !path.exists() || !path.is_dir() {
        return Err(format!(
            "[DIR_NOT_FOUND] Path does not exist or is not a directory: {}",
            local_path
        ));
    }

    // 规范化路径，防止路径遍历
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("[PATH_RESOLVE_FAILED] Failed to resolve path: {}", e))?;

    // 验证路径在允许的范围内（技能安装目录或缓存目录）
    let allowed = {
        let mut allowed_paths: Vec<std::path::PathBuf> = Vec::new();

        // 允许的目录：用户 .claude 目录 及统一源目录 .agents
        if let Some(home) = dirs::home_dir() {
            allowed_paths.push(home.join(".claude"));
            allowed_paths.push(home.join(".agents"));
        }

        for tool in AgentTool::all() {
            if let Some(tool_dir) = tool.default_skills_dir() {
                allowed_paths.push(tool_dir.clone());
                if let Some(parent) = tool_dir.parent() {
                    allowed_paths.push(parent.to_path_buf());
                }
            }
        }

        // 允许的目录：应用缓存目录
        if let Some(cache_dir) = dirs::cache_dir() {
            allowed_paths.push(cache_dir.join("agent-skills-guard"));
        }

        // 允许的目录：数据库中记录的已安装技能路径
        if let Ok(skills) = state.db.get_skills() {
            for skill in skills {
                if let Some(paths) = &skill.local_paths {
                    for p in paths {
                        if let Ok(cp) = std::path::Path::new(p).canonicalize() {
                            allowed_paths.push(cp);
                        }
                    }
                }
                if let Some(p) = &skill.local_path {
                    if let Ok(cp) = std::path::Path::new(p).canonicalize() {
                        allowed_paths.push(cp);
                    }
                }
            }
        }

        path_is_within_allowed_roots(&canonical, &allowed_paths)
    };

    if !allowed {
        return Err("[PATH_NOT_ALLOWED] Path is not within an allowed directory".to_string());
    }

    let canonical_str = shell_open_path(&canonical);

    #[cfg(target_os = "windows")]
    {
        Command::new("explorer")
            .arg(&canonical_str)
            .spawn()
            .map_err(|e| format!("[DIR_OPEN_FAILED] Failed to open directory: {}", e))?;
    }

    #[cfg(target_os = "macos")]
    {
        Command::new("open")
            .arg(&canonical_str)
            .spawn()
            .map_err(|e| format!("[DIR_OPEN_FAILED] Failed to open directory: {}", e))?;
    }

    #[cfg(target_os = "linux")]
    {
        Command::new("xdg-open")
            .arg(&canonical_str)
            .spawn()
            .map_err(|e| format!("[DIR_OPEN_FAILED] Failed to open directory: {}", e))?;
    }

    Ok(())
}

/// 获取默认的用户目录安装路径
#[tauri::command]
pub async fn get_default_install_path() -> Result<String, String> {
    let user_path = AgentTool::Agents
        .default_skills_dir()
        .ok_or("[HOME_DIR_UNAVAILABLE] 无法获取用户主目录")?;

    Ok(user_path.to_string_lossy().to_string())
}

/// 打开文件夹选择器，让用户选择自定义安装路径（卸荷至 blocking 线程避免阻塞 Tokio worker）
#[tauri::command]
pub async fn select_custom_install_path(app: tauri::AppHandle) -> Result<Option<String>, String> {
    use tauri_plugin_dialog::DialogExt;

    tokio::task::spawn_blocking(move || {
        let folder_path = app
            .dialog()
            .file()
            .set_title("选择技能安装目录")
            .blocking_pick_folder();

        if let Some(file_path) = folder_path {
            let path = std::path::PathBuf::from(file_path.to_string());
            let test_file = path.join(".write_test");
            match std::fs::write(&test_file, "test") {
                Ok(_) => {
                    let _ = std::fs::remove_file(&test_file);
                    Ok(Some(path.to_string_lossy().to_string()))
                }
                Err(_) => Err("[DIR_NOT_WRITABLE] 选择的目录不可写，请检查权限".to_string()),
            }
        } else {
            Ok(None)
        }
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

#[cfg(test)]
mod install_path_tests {
    #[tokio::test]
    async fn default_install_path_uses_agents_skills_directory() {
        let path = super::get_default_install_path().await.unwrap();
        let normalized = path.replace('\\', "/");

        assert!(
            normalized.ends_with("/.agents/skills"),
            "expected default skill install path to use .agents, got {path}"
        );
    }
}

use crate::services::featured_yaml::{
    load_cached_or_default, refresh_and_cache, DEFAULT_FEATURED_YAML, FEATURED_REMOTE_URL,
};

#[derive(Debug, serde::Deserialize)]
struct FeaturedRepositoriesWrapper {
    #[serde(default, alias = "featured_repositories")]
    repositories: Option<FeaturedRepositoriesConfig>,
}

fn parse_featured_repositories_yaml(
    yaml_content: &str,
) -> Result<FeaturedRepositoriesConfig, String> {
    let wrapper: FeaturedRepositoriesWrapper = serde_yaml::from_str(yaml_content)
        .map_err(|e| format!("Failed to parse featured repositories wrapper: {e}"))?;
    if let Some(config) = wrapper.repositories {
        return Ok(config);
    }
    serde_yaml::from_str::<FeaturedRepositoriesConfig>(yaml_content)
        .map_err(|e| format!("Failed to parse featured repositories: {e}"))
}

/// 获取精选仓库列表
#[tauri::command]
pub async fn get_featured_repositories(
    app: tauri::AppHandle,
) -> Result<FeaturedRepositoriesConfig, String> {
    load_cached_or_default(
        &app,
        "featured-repositories.yaml",
        DEFAULT_FEATURED_YAML,
        "精选仓库",
        parse_featured_repositories_yaml,
    )
}

/// 刷新精选仓库列表（从 GitHub 下载最新 YAML 并写入 app_data_dir 缓存）
#[tauri::command]
pub async fn refresh_featured_repositories(
    app: tauri::AppHandle,
) -> Result<FeaturedRepositoriesConfig, String> {
    refresh_and_cache(
        &app,
        "featured-repositories.yaml",
        FEATURED_REMOTE_URL,
        parse_featured_repositories_yaml,
    )
    .await
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct ImportFeaturedRepositoriesResult {
    pub total_count: usize,
    pub added_count: usize,
    pub skipped_count: usize,
}

/// 导入精选仓库到「我的仓库」
///
/// - 默认导入 `official` + `community`
/// - 会跳过已存在的仓库 URL，避免覆盖已有记录/扫描状态
#[tauri::command]
pub async fn import_featured_repositories(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
    category_ids: Option<Vec<String>>,
) -> Result<ImportFeaturedRepositoriesResult, String> {
    let category_ids =
        category_ids.unwrap_or_else(|| vec!["official".to_string(), "community".to_string()]);

    let config = get_featured_repositories(app).await?;
    let existing_repos: HashMap<String, Repository> = state
        .db
        .get_repositories()
        .map_err(|e| e.to_string())?
        .into_iter()
        .map(|r| (r.url.clone(), r))
        .collect();

    let mut total_count = 0usize;
    let mut added_count = 0usize;
    let mut skipped_count = 0usize;

    for category in config
        .categories
        .into_iter()
        .filter(|c| category_ids.contains(&c.id))
    {
        for repo in category.repositories {
            total_count += 1;

            if let Some(mut existing) = existing_repos.get(&repo.url).cloned() {
                // 已存在：更新名称（如果精选配置的名称更新了）
                if existing.name != repo.name {
                    existing.name = repo.name;
                    state
                        .db
                        .add_repository(&existing)
                        .map_err(|e| e.to_string())?;
                }
                skipped_count += 1;
                continue;
            }

            let new_repo = Repository::new(repo.url.clone(), repo.name);
            state
                .db
                .add_repository(&new_repo)
                .map_err(|e| e.to_string())?;
            added_count += 1;
        }
    }

    Ok(ImportFeaturedRepositoriesResult {
        total_count,
        added_count,
        skipped_count,
    })
}

/// 重置应用的本地数据（数据库 + 缓存 + 配置文件）
///
/// 注意：不会删除用户自定义的技能安装目录中的文件，只会清空应用自身的索引/缓存。
#[tauri::command]
pub async fn reset_app_data(
    app: tauri::AppHandle,
    state: State<'_, AppState>,
) -> Result<(), String> {
    let _cache_write_guard = state.repo_cache_rwlock.write().await;
    let _skills_write_guard = state.skills_rwlock.write().await;
    let _plugins_write_guard = state.plugins_rwlock.write().await;
    let _cli = state.local_cli_operation.lock().await;
    state.local_cli_generation.fetch_add(1, Ordering::SeqCst);
    *state
        .cli_scan_cache
        .write()
        .unwrap_or_else(|e| e.into_inner()) = None;

    let db = Arc::clone(&state.db);
    let app_dir = app
        .path()
        .app_data_dir()
        .map_err(|e| format!("Failed to get app data directory: {}", e))?;

    tokio::task::spawn_blocking(move || {
        // 1) 清空数据库内容（含 WAL checkpoint 与 VACUUM，放在 blocking 线程）
        db.reset_all_data()
            .map_err(|e| format!("Failed to reset database: {}", e))?;

        // 2) 清理 app_data_dir 下除数据库文件外的内容
        if let Ok(entries) = std::fs::read_dir(&app_dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                let file_name = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
                if file_name.starts_with("agent-skills.db") {
                    continue;
                }
                if path.is_dir() {
                    if let Err(e) = std::fs::remove_dir_all(&path) {
                        log::warn!("清理 app data 子目录失败: {:?}, 错误: {}", path, e);
                    }
                } else if path.exists() {
                    if let Err(e) = std::fs::remove_file(&path) {
                        log::warn!("清理 app data 文件失败: {:?}, 错误: {}", path, e);
                    }
                }
            }
        }

        // 3) 清理 cache_dir 下的应用缓存
        if let Some(cache_dir) = dirs::cache_dir() {
            let cache_root = cache_dir.join("agent-skills-guard");
            if cache_root.exists() {
                if let Err(e) = std::fs::remove_dir_all(&cache_root) {
                    log::warn!("清理 cache_dir 失败: {:?}, 错误: {}", cache_root, e);
                }
            }
        }

        Ok(())
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

/// 检查仓库是否已添加
#[tauri::command]
pub async fn is_repository_added(state: State<'_, AppState>, url: String) -> Result<bool, String> {
    let url = Repository::normalize_github_url(&url).map_err(|e| e.to_string())?;
    state
        .db
        .repository_url_exists(&url)
        .map_err(|e| e.to_string())
}

/// 检查已安装技能的更新：按 (owner, repo) 分组先查仓库 HEAD SHA，未变动仓库整组短路跳过单技能 API 请求。
/// 返回：Vec<(skill_id, latest_commit_sha)>
#[tauri::command]
pub async fn check_skills_updates(
    state: State<'_, AppState>,
) -> Result<Vec<(String, String)>, String> {
    let installed_skills = with_skill_manager_blocking(&state, |manager| {
        manager
            .get_installed_skills_cached()
            .map_err(|e| e.to_string())
    })
    .await?;

    let github = Arc::clone(&state.github);
    let semaphore = Arc::new(Semaphore::new(8));

    // 1. 按 (owner, repo) 分组，先并发拉取每个仓库的 HEAD SHA
    let mut skills_by_repo: HashMap<(String, String), Vec<Skill>> = HashMap::new();
    for skill in installed_skills
        .into_iter()
        .filter(|s| s.repository_url != LOCAL_REPOSITORY_URL)
    {
        match Repository::from_github_url(&skill.repository_url) {
            Ok((owner, repo)) => {
                skills_by_repo.entry((owner, repo)).or_default().push(skill);
            }
            Err(e) => log::warn!("无法解析仓库 URL {}: {}", skill.repository_url, e),
        }
    }

    let mut head_tasks = Vec::with_capacity(skills_by_repo.len());
    for (owner, repo) in skills_by_repo.keys().cloned() {
        let github = Arc::clone(&github);
        let sem = Arc::clone(&semaphore);
        head_tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok();
            let head = github
                .get_repository_default_branch_sha(&owner, &repo)
                .await
                .ok()
                .flatten();
            ((owner, repo), head)
        }));
    }

    let mut repo_heads: HashMap<(String, String), Option<String>> = HashMap::new();
    for task in head_tasks {
        if let Ok((key, head)) = task.await {
            repo_heads.insert(key, head);
        }
    }

    // 2. 对 installed_commit_sha 与仓库 HEAD 匹配的技能直接短路跳过；其余并发执行路径级检查
    let mut tasks = Vec::new();
    for ((owner, repo), repo_skills) in skills_by_repo {
        let repo_head = repo_heads
            .get(&(owner.clone(), repo.clone()))
            .cloned()
            .flatten();
        for skill in repo_skills {
            if let (Some(installed), Some(head)) =
                (skill.installed_commit_sha.as_deref(), repo_head.as_deref())
            {
                if crate::services::github::shas_match(installed, head) {
                    log::debug!("技能 {} 与仓库 HEAD 匹配，短路跳过更新查询", skill.name);
                    continue;
                }
            }
            let github = Arc::clone(&github);
            let sem = Arc::clone(&semaphore);
            let owner = owner.clone();
            let repo = repo.clone();
            tasks.push(tokio::spawn(async move {
                let _permit = sem.acquire().await.unwrap();
                let result = github
                    .check_skill_update(
                        &owner,
                        &repo,
                        &skill.file_path,
                        skill.installed_commit_sha.as_deref(),
                    )
                    .await;
                (skill.id, skill.name, result)
            }));
        }
    }

    let mut updates = Vec::new();
    let mut canonical_corrections: Vec<(String, String)> = Vec::new();
    for task in tasks {
        match task.await {
            Ok((skill_id, skill_name, Ok(status))) => match status {
                SkillUpdateStatus::UpdateAvailable { latest_sha } => {
                    log::info!("技能 {} 有更新可用: {}", skill_name, latest_sha);
                    updates.push((skill_id, latest_sha));
                }
                SkillUpdateStatus::UpToDate {
                    canonical_sha: Some(sha),
                } => {
                    log::info!(
                        "技能 {} 已是最新；将把 installed_commit_sha 迁移为规范形态 {}",
                        skill_name,
                        sha
                    );
                    canonical_corrections.push((skill_id, sha));
                }
                SkillUpdateStatus::UpToDate {
                    canonical_sha: None,
                } => {
                    log::debug!("技能 {} 无更新", skill_name);
                }
                SkillUpdateStatus::Unknown => {
                    log::debug!("技能 {} 无法判断更新状态", skill_name);
                }
            },
            Ok((_, skill_name, Err(e))) => {
                log::warn!("检查技能 {} 更新时出错: {}", skill_name, e);
            }
            Err(e) => {
                log::warn!("检查更新任务 panic: {}", e);
            }
        }
    }

    if !canonical_corrections.is_empty() {
        let manager = Arc::clone(&state.skill_manager);
        let _ = tokio::task::spawn_blocking(move || {
            let mut migrated = 0usize;
            for (skill_id, sha) in &canonical_corrections {
                match manager.migrate_installed_commit_sha(skill_id, sha) {
                    Ok(true) => migrated += 1,
                    Ok(false) => {}
                    Err(e) => log::warn!(
                        "写回 skill {} 的 installed_commit_sha 失败: {}",
                        skill_id,
                        e
                    ),
                }
            }
            if migrated > 0 {
                log::info!(
                    "已迁移 {} 个技能的 installed_commit_sha 为 path-aware 形态",
                    migrated
                );
            }
        })
        .await;
    }

    log::info!("检查更新完成，发现 {} 个技能有更新", updates.len());
    Ok(updates)
}

/// 准备技能更新
#[tauri::command]
pub async fn prepare_skill_update(
    state: State<'_, AppState>,
    skill_id: String,
    locale: String,
) -> Result<(crate::models::security::SecurityReport, Vec<String>), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .prepare_skill_update(&skill_id, &locale)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 确认技能更新
#[tauri::command]
pub async fn confirm_skill_update(
    state: State<'_, AppState>,
    skill_id: String,
    force_overwrite: bool,
    allow_partial_scan: Option<bool>,
) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .confirm_skill_update(
                &skill_id,
                force_overwrite,
                allow_partial_scan_or_default(allow_partial_scan),
            )
            .map_err(|e| e.to_string())
    })
    .await
}

/// 取消技能更新
#[tauri::command]
pub async fn cancel_skill_update(
    state: State<'_, AppState>,
    skill_id: String,
) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .cancel_skill_update(&skill_id)
            .map_err(|e| e.to_string())
    })
    .await
}

/// 检查并自动并发扫描未扫描的仓库（Semaphore(4) 限流）
#[tauri::command]
pub async fn auto_scan_unscanned_repositories(
    state: State<'_, AppState>,
) -> Result<Vec<String>, String> {
    let unscanned_repos = state
        .db
        .get_unscanned_repositories()
        .map_err(|e| e.to_string())?;

    if unscanned_repos.is_empty() {
        log::info!("没有需要自动扫描的仓库");
        return Ok(vec![]);
    }

    log::info!(
        "发现 {} 个未扫描的仓库，开始并发自动扫描...",
        unscanned_repos.len()
    );

    let semaphore = Arc::new(Semaphore::new(4));
    let mut tasks = Vec::with_capacity(unscanned_repos.len());
    for repo_id in unscanned_repos {
        let db = Arc::clone(&state.db);
        let github = Arc::clone(&state.github);
        let rwlock = Arc::clone(&state.repo_cache_rwlock);
        let locks = Arc::clone(&state.repo_cache_locks);
        let skills_rw = Arc::clone(&state.skills_rwlock);
        let plugins_rw = Arc::clone(&state.plugins_rwlock);
        let sem = Arc::clone(&semaphore);
        tasks.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.ok()?;
            log::info!("自动扫描仓库: {}", repo_id);
            match scan_repository_inner(
                db,
                github,
                rwlock,
                locks,
                skills_rw,
                plugins_rw,
                repo_id.clone(),
            )
            .await
            {
                Ok(skills) => {
                    log::info!("仓库 {} 扫描成功，发现 {} 个技能", repo_id, skills.len());
                    Some(repo_id)
                }
                Err(e) => {
                    log::warn!("仓库 {} 扫描失败: {}", repo_id, e);
                    None
                }
            }
        }));
    }

    let mut scanned_repos = Vec::new();
    for task in tasks {
        if let Ok(Some(repo_id)) = task.await {
            scanned_repos.push(repo_id);
        }
    }

    log::info!("自动扫描完成，成功扫描 {} 个仓库", scanned_repos.len());
    Ok(scanned_repos)
}

/// 列出所有支持的编程工具及其状态（纯只读 SQL，零磁盘遍历副作用）
#[tauri::command]
pub async fn list_agent_tools(
    state: State<'_, AppState>,
) -> Result<Vec<crate::services::AgentToolInfo>, String> {
    use crate::services::agent_tools::{AgentTool, AgentToolInfo};

    let skills = with_skill_manager_blocking(&state, |manager| {
        manager
            .get_installed_skills_cached()
            .map_err(|e| e.to_string())
    })
    .await?;

    let tool_list = AgentTool::all()
        .into_iter()
        .map(|tool| {
            let count = skills
                .iter()
                .filter(|s| {
                    s.installed
                        && (s.linked_tools.contains(&tool.id().to_string())
                            || (tool == AgentTool::Agents && !s.is_local_only))
                })
                .count();
            AgentToolInfo::from_tool(&tool, count)
        })
        .collect();

    Ok(tool_list)
}

/// 为指定 skill 重建到目标工具的链接（按 skill_id 串行化并卸荷至 blocking 线程）
#[tauri::command]
pub async fn sync_skill_to_tools(
    state: State<'_, AppState>,
    skill_id: String,
    tools: Vec<String>,
) -> Result<(), String> {
    let _skills_read_guard = state.skills_rwlock.read().await;
    let _skill_guard = state.skill_op_locks.lock(&skill_id).await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .sync_skill_to_tools(&skill_id, tools)
            .map_err(|e| e.to_string())
    })
    .await
}

/// 批量为所有受管 skill 同步到指定工具（持有 skills_rwlock 写锁并卸荷至 blocking 线程）
#[tauri::command]
pub async fn sync_all_skills_to_tools(
    state: State<'_, AppState>,
    tools: Vec<String>,
) -> Result<(), String> {
    let _skills_write_guard = state.skills_rwlock.write().await;
    with_skill_manager_blocking(&state, move |manager| {
        manager
            .sync_all_skills_to_tools(tools)
            .map_err(|e| e.to_string())
    })
    .await
}
