use crate::commands::featured_marketplaces;
use crate::commands::AppState;
use crate::i18n::validate_locale;
use crate::models::{Plugin, SecurityReport};
use crate::security::{scan_directory, ScanOptions};
use crate::services::plugin_manager::{
    ClaudeMarketplace, MarketplaceRemoveResult, MarketplaceUpdateResult, PluginInstallResult,
    PluginUninstallResult, PluginUpdateResult, SkillPluginUpgradeCandidate,
};
use chrono::Utc;
use rayon::prelude::*;
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use tauri::State;

/// PluginManager 的准备/CLI 操作混合了异步 I/O、同步安全扫描和同步 PTY。
/// 将整个 future 固定在 blocking 线程，避免扫描或等待 CLI 时占住 Tokio worker；
/// 无需外层全局锁，由调用方按 plugin_id / marketplace_name 持有分片锁。
async fn with_plugin_manager_async_blocking<T, F>(state: &AppState, work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: for<'a> FnOnce(
            &'a crate::services::PluginManager,
        ) -> Pin<Box<dyn Future<Output = Result<T, String>> + Send + 'a>>
        + Send
        + 'static,
{
    let plugin_manager = Arc::clone(&state.plugin_manager);
    let runtime = tokio::runtime::Handle::try_current()
        .map_err(|e| format!("[RUNTIME_UNAVAILABLE] Tokio runtime unavailable: {e}"))?;
    tokio::task::spawn_blocking(move || runtime.block_on(work(&plugin_manager)))
        .await
        .map_err(|e| format!("[TASK_JOIN_ERROR] Task join error: {}", e))?
}

/// 获取所有 plugins
#[tauri::command]
pub async fn get_plugins(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    locale: Option<String>,
) -> Result<Vec<Plugin>, String> {
    let locale = validate_locale(locale.as_deref().unwrap_or("en")).to_string();
    let featured_config = featured_marketplaces::get_featured_marketplaces(app)
        .await
        .ok();

    // 精选市场同步与 Claude CLI 状态同步属于全表插件写操作，持有 plugins_rwlock 写锁防止覆盖并发单插件状态
    if let Some(config) = featured_config {
        let _plugins_write = state.plugins_rwlock.write().await;
        let sync_locale = locale.clone();
        if let Err(e) = with_plugin_manager_async_blocking(&state, move |manager| {
            Box::pin(async move {
                manager
                    .sync_featured_marketplaces(&config, &sync_locale, None, true)
                    .await
                    .map_err(|error| error.to_string())
            })
        })
        .await
        {
            log::warn!("同步精选插件清单失败: {}", e);
        }
    }

    {
        let _plugins_write = state.plugins_rwlock.write().await;
        if let Err(e) = with_plugin_manager_async_blocking(&state, |manager| {
            Box::pin(async move {
                manager
                    .sync_claude_installed_state(None)
                    .await
                    .map_err(|error| error.to_string())
            })
        })
        .await
        {
            log::warn!("同步 Claude plugins 状态失败: {}", e);
        }
    }

    state.db.get_plugins().map_err(|e| e.to_string())
}

/// 获取 plugins（不触发 CLI 同步，仅读取 DB）
#[tauri::command]
pub async fn get_plugins_cached(state: State<'_, AppState>) -> Result<Vec<Plugin>, String> {
    state.db.get_plugins().map_err(|e| e.to_string())
}

/// 仅同步精选市场插件清单（不触发 Claude CLI）
#[tauri::command]
pub async fn sync_featured_marketplace_plugins(
    state: State<'_, AppState>,
    app: tauri::AppHandle,
    locale: String,
) -> Result<Vec<Plugin>, String> {
    let locale = validate_locale(&locale).to_string();
    let featured_config = featured_marketplaces::get_featured_marketplaces(app)
        .await
        .map_err(|e| e.to_string())?;

    {
        let _plugins_write = state.plugins_rwlock.write().await;
        with_plugin_manager_async_blocking(&state, move |manager| {
            Box::pin(async move {
                manager
                    .sync_featured_marketplaces(&featured_config, &locale, None, false)
                    .await
                    .map_err(|e| e.to_string())
            })
        })
        .await?;
    }

    state.db.get_plugins().map_err(|e| e.to_string())
}

/// 准备安装 plugin：下载并扫描 marketplace repo
#[tauri::command]
pub async fn prepare_plugin_installation(
    state: State<'_, AppState>,
    plugin_id: String,
    locale: String,
) -> Result<SecurityReport, String> {
    let lock_key = state
        .db
        .get_plugin_by_id(&plugin_id)
        .map_err(|e| e.to_string())?
        .map(|p| super::repo_cache_lock_key(&p.repository_url, &plugin_id))
        .unwrap_or_else(|| plugin_id.to_ascii_lowercase());
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;
    let _plugins_read_guard = state.plugins_rwlock.read().await;
    let _plugin_guard = state.plugin_op_locks.lock(&plugin_id).await;

    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .prepare_plugin_installation(&plugin_id, &locale)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 确认安装 plugin：驱动 Claude Code CLI 执行安装
#[tauri::command]
pub async fn confirm_plugin_installation(
    state: State<'_, AppState>,
    plugin_id: String,
    claude_command: Option<String>,
    locale: Option<String>,
) -> Result<PluginInstallResult, String> {
    let lock_key = state
        .db
        .get_plugin_by_id(&plugin_id)
        .map_err(|e| e.to_string())?
        .map(|p| super::repo_cache_lock_key(&p.repository_url, &plugin_id))
        .unwrap_or_else(|| plugin_id.to_ascii_lowercase());
    let _cache_read_guard = state.repo_cache_rwlock.read().await;
    let _repo_cache_guard = state.repo_cache_locks.lock(&lock_key).await;
    let _plugins_read_guard = state.plugins_rwlock.read().await;
    let _plugin_guard = state.plugin_op_locks.lock(&plugin_id).await;
    let locale = locale.unwrap_or_else(|| rust_i18n::locale().to_string());
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .confirm_plugin_installation_in_locale(
                    &plugin_id,
                    claude_command,
                    validate_locale(&locale),
                )
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 取消 plugin 安装准备状态
#[tauri::command]
pub async fn cancel_plugin_installation(
    state: State<'_, AppState>,
    plugin_id: String,
) -> Result<(), String> {
    let _plugins_read_guard = state.plugins_rwlock.read().await;
    let _plugin_guard = state.plugin_op_locks.lock(&plugin_id).await;
    let manager = Arc::clone(&state.plugin_manager);
    tokio::task::spawn_blocking(move || {
        manager
            .cancel_plugin_installation(&plugin_id)
            .map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

/// 卸载 plugin
#[tauri::command]
pub async fn uninstall_plugin(
    state: State<'_, AppState>,
    plugin_id: String,
    claude_command: Option<String>,
) -> Result<PluginUninstallResult, String> {
    let _plugins_write_guard = state.plugins_rwlock.write().await;
    let _plugin_guard = state.plugin_op_locks.lock(&plugin_id).await;
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .uninstall_plugin(&plugin_id, claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 移除整个 marketplace（会自动卸载该 marketplace 的所有 plugins）
#[tauri::command]
pub async fn remove_marketplace(
    state: State<'_, AppState>,
    marketplace_name: String,
    marketplace_repo: String,
    claude_command: Option<String>,
) -> Result<MarketplaceRemoveResult, String> {
    let _plugins_write_guard = state.plugins_rwlock.write().await;
    let _mp_guard = state
        .plugin_op_locks
        .lock(&format!("mp:{}", marketplace_name.to_ascii_lowercase()))
        .await;
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .remove_marketplace(&marketplace_name, &marketplace_repo, claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 获取 Claude Code 已配置的 marketplaces（来自 CLI）
#[tauri::command]
pub async fn get_claude_marketplaces(
    state: State<'_, AppState>,
    claude_command: Option<String>,
) -> Result<Vec<ClaudeMarketplace>, String> {
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .get_claude_marketplaces(claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 检查已安装 plugins 的更新（来自 CLI）
/// 返回：Vec<(plugin_id, latest_version)>
#[tauri::command]
pub async fn check_plugins_updates(
    state: State<'_, AppState>,
    claude_command: Option<String>,
) -> Result<Vec<(String, String)>, String> {
    let _plugins_write = state.plugins_rwlock.write().await;
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .check_plugins_updates(claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 更新单个 plugin（调用 Claude Code CLI）
#[tauri::command]
pub async fn update_plugin(
    state: State<'_, AppState>,
    plugin_id: String,
    claude_command: Option<String>,
) -> Result<PluginUpdateResult, String> {
    let _plugins_write = state.plugins_rwlock.write().await;
    let _plugin_guard = state.plugin_op_locks.lock(&plugin_id).await;
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .update_plugin(&plugin_id, claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 检查 marketplaces 的更新（基于本地安装目录的 git HEAD 对比）
/// 返回：Vec<(marketplace_name, latest_head_short_sha)>
#[tauri::command]
pub async fn check_marketplaces_updates(
    state: State<'_, AppState>,
    claude_command: Option<String>,
) -> Result<Vec<(String, String)>, String> {
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .check_marketplaces_updates(claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 更新单个 marketplace（调用 Claude Code CLI）
#[tauri::command]
pub async fn update_marketplace(
    state: State<'_, AppState>,
    marketplace_name: String,
    claude_command: Option<String>,
) -> Result<MarketplaceUpdateResult, String> {
    let _plugins_read = state.plugins_rwlock.read().await;
    let _mp_guard = state
        .plugin_op_locks
        .lock(&format!("mp:{}", marketplace_name.to_ascii_lowercase()))
        .await;
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .update_marketplace(&marketplace_name, claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 检测已安装 skills 中可升级为 Claude Code Plugin 的候选项
#[tauri::command]
pub async fn get_skill_plugin_upgrade_candidates(
    state: State<'_, AppState>,
    claude_command: Option<String>,
) -> Result<Vec<SkillPluginUpgradeCandidate>, String> {
    with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .get_skill_plugin_upgrade_candidates(claude_command)
                .await
                .map_err(|e| e.to_string())
        })
    })
    .await
}

/// 安全扫描所有已安装 plugins（读取 Claude CLI 提供的 installPath）
///
/// 返回：成功扫描的 plugin_id 列表（数据库 id）
#[tauri::command]
pub async fn scan_all_installed_plugins(
    state: State<'_, AppState>,
    locale: String,
    claude_command: Option<String>,
    scan_parallelism: Option<usize>,
) -> Result<Vec<String>, String> {
    let locale = validate_locale(&locale);

    let _plugins_write = state.plugins_rwlock.write().await;

    // 先同步 Claude CLI 的安装状态，确保 installPath 最新
    if let Err(e) = with_plugin_manager_async_blocking(&state, move |manager| {
        Box::pin(async move {
            manager
                .sync_claude_installed_state(claude_command)
                .await
                .map_err(|error| error.to_string())
        })
    })
    .await
    {
        log::warn!("同步 Claude plugins 状态失败（将继续扫描 DB 记录）: {}", e);
    }

    let parallelism = crate::commands::clamp_scan_parallelism(scan_parallelism);

    let db = state.db.clone();
    let locale_owned = locale.to_string();

    tokio::task::spawn_blocking(move || {
        scan_installed_plugins_blocking(db, locale_owned, parallelism)
    })
    .await
    .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

/// `scan_all_installed_plugins` 的同步主体，必须在阻塞线程上运行。
fn scan_installed_plugins_blocking(
    db: Arc<crate::services::Database>,
    locale_owned: String,
    parallelism: usize,
) -> Result<Vec<String>, String> {
    let plugins = db.get_plugins().map_err(|e| e.to_string())?;
    let installed_plugins: Vec<Plugin> = plugins.into_iter().filter(|p| p.installed).collect();

    let pool = crate::commands::scan_thread_pool(parallelism)?;

    let mut scanned = pool.install(|| {
        installed_plugins
            .par_iter()
            .enumerate()
            .filter_map(|(index, plugin)| {
                let install_path = plugin.claude_install_path.clone()?;
                let path = PathBuf::from(&install_path);
                if !path.exists() || !path.is_dir() {
                    log::warn!("Plugin directory does not exist: {:?}", path);
                    return None;
                }

                let report = match scan_directory(
                    path.to_str().unwrap_or(""),
                    &plugin.id,
                    &locale_owned,
                    ScanOptions {
                        skip_readme: true,
                        ..Default::default()
                    },
                ) {
                    Ok(report) => report,
                    Err(e) => {
                        log::warn!("Failed to scan plugin {}: {}", plugin.name, e);
                        return None;
                    }
                };

                // 出站前剥离 scanned_files（前端不读，仅徒增 DB / IPC 体积）
                let report = report.without_scanned_file_list();

                let mut updated = plugin.clone();
                updated.security_score = Some(report.score);
                updated.security_level = Some(report.level.as_str().to_string());
                updated.security_issues = Some(report.issues.clone());
                updated.security_report = Some(report.clone());
                updated.scanned_at = Some(Utc::now());

                if let Err(e) = db.save_plugin(&updated) {
                    log::warn!("Failed to save plugin {}: {}", updated.name, e);
                    return None;
                }

                Some((index, updated.id.clone()))
            })
            .collect::<Vec<(usize, String)>>()
    });

    scanned.sort_by_key(|(index, _)| *index);
    Ok(scanned.into_iter().map(|(_, id)| id).collect())
}

/// 安全扫描单个已安装 plugin
#[tauri::command]
pub async fn scan_installed_plugin(
    state: State<'_, AppState>,
    plugin_id: String,
    locale: String,
    claude_command: Option<String>,
    skip_sync: Option<bool>,
) -> Result<String, String> {
    let locale = validate_locale(&locale).to_string();

    // 尝试同步 installPath（不强制成功）
    if !skip_sync.unwrap_or(false) {
        if let Err(e) = with_plugin_manager_async_blocking(&state, move |manager| {
            Box::pin(async move {
                manager
                    .sync_claude_installed_state(claude_command)
                    .await
                    .map_err(|error| error.to_string())
            })
        })
        .await
        {
            log::debug!("同步 Claude plugins 状态失败: {}", e);
        }
    }

    let db = state.db.clone();
    let _plugins_read = state.plugins_rwlock.read().await;
    let _plugin_guard = state.plugin_op_locks.lock(&plugin_id).await;

    tokio::task::spawn_blocking(move || scan_installed_plugin_blocking(db, &plugin_id, &locale))
        .await
        .map_err(|e| format!("[TASK_JOIN_ERROR] {e}"))?
}

/// `scan_installed_plugin` 的同步主体，必须在阻塞线程上运行。
fn scan_installed_plugin_blocking(
    db: Arc<crate::services::Database>,
    plugin_id: &str,
    locale: &str,
) -> Result<String, String> {
    let mut plugin = db
        .get_plugin_by_id(plugin_id)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| "[PLUGIN_NOT_FOUND] Plugin not found".to_string())?;

    if !plugin.installed {
        return Err("[PLUGIN_NOT_INSTALLED] Plugin is not installed".to_string());
    }

    let Some(install_path) = plugin.claude_install_path.clone() else {
        return Err(
            "[PLUGIN_INSTALL_PATH_MISSING] Plugin install path is not available".to_string(),
        );
    };

    let path = PathBuf::from(&install_path);
    if !path.exists() || !path.is_dir() {
        return Err(format!(
            "[PLUGIN_DIR_NOT_FOUND] Plugin directory does not exist: {}",
            install_path
        ));
    }

    let report = scan_directory(
        path.to_str().unwrap_or(""),
        &plugin.id,
        locale,
        ScanOptions {
            skip_readme: true,
            ..Default::default()
        },
    )
    .map_err(|e| e.to_string())?
    // 出站前剥离 scanned_files（前端不读，仅徒增 DB / IPC 体积）
    .without_scanned_file_list();

    plugin.security_score = Some(report.score);
    plugin.security_level = Some(report.level.as_str().to_string());
    plugin.security_issues = Some(report.issues.clone());
    plugin.security_report = Some(report.clone());
    plugin.scanned_at = Some(Utc::now());

    db.save_plugin(&plugin)
        .map_err(|e| format!("Failed to save plugin: {}", e))?;

    Ok(plugin.id)
}
