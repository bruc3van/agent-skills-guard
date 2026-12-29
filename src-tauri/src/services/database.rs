use crate::models::security::{SecurityIssue, SecurityLevel, SecurityReport};
use crate::models::{Plugin, Repository, Skill};
use anyhow::{Context, Result};
use rusqlite::{params, params_from_iter, Connection, OpenFlags, OptionalExtension};
use std::collections::HashSet;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

/// 反序列化 security_issues JSON，兼容旧格式（Vec<String>）和新格式（Vec<SecurityIssue>）
fn deserialize_security_issues(json_str: &str) -> Option<Vec<SecurityIssue>> {
    // 先尝试新格式：Vec<SecurityIssue>
    if let Ok(issues) = serde_json::from_str::<Vec<SecurityIssue>>(json_str) {
        return Some(issues);
    }

    // 回退到旧格式：Vec<String>，解析每个字符串
    if let Ok(strings) = serde_json::from_str::<Vec<String>>(json_str) {
        let issues: Vec<SecurityIssue> = strings
            .iter()
            .filter_map(|s| parse_legacy_issue_string(s))
            .collect();
        return Some(issues);
    }

    None
}

fn deserialize_security_report(json_str: &str) -> Option<SecurityReport> {
    // 读取侧一并剥离 scanned_files：新写入的记录已不含该字段，但升级前
    // 存下的历史记录仍带着最多 2000 条路径。在这里清掉，老用户无需等待
    // 重新扫描就能免去每次列表查询的反序列化与 IPC 开销。
    serde_json::from_str::<SecurityReport>(json_str)
        .ok()
        .map(SecurityReport::without_scanned_file_list)
}

fn build_legacy_security_report(
    item_id: &str,
    score: Option<i32>,
    level: Option<&str>,
    issues: Option<Vec<SecurityIssue>>,
) -> Option<SecurityReport> {
    let score = score?;
    Some(SecurityReport {
        skill_id: item_id.to_string(),
        score,
        level: level
            .and_then(parse_security_level)
            .unwrap_or_else(|| SecurityLevel::from_score(score)),
        issues: issues.unwrap_or_default(),
        recommendations: Vec::new(),
        blocked: false,
        hard_trigger_issues: Vec::new(),
        scanned_files: Vec::new(),
        partial_scan: false,
        skipped_files: Vec::new(),
        metadata: None,
        kind_counts: None,
    })
}

fn parse_security_level(level: &str) -> Option<SecurityLevel> {
    level.parse().ok()
}

/// 解析旧格式的安全问题字符串："[filename] Severity: description"
fn parse_legacy_issue_string(issue_str: &str) -> Option<SecurityIssue> {
    use crate::models::security::{IssueCategory, IssueSeverity};

    let raw = issue_str.trim();
    if raw.is_empty() {
        return None;
    }

    let (file_path, remaining) = if raw.starts_with('[') {
        if let Some(end) = raw.find(']') {
            let file = raw[1..end].to_string();
            let rest = raw[end + 1..].trim();
            (Some(file), rest)
        } else {
            (None, raw)
        }
    } else {
        (None, raw)
    };

    let parts: Vec<&str> = remaining.splitn(2, ": ").collect();
    if parts.len() == 2 {
        let (severity, is_known_severity) = match parts[0] {
            "Critical" => (IssueSeverity::Critical, true),
            "High" | "Error" => (IssueSeverity::High, true),
            "Medium" | "Warning" => (IssueSeverity::Medium, true),
            "Low" => (IssueSeverity::Low, true),
            "Info" => (IssueSeverity::Info, true),
            _ => (IssueSeverity::Info, false),
        };
        return Some(SecurityIssue {
            severity,
            category: IssueCategory::Other,
            description: if is_known_severity {
                parts[1].to_string()
            } else {
                remaining.to_string()
            },
            line_number: None,
            code_snippet: None,
            file_path,
            rule_id: None,
            confidence: None,
            remediation: None,
            cwe_id: None,
            threat_category: None,
            same_path_other_rule_ids: None,
            finding_kind: None,
            effective_weight: None,
        });
    }

    Some(SecurityIssue {
        severity: IssueSeverity::Info,
        category: IssueCategory::Other,
        description: remaining.to_string(),
        line_number: None,
        code_snippet: None,
        file_path,
        rule_id: None,
        confidence: None,
        remediation: None,
        cwe_id: None,
        threat_category: None,
        same_path_other_rule_ids: None,
        finding_kind: None,
        effective_weight: None,
    })
}

/// 数据库句柄。
///
/// 必须使用独占 `Mutex` 而非 `RwLock`：`rusqlite::Connection` 内部是
/// `RefCell<InnerConnection>`，且**只读查询也会 `borrow_mut()`**
/// （`Connection::prepare` → `self.db.borrow_mut()`，`query_row` 内部也先 `prepare`）。
/// 用 `RwLock` 让多个读者并发持有 `&Connection` 会造成 `RefCell` 数据竞争：
/// 轻则 panic（`already mutably borrowed`）导致 IPC 请求永不返回，
/// 重则借用计数（非原子的 `Cell<isize>`）错乱产生真正的 UB。
///
/// `Connection` 是 `Send`，因此 `Mutex<Connection>` 自动获得 `Sync`，无需 `unsafe`。
///
/// 若将来确需并行查询，正确做法是使用多个独立连接 / 连接池 + WAL，
/// 而不是共享同一个 `Connection`。
pub struct Database {
    conn: Mutex<Connection>,
    /// 独立只读 WAL 连接池：每个连接独占一把 Mutex，既避免单 Connection 内部 RefCell 竞争，
    /// 又允许多个只读查询在 WAL 模式下真正并行执行。
    read_conns: Vec<Mutex<Connection>>,
    read_cursor: AtomicUsize,
}

#[derive(Clone)]
pub struct LocalCliToolRow {
    pub id: String,
    pub detected_path: String,
    pub manager: String,
    pub current_version: Option<String>,
    pub latest_version: Option<String>,
    pub update_available: bool,
    pub last_checked: Option<String>,
    pub update_status: Option<String>,
    pub update_log: Option<String>,
    pub package_name: Option<String>,
    pub description: Option<String>,
    pub binary_mtime: Option<i64>,
    pub binary_size: Option<i64>,
}

impl Database {
    /// 获取数据库连接（独占），自动恢复 Mutex 中毒状态。
    /// 线程 panic 持锁时，SQLite 连接可能处于不一致事务状态，
    /// 需要先回滚未提交的事务再继续使用。
    fn lock_conn(&self) -> std::sync::MutexGuard<'_, Connection> {
        self.conn.lock().unwrap_or_else(|poisoned| {
            log::error!("Database mutex was poisoned, attempting safe recovery");
            let guard = poisoned.into_inner();
            // 回滚可能残留的未提交事务，防止数据库处于不一致状态
            if let Err(e) = guard.execute_batch("ROLLBACK") {
                // 没有活动事务时 ROLLBACK 必然报错，属正常情况，降级为 debug
                log::debug!("No transaction to rollback after mutex recovery: {}", e);
            }
            guard
        })
    }

    /// 只读操作的连接获取入口：轮询使用独立只读 WAL 连接，与写连接和其余读者并发执行。
    fn lock_conn_read(&self) -> std::sync::MutexGuard<'_, Connection> {
        if self.read_conns.is_empty() {
            return self.lock_conn();
        }
        let idx = self.read_cursor.fetch_add(1, Ordering::Relaxed) % self.read_conns.len();
        self.read_conns[idx]
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// 创建或打开数据库
    pub fn new(db_path: PathBuf) -> Result<Self> {
        // 确保父目录存在
        if let Some(parent) = db_path.parent() {
            std::fs::create_dir_all(parent)?;
        }

        let conn = Connection::open(&db_path).context("Failed to open database")?;
        // 每次打开连接都需要启用外键约束（SQLite 默认关闭，且设置不持久化）
        conn.execute_batch("PRAGMA foreign_keys=ON;")
            .context("Failed to enable foreign keys")?;
        // WAL + synchronous=NORMAL 兼顾崩溃安全与高吞吐；temp_store/cache_size 减少磁盘临时页 I/O。
        let is_wal = match conn.query_row("PRAGMA journal_mode=WAL;", [], |r| r.get::<_, String>(0))
        {
            Ok(mode) => mode.eq_ignore_ascii_case("wal"),
            Err(e) => {
                log::warn!("Failed to enable SQLite WAL journal mode: {}", e);
                false
            }
        };
        if let Err(e) = conn.execute_batch(
            "PRAGMA synchronous=NORMAL;
             PRAGMA temp_store=MEMORY;
             PRAGMA cache_size=-16000;
             PRAGMA busy_timeout=5000;",
        ) {
            log::warn!("Failed to apply SQLite performance pragmas: {}", e);
        }

        let mut db = Self {
            conn: Mutex::new(conn),
            read_conns: Vec::new(),
            read_cursor: AtomicUsize::new(0),
        };

        db.initialize_schema()?;

        // 仅在文件型数据库且确认已启用 WAL 模式时创建 3 条独立只读连接，避免 rollback journal 下 SQLITE_BUSY。
        if db_path.as_os_str() != ":memory:" && is_wal {
            let mut readers = Vec::with_capacity(3);
            let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
            for _ in 0..3 {
                match Connection::open_with_flags(&db_path, flags) {
                    Ok(reader) => {
                        let _ = reader.execute_batch(
                            "PRAGMA query_only=ON;
                             PRAGMA temp_store=MEMORY;
                             PRAGMA cache_size=-8000;
                             PRAGMA busy_timeout=5000;",
                        );
                        readers.push(Mutex::new(reader));
                    }
                    Err(e) => {
                        log::debug!("Unable to open read-only SQLite WAL connection: {}", e);
                        break;
                    }
                }
            }
            db.read_conns = readers;
        }

        Ok(db)
    }

    /// 重置数据库中的所有业务数据（保留表结构与迁移）
    pub fn reset_all_data(&self) -> Result<()> {
        let conn = self.lock_conn();
        // 短暂持有所有只读连接锁，确保 wal_checkpoint(TRUNCATE) 与 VACUUM 期间无并发读锁冲突
        let _read_guards: Vec<_> = self
            .read_conns
            .iter()
            .map(|m| m.lock().unwrap_or_else(|p| p.into_inner()))
            .collect();

        // Step 1: Disable FK
        conn.execute_batch("PRAGMA foreign_keys=OFF;")
            .context("Failed to disable foreign keys")?;

        // Step 2: Execute deletes in a transaction
        let result = conn.execute_batch(
            "BEGIN IMMEDIATE;
             DELETE FROM plugins;
             DELETE FROM skills;
             DELETE FROM repositories;
             DELETE FROM local_cli_tools;
             DELETE FROM skill_preparations;
             DELETE FROM skill_baselines;
             COMMIT;",
        );

        if result.is_err() {
            let _ = conn.execute_batch("ROLLBACK;");
        }

        // Step 3: Always restore FK, even on error
        if let Err(e) = conn.execute_batch("PRAGMA foreign_keys=ON;") {
            log::error!("Failed to restore foreign_keys pragma: {}", e);
        }

        result.context("Failed to reset all data")?;

        // 若启用了 WAL，尽量将 WAL 截断，避免残留旧页面
        let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");

        // 尽量释放空间（不影响正确性）
        let _ = conn.execute_batch("VACUUM;");

        Ok(())
    }

    /// 初始化数据库架构（PRAGMA user_version 门控，热启动跳过 DDL 与全表迁移）
    fn initialize_schema(&self) -> Result<()> {
        const CURRENT_SCHEMA_VERSION: i32 = 2;
        let conn = self.lock_conn();

        let current_version: i32 = conn
            .query_row("PRAGMA user_version;", [], |row| row.get(0))
            .unwrap_or(0);
        if current_version >= CURRENT_SCHEMA_VERSION {
            let core_tables: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name IN ('repositories', 'skills', 'plugins', 'local_cli_tools', 'app_migrations', 'skill_preparations', 'skill_baselines')",
                    [],
                    |row| row.get(0),
                )
                .unwrap_or(0);
            if core_tables == 7 {
                let has_legacy_url: bool = conn
                    .query_row(
                        "SELECT EXISTS(
                            SELECT 1 FROM repositories
                            WHERE lower(url) LIKE '%github.com%'
                              AND (
                                url NOT GLOB 'https://github.com/*'
                                OR url != trim(url)
                                OR url LIKE '%.git'
                                OR url LIKE '%/'
                                OR url LIKE '%/tree/%'
                                OR url LIKE '%/blob/%'
                              )
                        )",
                        [],
                        |row| row.get(0),
                    )
                    .unwrap_or(false);
                if !has_legacy_url {
                    return Ok(());
                }
                conn.execute_batch("BEGIN IMMEDIATE;")?;
                let res = Self::migrate_normalize_github_urls(&conn);
                match res {
                    Ok(()) => {
                        conn.execute_batch("COMMIT;")?;
                        return Ok(());
                    }
                    Err(e) => {
                        let _ = conn.execute_batch("ROLLBACK;");
                        return Err(e);
                    }
                }
            }
        }

        conn.execute_batch("BEGIN IMMEDIATE;")
            .context("Failed to begin schema transaction")?;

        // 所有 CREATE TABLE 和迁移在同一个事务中执行，保证原子性
        let result = (|| -> Result<()> {
            conn.execute(
                "CREATE TABLE IF NOT EXISTS repositories (
                    id TEXT PRIMARY KEY,
                    url TEXT NOT NULL UNIQUE,
                    name TEXT NOT NULL,
                    description TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1,
                    scan_subdirs INTEGER NOT NULL DEFAULT 1,
                    added_at TEXT NOT NULL,
                    last_scanned TEXT,
                    default_branch TEXT,
                    etag TEXT
                )",
                [],
            )?;

            conn.execute(
                "CREATE TABLE IF NOT EXISTS skills (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT,
                    repository_url TEXT NOT NULL,
                    repository_owner TEXT,
                    file_path TEXT NOT NULL,
                    version TEXT,
                    author TEXT,
                    installed INTEGER NOT NULL DEFAULT 0,
                    installed_at TEXT,
                    local_path TEXT,
                    checksum TEXT,
                    security_score INTEGER,
                    security_issues TEXT,
                    security_report TEXT
                )",
                [],
            )?;

            conn.execute(
                "CREATE TABLE IF NOT EXISTS plugins (
                    id TEXT PRIMARY KEY,
                    claude_id TEXT,
                    name TEXT NOT NULL,
                    description TEXT,
                    version TEXT,
                    installed_version TEXT,
                    author TEXT,
                    repository_url TEXT NOT NULL,
                    repository_owner TEXT,
                    marketplace_name TEXT NOT NULL,
                    source TEXT NOT NULL,
                    discovery_source TEXT,
                    marketplace_add_command TEXT,
                    plugin_install_command TEXT,
                    installed INTEGER NOT NULL DEFAULT 0,
                    installed_at TEXT,
                    claude_scope TEXT,
                    claude_enabled INTEGER,
                    claude_install_path TEXT,
                    claude_last_updated TEXT,
                    security_score INTEGER,
                    security_issues TEXT,
                    security_level TEXT,
                    security_report TEXT,
                    scanned_at TEXT,
                    staging_path TEXT,
                    install_log TEXT,
                    install_status TEXT
                )",
                [],
            )?;

            conn.execute(
                "CREATE TABLE IF NOT EXISTS app_migrations (
                    key TEXT PRIMARY KEY,
                    completed_at TEXT NOT NULL
                )",
                [],
            )?;

            conn.execute_batch(
                "CREATE TABLE IF NOT EXISTS skill_preparations (
                skill_id TEXT PRIMARY KEY, candidate TEXT NOT NULL);
                CREATE TABLE IF NOT EXISTS skill_baselines (
                skill_id TEXT PRIMARY KEY, manifest TEXT NOT NULL);",
            )?;

            // 执行数据库迁移（在同一个事务中）
            Self::migrate_add_repository_owner(&conn)?;
            Self::migrate_add_cache_fields(&conn)?;
            Self::migrate_add_security_enhancement_fields(&conn)?;
            Self::migrate_add_local_paths(&conn)?;
            Self::migrate_add_installed_commit_sha(&conn)?;
            Self::migrate_add_plugin_claude_fields(&conn)?;
            Self::migrate_add_plugin_install_commands(&conn)?;
            Self::migrate_add_agent_tool_fields(&conn)?;
            Self::migrate_add_local_cli_tools(&conn)?;
            Self::migrate_local_cli_tools_to_path_key(&conn)?;
            Self::migrate_add_staging_path(&conn)?;
            Self::migrate_normalize_github_urls(&conn)?;
            Self::migrate_v2_perf_columns(&conn)?;

            // 清理废弃表并建立高频查询二级索引
            conn.execute_batch(
                "DROP TABLE IF EXISTS installations;
                 CREATE INDEX IF NOT EXISTS idx_skills_repo_installed ON skills(repository_url, installed);
                 CREATE INDEX IF NOT EXISTS idx_skills_installed ON skills(installed);
                 CREATE INDEX IF NOT EXISTS idx_plugins_repo_installed ON plugins(repository_url, installed);
                 CREATE INDEX IF NOT EXISTS idx_plugins_claude_id ON plugins(claude_id);
                 CREATE INDEX IF NOT EXISTS idx_plugins_marketplace ON plugins(marketplace_name);
                 CREATE INDEX IF NOT EXISTS idx_repos_enabled_scanned ON repositories(enabled, last_scanned);",
            )?;
            conn.execute_batch(&format!("PRAGMA user_version = {CURRENT_SCHEMA_VERSION};"))?;

            Ok(())
        })();

        match result {
            Ok(()) => {
                conn.execute_batch("COMMIT;")
                    .context("Failed to commit schema transaction")?;
                drop(conn);
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// 将旧版本允许写入的 GitHub URL 统一为仓库根 HTTPS URL。
    ///
    /// 同一个仓库可能同时以无 scheme、http、www、`.git` 或 tree/blob URL 存在。
    /// 若规范化后发生冲突，保留已存在的 canonical 记录，重定向关联的 skill/plugin
    /// 后删除重复行。非 GitHub 历史记录保持原样，后续会给出明确的不支持提示。
    fn migrate_normalize_github_urls(conn: &Connection) -> Result<()> {
        let repositories = {
            let mut stmt = conn.prepare("SELECT id, url FROM repositories ORDER BY added_at")?;
            let rows = stmt.query_map([], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            rows.collect::<rusqlite::Result<Vec<_>>>()?
        };

        for (repository_id, old_url) in repositories {
            let Ok(canonical_url) = Repository::normalize_github_url(&old_url) else {
                continue;
            };
            if canonical_url == old_url {
                continue;
            }

            let canonical_id = conn
                .query_row(
                    "SELECT id FROM repositories WHERE url = ?1",
                    params![canonical_url],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;

            conn.execute(
                "UPDATE skills SET repository_url = ?1 WHERE repository_url = ?2",
                params![canonical_url, old_url],
            )?;
            conn.execute(
                "UPDATE plugins SET repository_url = ?1 WHERE repository_url = ?2",
                params![canonical_url, old_url],
            )?;

            if let Some(canonical_id) = canonical_id {
                if canonical_id != repository_id {
                    // 尽量保留重复记录中已有的缓存与展示信息。
                    conn.execute(
                        "UPDATE repositories SET
                            description = COALESCE(description, (SELECT description FROM repositories WHERE id = ?2)),
                            last_scanned = COALESCE(last_scanned, (SELECT last_scanned FROM repositories WHERE id = ?2)),
                            cache_path = COALESCE(cache_path, (SELECT cache_path FROM repositories WHERE id = ?2)),
                            cached_at = COALESCE(cached_at, (SELECT cached_at FROM repositories WHERE id = ?2)),
                            cached_commit_sha = COALESCE(cached_commit_sha, (SELECT cached_commit_sha FROM repositories WHERE id = ?2))
                         WHERE id = ?1",
                        params![canonical_id, repository_id],
                    )?;
                    conn.execute(
                        "DELETE FROM repositories WHERE id = ?1",
                        params![repository_id],
                    )?;
                }
            } else {
                conn.execute(
                    "UPDATE repositories SET url = ?1 WHERE id = ?2",
                    params![canonical_url, repository_id],
                )?;
            }
        }

        Ok(())
    }

    /// 保存 plugin
    pub fn save_plugin(&self, plugin: &Plugin) -> Result<()> {
        let conn = self.lock_conn();
        Self::save_plugin_on_conn(&conn, plugin)
    }

    pub fn save_plugins_batch(&self, plugins: &[Plugin]) -> Result<()> {
        if plugins.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        for plugin in plugins {
            Self::save_plugin_on_conn(&tx, plugin)?;
        }
        tx.commit()?;
        Ok(())
    }

    fn save_plugin_on_conn(conn: &Connection, plugin: &Plugin) -> Result<()> {
        // 有完整 security_report 时不重复写入 security_issues JSON，减少双倍序列化与磁盘占用。
        let security_issues_json = if plugin.security_report.is_some() {
            None
        } else {
            plugin
                .security_issues
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .context("Failed to serialize plugin security issues")?
        };
        let security_report_json = plugin
            .security_report
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .context("Failed to serialize plugin security report")?;

        conn.execute(
            "INSERT OR REPLACE INTO plugins
            (id, claude_id, name, description, version, installed_version, author, repository_url, repository_owner,
             marketplace_name, source, discovery_source, marketplace_add_command, plugin_install_command, installed,
             installed_at, claude_scope, claude_enabled, claude_install_path, claude_last_updated, security_score,
             security_issues, security_level, security_report, scanned_at, staging_path, install_log, install_status)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28)",
            params![
                plugin.id,
                plugin.claude_id,
                plugin.name,
                plugin.description,
                plugin.version,
                plugin.installed_version,
                plugin.author,
                plugin.repository_url,
                plugin.repository_owner,
                plugin.marketplace_name,
                plugin.source,
                plugin.discovery_source,
                plugin.marketplace_add_command,
                plugin.plugin_install_command,
                plugin.installed as i32,
                plugin.installed_at.as_ref().map(|d| d.to_rfc3339()),
                plugin.claude_scope,
                plugin.claude_enabled.map(|v| if v { 1 } else { 0 }),
                plugin.claude_install_path,
                plugin.claude_last_updated.as_ref().map(|d| d.to_rfc3339()),
                plugin.security_score,
                security_issues_json,
                plugin.security_level,
                security_report_json,
                plugin.scanned_at.as_ref().map(|d| d.to_rfc3339()),
                plugin.staging_path,
                plugin.install_log,
                plugin.install_status,
            ],
        )?;

        Ok(())
    }

    /// 数据库迁移：添加 repository_owner 列
    fn migrate_add_repository_owner(conn: &Connection) -> Result<()> {
        // 尝试添加列（如果列已存在会失败，这是正常的）
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN repository_owner TEXT", []);

        // 为现有记录填充 repository_owner
        conn.execute(
            r#"
            UPDATE skills
            SET repository_owner = CASE
                WHEN repository_url = 'local' THEN 'local'
                WHEN repository_url LIKE '%github.com/%' THEN
                    substr(
                        repository_url,
                        instr(repository_url, 'github.com/') + 11,
                        CASE
                            WHEN instr(substr(repository_url, instr(repository_url, 'github.com/') + 11), '/') > 0
                            THEN instr(substr(repository_url, instr(repository_url, 'github.com/') + 11), '/') - 1
                            ELSE length(substr(repository_url, instr(repository_url, 'github.com/') + 11))
                        END
                    )
                ELSE 'unknown'
            END
            WHERE repository_owner IS NULL
            "#,
            [],
        )?;

        Ok(())
    }

    /// 添加或更新仓库（按 URL 幂等合并，保留原 id、default_branch 与 etag 缓存列不被覆盖）
    pub fn add_repository(&self, repo: &Repository) -> Result<()> {
        let conn = self.lock_conn();

        conn.execute(
            "INSERT INTO repositories
            (id, url, name, description, enabled, scan_subdirs, added_at, last_scanned, cache_path, cached_at, cached_commit_sha)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
            ON CONFLICT(url) DO UPDATE SET
              name = excluded.name,
              description = COALESCE(excluded.description, repositories.description),
              enabled = excluded.enabled,
              scan_subdirs = excluded.scan_subdirs,
              last_scanned = COALESCE(excluded.last_scanned, repositories.last_scanned),
              cache_path = COALESCE(excluded.cache_path, repositories.cache_path),
              cached_at = COALESCE(excluded.cached_at, repositories.cached_at),
              cached_commit_sha = COALESCE(excluded.cached_commit_sha, repositories.cached_commit_sha)",
            params![
                repo.id,
                repo.url,
                repo.name,
                repo.description,
                repo.enabled as i32,
                repo.scan_subdirs as i32,
                repo.added_at.to_rfc3339(),
                repo.last_scanned.as_ref().map(|d| d.to_rfc3339()),
                repo.cache_path,
                repo.cached_at.as_ref().map(|d| d.to_rfc3339()),
                repo.cached_commit_sha,
            ],
        )?;

        Ok(())
    }

    const REPOSITORY_SELECT_SQL: &'static str =
        "SELECT id, url, name, description, enabled, scan_subdirs, added_at, last_scanned, cache_path, cached_at, cached_commit_sha FROM repositories";

    fn row_to_repository(row: &rusqlite::Row<'_>) -> rusqlite::Result<Repository> {
        Ok(Repository {
            id: row.get(0)?,
            url: row.get(1)?,
            name: row.get(2)?,
            description: row.get(3)?,
            enabled: row.get::<_, i32>(4)? != 0,
            scan_subdirs: row.get::<_, i32>(5)? != 0,
            added_at: row
                .get::<_, String>(6)?
                .parse()
                .unwrap_or_else(|_| chrono::Utc::now()),
            last_scanned: row
                .get::<_, Option<String>>(7)?
                .and_then(|s| s.parse().ok()),
            cache_path: row.get(8)?,
            cached_at: row
                .get::<_, Option<String>>(9)?
                .and_then(|s| s.parse().ok()),
            cached_commit_sha: row.get(10)?,
        })
    }

    /// 获取所有仓库
    pub fn get_repositories(&self) -> Result<Vec<Repository>> {
        let conn = self.lock_conn_read();
        let sql = format!("{} ORDER BY added_at DESC", Self::REPOSITORY_SELECT_SQL);
        let mut stmt = conn.prepare(&sql)?;
        let repos = stmt
            .query_map([], Self::row_to_repository)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(repos)
    }

    /// 快速检查 URL 是否已添加（使用 EXISTS，不加载全表）
    pub fn repository_url_exists(&self, url: &str) -> Result<bool> {
        let conn = self.lock_conn_read();
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM repositories WHERE url = ?1)",
            params![url],
            |row| row.get(0),
        )?;
        Ok(exists)
    }

    /// Update report fields only; do not overwrite concurrent installation metadata.
    pub fn update_skill_security_report(
        &self,
        id: &str,
        report: &crate::models::SecurityReport,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute("UPDATE skills SET security_score=?1, security_level=?2, security_issues=NULL, security_report=?3 WHERE id=?4",
            params![report.score, report.level.as_str(), serde_json::to_string(report)?, id])?;
        Ok(())
    }

    pub fn save_skill_preparation(&self, candidate: &Skill) -> Result<()> {
        self.lock_conn().execute(
            "INSERT OR REPLACE INTO skill_preparations VALUES (?1, ?2)",
            params![candidate.id, serde_json::to_string(candidate)?],
        )?;
        Ok(())
    }

    pub fn get_skill_preparation(&self, id: &str) -> Result<Option<Skill>> {
        let json: Option<String> = self
            .lock_conn_read()
            .query_row(
                "SELECT candidate FROM skill_preparations WHERE skill_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|j| serde_json::from_str(&j).map_err(Into::into))
            .transpose()
    }

    pub fn clear_skill_preparation(&self, id: &str) -> Result<()> {
        self.lock_conn()
            .execute("DELETE FROM skill_preparations WHERE skill_id=?1", [id])?;
        Ok(())
    }

    pub fn save_skill_baseline(
        &self,
        id: &str,
        manifest: &std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        self.lock_conn().execute(
            "INSERT OR REPLACE INTO skill_baselines VALUES (?1, ?2)",
            params![id, serde_json::to_string(manifest)?],
        )?;
        Ok(())
    }

    pub fn save_installed_skill_with_baseline(
        &self,
        skill: &Skill,
        manifest: &std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        Self::save_skill_on_conn(&tx, skill)?;
        tx.execute(
            "INSERT OR REPLACE INTO skill_baselines VALUES (?1, ?2)",
            params![skill.id, serde_json::to_string(manifest)?],
        )?;
        tx.execute(
            "DELETE FROM skill_preparations WHERE skill_id=?1",
            [&skill.id],
        )?;
        tx.commit()?;
        Ok(())
    }

    pub fn get_skill_baseline(
        &self,
        id: &str,
    ) -> Result<Option<std::collections::BTreeMap<String, String>>> {
        let json: Option<String> = self
            .lock_conn_read()
            .query_row(
                "SELECT manifest FROM skill_baselines WHERE skill_id=?1",
                [id],
                |r| r.get(0),
            )
            .optional()?;
        json.map(|j| serde_json::from_str(&j).map_err(Into::into))
            .transpose()
    }

    /// Compare the installation identity atomically, never replace the row from a scan snapshot.
    pub fn update_skill_scan_if_current(
        &self,
        snapshot: &Skill,
        report: &SecurityReport,
    ) -> Result<bool> {
        self.update_skill_report_if_current(snapshot, report, true)
    }

    /// Association-only analysis must preserve the last full scan timestamp.
    pub fn update_skill_associations_if_current(
        &self,
        snapshot: &Skill,
        report: &SecurityReport,
    ) -> Result<bool> {
        self.update_skill_report_if_current(snapshot, report, false)
    }

    fn update_skill_report_if_current(
        &self,
        snapshot: &Skill,
        report: &SecurityReport,
        full_scan: bool,
    ) -> Result<bool> {
        let changed = self.lock_conn().execute(
            "UPDATE skills SET security_score=?1, security_level=?2, security_issues=NULL,
             security_report=?3, scanned_at=CASE WHEN ?12 THEN ?4 ELSE scanned_at END
             WHERE id=?5 AND installed=?11
             AND local_path IS ?6 AND installed_at IS ?7 AND installed_commit_sha IS ?8
             AND checksum IS ?9 AND local_paths IS ?10",
            params![
                report.score,
                report.level.as_str(),
                serde_json::to_string(report)?,
                chrono::Utc::now().to_rfc3339(),
                snapshot.id,
                snapshot.local_path,
                snapshot.installed_at.map(|d| d.to_rfc3339()),
                snapshot.installed_commit_sha,
                snapshot.checksum,
                snapshot
                    .local_paths
                    .as_ref()
                    .map(serde_json::to_string)
                    .transpose()?,
                snapshot.installed as i32,
                full_scan
            ],
        )?;
        Ok(changed == 1)
    }

    /// 保存 skill
    pub fn save_skill(&self, skill: &Skill) -> Result<()> {
        let conn = self.lock_conn();
        Self::save_skill_on_conn(&conn, skill)
    }

    pub fn save_skills_batch(&self, skills: &[Skill]) -> Result<()> {
        if skills.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        for skill in skills {
            Self::save_skill_on_conn(&tx, skill)?;
        }
        tx.commit()?;
        Ok(())
    }

    /// 在单个连接上保存单个 skill（INSERT OR REPLACE）。
    /// 被 save_skill 和 save_skills_and_delete_stale 共用，避免序列化 + SQL 逻辑重复。
    fn save_skill_on_conn(conn: &Connection, skill: &Skill) -> Result<()> {
        let security_issues_json = if skill.security_report.is_some() {
            None
        } else {
            skill
                .security_issues
                .as_ref()
                .map(serde_json::to_string)
                .transpose()
                .context("Failed to serialize skill security issues")?
        };
        let security_report_json = skill
            .security_report
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .context("Failed to serialize skill security report")?;
        let local_paths_json = skill
            .local_paths
            .as_ref()
            .map(serde_json::to_string)
            .transpose()
            .context("Failed to serialize skill local paths")?;
        let linked_tools_json = serde_json::to_string(&skill.linked_tools)
            .context("Failed to serialize skill linked_tools")?;

        conn.execute(
            "INSERT OR REPLACE INTO skills
            (id, name, description, repository_url, repository_owner, file_path, version, author,
             installed, installed_at, local_path, local_paths, checksum, security_score, security_issues, security_level, security_report, scanned_at, installed_commit_sha,
             source_path, linked_tools, is_local_only, staging_path)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23)",
            params![
                skill.id,
                skill.name,
                skill.description,
                skill.repository_url,
                skill.repository_owner,
                skill.file_path,
                skill.version,
                skill.author,
                skill.installed as i32,
                skill.installed_at.as_ref().map(|d| d.to_rfc3339()),
                skill.local_path,
                local_paths_json,
                skill.checksum,
                skill.security_score,
                security_issues_json,
                skill.security_level,
                security_report_json,
                skill.scanned_at.as_ref().map(|d| d.to_rfc3339()),
                skill.installed_commit_sha,
                skill.source_path,
                linked_tools_json,
                skill.is_local_only as i32,
                skill.staging_path,
            ],
        )?;
        Ok(())
    }

    /// 在单个事务中保存多个 skills，并删除指定的过期 skill IDs。
    /// 用于 scan_repository：确保扫描结果要么全部落库，要么全部回滚。
    pub fn save_skills_and_delete_stale(
        &self,
        skills_to_save: &[Skill],
        stale_ids: &[String],
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute_batch("BEGIN IMMEDIATE")?;

        let result = (|| -> Result<()> {
            for skill in skills_to_save {
                Self::save_skill_on_conn(&conn, skill)?;
            }

            if !stale_ids.is_empty() {
                let placeholders = stale_ids
                    .iter()
                    .enumerate()
                    .map(|(i, _)| format!("?{}", i + 1))
                    .collect::<Vec<_>>()
                    .join(", ");
                let sql = format!(
                    "DELETE FROM skills WHERE id IN ({}) AND installed = 0",
                    placeholders
                );
                conn.execute(&sql, params_from_iter(stale_ids.iter()))?;
            }

            Ok(())
        })();

        match result {
            Ok(()) => {
                conn.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(e) => {
                let _ = conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    pub fn is_app_migration_completed(&self, key: &str) -> Result<bool> {
        let conn = self.lock_conn_read();
        let count: i64 = conn.query_row(
            "SELECT COUNT(*) FROM app_migrations WHERE key = ?1",
            params![key],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    pub fn mark_app_migration_completed(&self, key: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT OR REPLACE INTO app_migrations (key, completed_at) VALUES (?1, ?2)",
            params![key, chrono::Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    fn row_to_skill(row: &rusqlite::Row<'_>) -> rusqlite::Result<Skill> {
        let security_level: Option<String> = row.get(15)?;
        let security_report_raw: Option<String> = row.get(16)?;
        let parsed_report = security_report_raw.and_then(|s| deserialize_security_report(&s));
        let (security_report, security_issues) = if let Some(report) = parsed_report {
            let issues = Some(report.issues.clone());
            (Some(report), issues)
        } else {
            let legacy_issues = row
                .get::<_, Option<String>>(14)?
                .and_then(|s| deserialize_security_issues(&s));
            let legacy_report = row
                .get_ref(0)
                .ok()
                .and_then(|v| v.as_str().ok())
                .and_then(|id| {
                    build_legacy_security_report(
                        id,
                        row.get(13).ok()?,
                        security_level.as_deref(),
                        legacy_issues.clone(),
                    )
                });
            (legacy_report, legacy_issues)
        };

        let local_paths: Option<String> = row.get(11)?;
        let local_paths = local_paths.and_then(|s| serde_json::from_str(&s).ok());

        let linked_tools: Option<String> = row.get(20)?;
        let linked_tools = linked_tools
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default();

        Ok(Skill {
            id: row.get(0)?,
            name: row.get(1)?,
            description: row.get(2)?,
            repository_url: row.get(3)?,
            repository_owner: row.get(4)?,
            file_path: row.get(5)?,
            version: row.get(6)?,
            author: row.get(7)?,
            installed: row.get::<_, i32>(8)? != 0,
            installed_at: row
                .get::<_, Option<String>>(9)?
                .and_then(|s| s.parse().ok()),
            local_path: row.get(10)?,
            local_paths,
            checksum: row.get(12)?,
            security_score: row.get(13)?,
            security_issues,
            security_level,
            security_report,
            scanned_at: row
                .get::<_, Option<String>>(17)?
                .and_then(|s| s.parse().ok()),
            installed_commit_sha: row.get(18)?,
            source_path: row.get(19)?,
            linked_tools,
            is_local_only: row.get::<_, Option<i32>>(21)?.unwrap_or(0) != 0,
            staging_path: row.get(22)?,
        })
    }

    fn row_to_plugin(row: &rusqlite::Row<'_>) -> rusqlite::Result<Plugin> {
        let security_level: Option<String> = row.get(22)?;
        let security_report_raw: Option<String> = row.get(23)?;
        let parsed_report = security_report_raw.and_then(|s| deserialize_security_report(&s));
        let (security_report, security_issues) = if let Some(report) = parsed_report {
            let issues = Some(report.issues.clone());
            (Some(report), issues)
        } else {
            let legacy_issues = row
                .get::<_, Option<String>>(21)?
                .and_then(|s| deserialize_security_issues(&s));
            let legacy_report = row
                .get_ref(0)
                .ok()
                .and_then(|v| v.as_str().ok())
                .and_then(|id| {
                    build_legacy_security_report(
                        id,
                        row.get(20).ok()?,
                        security_level.as_deref(),
                        legacy_issues.clone(),
                    )
                });
            (legacy_report, legacy_issues)
        };

        Ok(Plugin {
            id: row.get(0)?,
            claude_id: row.get(1)?,
            name: row.get(2)?,
            description: row.get(3)?,
            version: row.get(4)?,
            installed_version: row.get(5)?,
            author: row.get(6)?,
            repository_url: row.get(7)?,
            repository_owner: row.get(8)?,
            marketplace_name: row.get(9)?,
            source: row.get(10)?,
            discovery_source: row.get(11)?,
            marketplace_add_command: row.get(12)?,
            plugin_install_command: row.get(13)?,
            installed: row.get::<_, i32>(14)? != 0,
            installed_at: row
                .get::<_, Option<String>>(15)?
                .and_then(|s| s.parse().ok()),
            claude_scope: row.get(16)?,
            claude_enabled: row.get::<_, Option<i32>>(17)?.map(|v| v != 0),
            claude_install_path: row.get(18)?,
            claude_last_updated: row
                .get::<_, Option<String>>(19)?
                .and_then(|s| s.parse().ok()),
            security_score: row.get(20)?,
            security_issues,
            security_level,
            security_report,
            scanned_at: row
                .get::<_, Option<String>>(24)?
                .and_then(|s| s.parse().ok()),
            staging_path: row.get(25)?,
            install_log: row.get(26)?,
            install_status: row.get(27)?,
        })
    }

    const SKILL_SELECT_SQL: &'static str =
        "SELECT id, name, description, repository_url, repository_owner, file_path, version, author,
                installed, installed_at, local_path, local_paths, checksum, security_score, security_issues,
                security_level, security_report, scanned_at, installed_commit_sha,
                source_path, linked_tools, is_local_only, staging_path
         FROM skills";

    const PLUGIN_SELECT_SQL: &'static str =
        "SELECT id, claude_id, name, description, version, installed_version, author, repository_url, repository_owner,
                marketplace_name, source, discovery_source, marketplace_add_command, plugin_install_command,
                installed, installed_at, claude_scope, claude_enabled, claude_install_path, claude_last_updated,
                security_score, security_issues, security_level, security_report, scanned_at, staging_path, install_log, install_status
         FROM plugins";

    /// 获取所有 skills
    pub fn get_skills(&self) -> Result<Vec<Skill>> {
        let conn = self.lock_conn_read();
        let mut stmt = conn.prepare(Self::SKILL_SELECT_SQL)?;
        let skills = stmt
            .query_map([], Self::row_to_skill)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(skills)
    }

    /// 按主键点查单个 skill
    pub fn get_skill_by_id(&self, skill_id: &str) -> Result<Option<Skill>> {
        let conn = self.lock_conn_read();
        let sql = format!("{} WHERE id = ?1", Self::SKILL_SELECT_SQL);
        let skill = conn
            .query_row(&sql, params![skill_id], Self::row_to_skill)
            .optional()?;
        Ok(skill)
    }

    /// 仅查询已安装的 skills（利用 idx_skills_installed）
    pub fn get_installed_skills_only(&self) -> Result<Vec<Skill>> {
        let conn = self.lock_conn_read();
        let sql = format!("{} WHERE installed = 1", Self::SKILL_SELECT_SQL);
        let mut stmt = conn.prepare(&sql)?;
        let skills = stmt
            .query_map([], Self::row_to_skill)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(skills)
    }

    /// 按仓库 URL 查询 skills（利用 idx_skills_repo_installed）
    pub fn get_skills_by_repository_url(&self, repository_url: &str) -> Result<Vec<Skill>> {
        let conn = self.lock_conn_read();
        let sql = format!("{} WHERE repository_url = ?1", Self::SKILL_SELECT_SQL);
        let mut stmt = conn.prepare(&sql)?;
        let skills = stmt
            .query_map(params![repository_url], Self::row_to_skill)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(skills)
    }

    /// 获取所有 plugins
    pub fn get_plugins(&self) -> Result<Vec<Plugin>> {
        let conn = self.lock_conn_read();
        let mut stmt = conn.prepare(Self::PLUGIN_SELECT_SQL)?;
        let plugins = stmt
            .query_map([], Self::row_to_plugin)?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(plugins)
    }

    /// 按主键点查单个 plugin
    pub fn get_plugin_by_id(&self, plugin_id: &str) -> Result<Option<Plugin>> {
        let conn = self.lock_conn_read();
        let sql = format!("{} WHERE id = ?1", Self::PLUGIN_SELECT_SQL);
        let plugin = conn
            .query_row(&sql, params![plugin_id], Self::row_to_plugin)
            .optional()?;
        Ok(plugin)
    }

    /// 按仓库 URL 点查单个 repository
    pub fn get_repository_by_url(&self, url: &str) -> Result<Option<Repository>> {
        let conn = self.lock_conn_read();
        let sql = format!("{} WHERE url = ?1", Self::REPOSITORY_SELECT_SQL);
        let repo = conn
            .query_row(&sql, params![url], Self::row_to_repository)
            .optional()?;
        Ok(repo)
    }

    /// 删除仓库
    pub fn delete_repository(&self, repo_id: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute("DELETE FROM repositories WHERE id = ?1", params![repo_id])?;
        Ok(())
    }

    /// 删除指定仓库的所有未安装技能
    pub fn delete_uninstalled_skills_by_repository_url(
        &self,
        repository_url: &str,
    ) -> Result<usize> {
        let conn = self.lock_conn();
        let deleted_count = conn.execute(
            "DELETE FROM skills WHERE repository_url = ?1 AND installed = 0",
            params![repository_url],
        )?;
        Ok(deleted_count)
    }

    /// 删除指定仓库的所有未安装插件
    pub fn delete_uninstalled_plugins_by_repository_url(
        &self,
        repository_url: &str,
    ) -> Result<usize> {
        let conn = self.lock_conn();
        let deleted_count = conn.execute(
            "DELETE FROM plugins WHERE repository_url = ?1 AND installed = 0",
            params![repository_url],
        )?;
        Ok(deleted_count)
    }

    /// 删除 skill
    pub fn delete_skill(&self, skill_id: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute("DELETE FROM skills WHERE id = ?1", params![skill_id])?;
        Ok(())
    }

    /// 删除 plugin 记录
    pub fn delete_plugin(&self, plugin_id: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute("DELETE FROM plugins WHERE id = ?1", params![plugin_id])?;
        Ok(())
    }

    /// 数据库迁移：添加缓存相关字段
    fn migrate_add_cache_fields(conn: &Connection) -> Result<()> {
        // 添加 cache_path 列
        let _ = conn.execute("ALTER TABLE repositories ADD COLUMN cache_path TEXT", []);

        // 添加 cached_at 列
        let _ = conn.execute("ALTER TABLE repositories ADD COLUMN cached_at TEXT", []);

        // 添加 cached_commit_sha 列
        let _ = conn.execute(
            "ALTER TABLE repositories ADD COLUMN cached_commit_sha TEXT",
            [],
        );

        Ok(())
    }

    /// 数据库迁移：添加安全扫描增强字段
    fn migrate_add_security_enhancement_fields(conn: &Connection) -> Result<()> {
        // 添加 security_level 列
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN security_level TEXT", []);

        // 添加 security_report 列
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN security_report TEXT", []);

        // 添加 scanned_at 列
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN scanned_at TEXT", []);

        // 添加插件 security_report 列
        let _ = conn.execute("ALTER TABLE plugins ADD COLUMN security_report TEXT", []);

        Ok(())
    }

    /// 数据库迁移：添加 local_paths 列,支持多个安装路径
    fn migrate_add_local_paths(conn: &Connection) -> Result<()> {
        // 添加 local_paths 列（JSON 数组格式）
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN local_paths TEXT", []);

        // 将现有的 local_path 迁移到 local_paths 数组中
        conn.execute(
            r#"
            UPDATE skills
            SET local_paths = json_array(local_path)
            WHERE local_path IS NOT NULL AND local_paths IS NULL
            "#,
            [],
        )?;

        Ok(())
    }

    /// 更新仓库缓存信息
    pub fn update_repository_cache(
        &self,
        repo_id: &str,
        cache_path: &str,
        cached_at: chrono::DateTime<chrono::Utc>,
        cached_commit_sha: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock_conn();

        conn.execute(
            "UPDATE repositories
             SET cache_path = ?1, cached_at = ?2, cached_commit_sha = ?3
             WHERE id = ?4",
            params![
                cache_path,
                cached_at.to_rfc3339(),
                cached_commit_sha,
                repo_id,
            ],
        )?;

        Ok(())
    }

    /// 标记仓库成功完成了一次扫描
    pub fn set_repository_last_scanned(
        &self,
        repo_id: &str,
        last_scanned: chrono::DateTime<chrono::Utc>,
    ) -> Result<()> {
        let conn = self.lock_conn();

        conn.execute(
            "UPDATE repositories
             SET last_scanned = ?1
             WHERE id = ?2",
            params![last_scanned.to_rfc3339(), repo_id],
        )?;

        Ok(())
    }

    /// 清除仓库缓存信息（但不删除文件），同步清空 default_branch 与 etag
    pub fn clear_repository_cache_metadata(&self, repo_id: &str) -> Result<()> {
        let conn = self.lock_conn();

        conn.execute(
            "UPDATE repositories
             SET cache_path = NULL, cached_at = NULL, cached_commit_sha = NULL,
                 default_branch = NULL, etag = NULL
             WHERE id = ?1",
            params![repo_id],
        )?;

        Ok(())
    }

    /// 数据库迁移：添加 installed_commit_sha 列
    fn migrate_add_installed_commit_sha(conn: &Connection) -> Result<()> {
        // 添加 installed_commit_sha 列
        let _ = conn.execute(
            "ALTER TABLE skills ADD COLUMN installed_commit_sha TEXT",
            [],
        );

        Ok(())
    }

    /// 数据库迁移：为 plugins 增加 Claude CLI 同步字段
    fn migrate_add_plugin_claude_fields(conn: &Connection) -> Result<()> {
        let _ = conn.execute("ALTER TABLE plugins ADD COLUMN claude_id TEXT", []);
        let _ = conn.execute("ALTER TABLE plugins ADD COLUMN installed_version TEXT", []);
        let _ = conn.execute("ALTER TABLE plugins ADD COLUMN discovery_source TEXT", []);
        let _ = conn.execute("ALTER TABLE plugins ADD COLUMN claude_scope TEXT", []);
        let _ = conn.execute("ALTER TABLE plugins ADD COLUMN claude_enabled INTEGER", []);
        let _ = conn.execute(
            "ALTER TABLE plugins ADD COLUMN claude_install_path TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE plugins ADD COLUMN claude_last_updated TEXT",
            [],
        );

        // 填充缺失字段，保证旧数据可被新逻辑识别
        let _ = conn.execute(
            "UPDATE plugins
             SET claude_id = name || '@' || marketplace_name
             WHERE claude_id IS NULL",
            [],
        );

        let _ = conn.execute(
            "UPDATE plugins
             SET discovery_source = 'repository_scan'
             WHERE discovery_source IS NULL",
            [],
        );

        Ok(())
    }

    /// 数据库迁移：为 plugins 增加 marketplace/plugin 安装指令字段
    fn migrate_add_plugin_install_commands(conn: &Connection) -> Result<()> {
        let _ = conn.execute(
            "ALTER TABLE plugins ADD COLUMN marketplace_add_command TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE plugins ADD COLUMN plugin_install_command TEXT",
            [],
        );

        Ok(())
    }

    /// 数据库迁移：添加多工具支持字段
    fn migrate_add_agent_tool_fields(conn: &Connection) -> Result<()> {
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN source_path TEXT", []);
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN linked_tools TEXT", []);
        let _ = conn.execute(
            "ALTER TABLE skills ADD COLUMN is_local_only INTEGER NOT NULL DEFAULT 0",
            [],
        );
        Ok(())
    }

    fn migrate_add_local_cli_tools(conn: &Connection) -> Result<()> {
        conn.execute(
            "CREATE TABLE IF NOT EXISTS local_cli_tools (
                id TEXT PRIMARY KEY,
                detected_path TEXT NOT NULL,
                manager TEXT NOT NULL DEFAULT 'unknown',
                current_version TEXT,
                latest_version TEXT,
                update_available INTEGER NOT NULL DEFAULT 0,
                last_checked TEXT,
                update_status TEXT,
                update_log TEXT,
                package_name TEXT
            )",
            [],
        )?;
        let _ = conn.execute(
            "ALTER TABLE local_cli_tools ADD COLUMN package_name TEXT",
            [],
        );
        let _ = conn.execute(
            "ALTER TABLE local_cli_tools ADD COLUMN description TEXT",
            [],
        );
        // Clear descriptions that contain ANSI escape codes from earlier versions
        let _ = conn.execute(
            "UPDATE local_cli_tools SET description = NULL WHERE description LIKE '%\x1b%' OR description LIKE '%[?%'",
            [],
        );
        Ok(())
    }

    fn migrate_local_cli_tools_to_path_key(conn: &Connection) -> Result<()> {
        // Check if migration already applied: id column is no longer the primary key
        let needs_migration: bool = conn
            .query_row(
                "SELECT COUNT(*) FROM pragma_table_info('local_cli_tools') WHERE name='id' AND pk=1",
                [],
                |r| r.get::<_, i64>(0),
            )
            .map(|n| n > 0)
            .unwrap_or(false);
        if !needs_migration {
            return Ok(());
        }
        let old_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM local_cli_tools", [], |r| r.get(0))
            .unwrap_or(0);
        conn.execute_batch(
            "CREATE TABLE IF NOT EXISTS local_cli_tools_new (
                 detected_path TEXT PRIMARY KEY,
                 id TEXT NOT NULL,
                 manager TEXT NOT NULL DEFAULT 'unknown',
                 current_version TEXT,
                 latest_version TEXT,
                 update_available INTEGER NOT NULL DEFAULT 0,
                 last_checked TEXT,
                 update_status TEXT,
                 update_log TEXT,
                 package_name TEXT,
                 description TEXT
             );
             INSERT OR IGNORE INTO local_cli_tools_new
                 SELECT detected_path, id, manager, current_version, latest_version,
                        update_available, last_checked, update_status, update_log,
                        package_name, description
                 FROM local_cli_tools
                 WHERE detected_path IS NOT NULL AND detected_path != '';
             DROP TABLE local_cli_tools;
             ALTER TABLE local_cli_tools_new RENAME TO local_cli_tools;",
        )?;
        let new_count: i64 = conn
            .query_row("SELECT COUNT(*) FROM local_cli_tools", [], |r| r.get(0))
            .unwrap_or(0);
        if new_count < old_count {
            eprintln!(
                "[migration] local_cli_tools: kept {} of {} rows ({} dropped due to empty/null path or duplicate)",
                new_count,
                old_count,
                old_count - new_count
            );
        }
        Ok(())
    }

    /// 数据库迁移：添加 staging_path 列（prepare 阶段临时缓存路径）
    fn migrate_add_staging_path(conn: &Connection) -> Result<()> {
        let _ = conn.execute("ALTER TABLE skills ADD COLUMN staging_path TEXT", []);
        Ok(())
    }

    fn table_has_column(conn: &Connection, table: &str, column: &str) -> Result<bool> {
        let sql = format!("PRAGMA table_info({table})");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| row.get::<_, String>(1))?;
        for name in rows {
            if name?.eq_ignore_ascii_case(column) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// 数据库迁移 v2：为 repositories 添加 default_branch/etag 缓存列，
    /// 为 local_cli_tools 添加 binary_mtime/binary_size 以跳过未变更 native CLI 的 --version 子进程
    fn migrate_v2_perf_columns(conn: &Connection) -> Result<()> {
        for (table, column, sql_type) in [
            ("repositories", "default_branch", "TEXT"),
            ("repositories", "etag", "TEXT"),
            ("local_cli_tools", "binary_mtime", "INTEGER"),
            ("local_cli_tools", "binary_size", "INTEGER"),
        ] {
            if !Self::table_has_column(conn, table, column)? {
                conn.execute(
                    &format!("ALTER TABLE {table} ADD COLUMN {column} {sql_type}"),
                    [],
                )?;
            }
        }
        Ok(())
    }

    pub fn update_skill_installed_commit_sha(
        &self,
        skill_id: &str,
        new_sha: &str,
    ) -> Result<usize> {
        let conn = self.lock_conn();
        let updated = conn.execute(
            "UPDATE skills SET installed_commit_sha = ?1 WHERE id = ?2",
            params![new_sha, skill_id],
        )?;
        Ok(updated)
    }

    pub fn get_repository_http_meta(
        &self,
        repo_id: &str,
    ) -> Result<(Option<String>, Option<String>)> {
        let conn = self.lock_conn_read();
        let row = conn
            .query_row(
                "SELECT default_branch, etag FROM repositories WHERE id = ?1",
                params![repo_id],
                |r| {
                    Ok((
                        r.get::<_, Option<String>>(0)?,
                        r.get::<_, Option<String>>(1)?,
                    ))
                },
            )
            .optional()?;
        Ok(row.unwrap_or((None, None)))
    }

    pub fn update_repository_http_meta(
        &self,
        repo_id: &str,
        default_branch: Option<&str>,
        etag: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE repositories
             SET default_branch = COALESCE(?1, default_branch),
                 etag = ?2
             WHERE id = ?3",
            params![default_branch, etag, repo_id],
        )?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn upsert_local_cli_tool(
        &self,
        id: &str,
        detected_path: &str,
        manager: &str,
        current_version: Option<&str>,
        latest_version: Option<&str>,
        update_available: bool,
        last_checked: Option<&str>,
        package_name: Option<&str>,
        description: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "INSERT INTO local_cli_tools
                 (detected_path, id, manager, current_version, latest_version, update_available, last_checked, package_name, description)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)
             ON CONFLICT(detected_path) DO UPDATE SET
               id                = excluded.id,
               manager           = excluded.manager,
               current_version   = excluded.current_version,
               latest_version    = excluded.latest_version,
               update_available  = excluded.update_available,
               last_checked      = excluded.last_checked,
               update_status     = CASE
                                      WHEN excluded.update_available != 0 THEN NULL
                                      ELSE local_cli_tools.update_status
                                    END,
               update_log        = CASE
                                      WHEN excluded.update_available != 0 THEN NULL
                                      ELSE local_cli_tools.update_log
                                    END,
               package_name      = excluded.package_name,
               description       = COALESCE(excluded.description, local_cli_tools.description)",
            params![
                detected_path,
                id,
                manager,
                current_version,
                latest_version,
                update_available as i32,
                last_checked,
                package_name,
                description
            ],
        )?;
        Ok(())
    }

    pub fn set_local_cli_tool_update_status(
        &self,
        path: &str,
        status: &str,
        log: Option<&str>,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE local_cli_tools SET update_status = ?1, update_log = ?2 WHERE detected_path = ?3",
            params![status, log, path],
        )?;
        Ok(())
    }

    pub fn set_local_cli_tool_binary_stat(
        &self,
        path: &str,
        binary_mtime: Option<i64>,
        binary_size: Option<i64>,
    ) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE local_cli_tools SET binary_mtime = ?1, binary_size = ?2 WHERE detected_path = ?3",
            params![binary_mtime, binary_size, path],
        )?;
        Ok(())
    }

    pub fn set_local_cli_tool_description(&self, path: &str, description: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "UPDATE local_cli_tools SET description = ?1 WHERE detected_path = ?2",
            params![description, path],
        )?;
        Ok(())
    }

    pub fn delete_local_cli_tool(&self, path: &str) -> Result<()> {
        let conn = self.lock_conn();
        conn.execute(
            "DELETE FROM local_cli_tools WHERE detected_path = ?1",
            params![path],
        )?;
        Ok(())
    }

    pub fn upsert_local_cli_tools_batch(&self, rows: &[LocalCliToolRow]) -> Result<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let mut conn = self.lock_conn();
        let tx = conn.transaction()?;
        for row in rows {
            tx.execute(
                "INSERT INTO local_cli_tools
                     (detected_path, id, manager, current_version, latest_version, update_available, last_checked, package_name, description, binary_mtime, binary_size)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
                 ON CONFLICT(detected_path) DO UPDATE SET
                   id                = excluded.id,
                   manager           = excluded.manager,
                   current_version   = excluded.current_version,
                   latest_version    = excluded.latest_version,
                   update_available  = excluded.update_available,
                   last_checked      = excluded.last_checked,
                   update_status     = CASE
                                          WHEN excluded.update_available != 0 THEN NULL
                                          ELSE local_cli_tools.update_status
                                        END,
                   update_log        = CASE
                                          WHEN excluded.update_available != 0 THEN NULL
                                          ELSE local_cli_tools.update_log
                                        END,
                   package_name      = excluded.package_name,
                   description       = COALESCE(excluded.description, local_cli_tools.description),
                   binary_mtime      = COALESCE(excluded.binary_mtime, local_cli_tools.binary_mtime),
                   binary_size       = COALESCE(excluded.binary_size, local_cli_tools.binary_size)",
                params![
                    row.detected_path,
                    row.id,
                    row.manager,
                    row.current_version,
                    row.latest_version,
                    row.update_available as i32,
                    row.last_checked,
                    row.package_name,
                    row.description,
                    row.binary_mtime,
                    row.binary_size
                ],
            )?;
        }
        tx.commit()?;
        Ok(())
    }

    pub fn delete_stale_local_cli_tools(&self, detected_paths: &[String]) -> Result<usize> {
        let keep = detected_paths
            .iter()
            .map(String::as_str)
            .collect::<HashSet<_>>();
        let existing = {
            let conn = self.lock_conn_read();
            let mut stmt = conn.prepare("SELECT detected_path FROM local_cli_tools")?;
            let rows = stmt
                .query_map([], |row| row.get::<_, String>(0))?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            rows
        };

        // 释放 DB 连接锁后再执行文件系统探测，避免磁盘 I/O 长时间阻塞其他数据库请求。
        let stale: Vec<String> = existing
            .into_iter()
            .filter(|path| !keep.contains(path.as_str()) && !std::path::Path::new(path).exists())
            .collect();
        if stale.is_empty() {
            return Ok(0);
        }

        let mut conn = self.lock_conn();
        let transaction = conn.transaction()?;
        let mut deleted = 0;
        for path in &stale {
            deleted += transaction.execute(
                "DELETE FROM local_cli_tools WHERE detected_path = ?1",
                params![path],
            )?;
        }
        transaction.commit()?;
        Ok(deleted)
    }

    pub fn get_local_cli_tool(&self, path: &str) -> Result<Option<LocalCliToolRow>> {
        let conn = self.lock_conn_read();
        let row = conn
            .query_row(
                "SELECT id, detected_path, manager, current_version, latest_version,
                        update_available, last_checked, update_status, update_log, package_name, description,
                        binary_mtime, binary_size
                 FROM local_cli_tools WHERE detected_path = ?1",
                params![path],
                |r| {
                    Ok(LocalCliToolRow {
                        id: r.get(0)?,
                        detected_path: r.get(1)?,
                        manager: r.get(2)?,
                        current_version: r.get(3)?,
                        latest_version: r.get(4)?,
                        update_available: r.get::<_, i32>(5)? != 0,
                        last_checked: r.get(6)?,
                        update_status: r.get(7)?,
                        update_log: r.get(8)?,
                        package_name: r.get(9)?,
                        description: r.get(10)?,
                        binary_mtime: r.get(11)?,
                        binary_size: r.get(12)?,
                    })
                },
            )
            .optional()?;
        Ok(row)
    }

    pub fn get_all_local_cli_tools(&self) -> Result<Vec<LocalCliToolRow>> {
        let conn = self.lock_conn_read();
        let mut stmt = conn.prepare(
            "SELECT id, detected_path, manager, current_version, latest_version,
                    update_available, last_checked, update_status, update_log, package_name, description,
                    binary_mtime, binary_size
             FROM local_cli_tools ORDER BY manager, id",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LocalCliToolRow {
                    id: r.get(0)?,
                    detected_path: r.get(1)?,
                    manager: r.get(2)?,
                    current_version: r.get(3)?,
                    latest_version: r.get(4)?,
                    update_available: r.get::<_, i32>(5)? != 0,
                    last_checked: r.get(6)?,
                    update_status: r.get(7)?,
                    update_log: r.get(8)?,
                    package_name: r.get(9)?,
                    description: r.get(10)?,
                    binary_mtime: r.get(11)?,
                    binary_size: r.get(12)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// 获取单个仓库信息
    pub fn get_repository(&self, repo_id: &str) -> Result<Option<Repository>> {
        let conn = self.lock_conn_read();

        let mut stmt = conn.prepare(
            "SELECT id, url, name, description, enabled, scan_subdirs,
                    added_at, last_scanned, cache_path, cached_at, cached_commit_sha
             FROM repositories
             WHERE id = ?1",
        )?;

        let repo = stmt
            .query_row(params![repo_id], |row| {
                Ok(Repository {
                    id: row.get(0)?,
                    url: row.get(1)?,
                    name: row.get(2)?,
                    description: row.get(3)?,
                    enabled: row.get::<_, i32>(4)? != 0,
                    scan_subdirs: row.get::<_, i32>(5)? != 0,
                    added_at: row
                        .get::<_, String>(6)?
                        .parse()
                        .unwrap_or_else(|_| chrono::Utc::now()),
                    last_scanned: row
                        .get::<_, Option<String>>(7)?
                        .and_then(|s| s.parse().ok()),
                    cache_path: row.get(8)?,
                    cached_at: row
                        .get::<_, Option<String>>(9)?
                        .and_then(|s| s.parse().ok()),
                    cached_commit_sha: row.get(10)?,
                })
            })
            .optional()?;

        Ok(repo)
    }

    /// 获取所有未扫描的仓库ID列表
    pub fn get_unscanned_repositories(&self) -> Result<Vec<String>> {
        let conn = self.lock_conn_read();
        let mut stmt =
            conn.prepare("SELECT id FROM repositories WHERE last_scanned IS NULL AND enabled = 1")?;

        let repo_ids = stmt
            .query_map([], |row| row.get(0))?
            .collect::<std::result::Result<Vec<String>, _>>()?;

        Ok(repo_ids)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        build_legacy_security_report, deserialize_security_issues, deserialize_security_report,
        parse_legacy_issue_string,
    };
    use crate::models::security::{IssueSeverity, SecurityLevel, SecurityReport};
    use crate::models::{Repository, Skill};

    #[test]
    fn parse_legacy_issue_string_preserves_unknown_prefixes() {
        let issue =
            parse_legacy_issue_string("[SKILL.md] CURL_PIPE_SH: mentions curl pipe sh").unwrap();

        assert!(matches!(issue.severity, IssueSeverity::Info));
        assert_eq!(issue.description, "CURL_PIPE_SH: mentions curl pipe sh");
        assert_eq!(issue.file_path.as_deref(), Some("SKILL.md"));
    }

    #[test]
    fn deserialize_security_issues_accepts_old_string_format_without_losing_rule_names() {
        let issues = deserialize_security_issues(r#"["RULE_NAME: description text"]"#).unwrap();

        assert_eq!(issues.len(), 1);
        assert!(matches!(issues[0].severity, IssueSeverity::Info));
        assert_eq!(issues[0].description, "RULE_NAME: description text");
    }

    #[test]
    fn deserialize_security_report_round_trips_full_report() {
        let report = SecurityReport {
            skill_id: "skill-1".to_string(),
            score: 12,
            level: SecurityLevel::Critical,
            issues: vec![],
            recommendations: vec!["stop".to_string()],
            blocked: true,
            hard_trigger_issues: vec!["rule".to_string()],
            scanned_files: vec!["a.sh".to_string()],
            partial_scan: true,
            skipped_files: vec!["b.bin".to_string()],
            metadata: None,
            kind_counts: None,
        };

        let json = serde_json::to_string(&report).unwrap();
        let decoded = deserialize_security_report(&json).unwrap();

        assert!(decoded.blocked);
        assert!(decoded.partial_scan);
        assert_eq!(decoded.hard_trigger_issues, vec!["rule".to_string()]);
        assert_eq!(decoded.skipped_files, vec!["b.bin".to_string()]);
    }

    /// 升级前写入的历史记录仍带着完整 scanned_files（每份最多 2000 条路径）。
    /// 读取侧必须剥离，否则老用户要等到重新扫描才有收益。
    #[test]
    fn deserialize_strips_scanned_files_from_legacy_rows() {
        let legacy_json = r#"{
            "skill_id": "skill-1",
            "score": 80,
            "level": "Low",
            "issues": [],
            "recommendations": [],
            "blocked": false,
            "hard_trigger_issues": [],
            "scanned_files": ["a.sh", "b.py", "c.md"],
            "partial_scan": false,
            "skipped_files": ["d.bin"]
        }"#;

        let decoded = deserialize_security_report(legacy_json).unwrap();

        assert!(
            decoded.scanned_files.is_empty(),
            "legacy scanned_files must be dropped on read"
        );
        // 其余字段不受影响
        assert_eq!(decoded.score, 80);
        assert_eq!(decoded.skipped_files, vec!["d.bin".to_string()]);
    }

    /// 剥离后的报告序列化时应完全省略该字段，而不是写出空数组
    #[test]
    fn stripped_report_omits_scanned_files_when_serialized() {
        let report = SecurityReport {
            skill_id: "skill-1".to_string(),
            score: 90,
            level: SecurityLevel::Safe,
            issues: vec![],
            recommendations: vec![],
            blocked: false,
            hard_trigger_issues: vec![],
            scanned_files: vec!["a.sh".to_string()],
            partial_scan: false,
            skipped_files: vec![],
            metadata: None,
            kind_counts: None,
        }
        .without_scanned_file_list();

        let json = serde_json::to_string(&report).unwrap();
        assert!(
            !json.contains("scanned_files"),
            "serialized report should omit the field entirely: {json}"
        );
    }

    #[test]
    fn build_legacy_security_report_keeps_backward_compatible_defaults() {
        let report = build_legacy_security_report("skill-1", Some(88), Some("Low"), None).unwrap();

        assert_eq!(report.skill_id, "skill-1");
        assert_eq!(report.score, 88);
        assert!(matches!(report.level, SecurityLevel::Low));
        assert!(!report.blocked);
        assert!(!report.partial_scan);
    }

    #[test]
    fn reopening_database_normalizes_legacy_github_urls_and_merges_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("test.db");
        let legacy_url = "http://www.github.com/owner/repo.git/";
        let canonical_url = "https://github.com/owner/repo";

        {
            let db = super::Database::new(db_path.clone()).unwrap();
            db.add_repository(&Repository::new(
                canonical_url.to_string(),
                "canonical".to_string(),
            ))
            .unwrap();
            db.add_repository(&Repository::new(
                legacy_url.to_string(),
                "legacy".to_string(),
            ))
            .unwrap();

            let mut skill = Skill::new(
                "legacy-skill".to_string(),
                legacy_url.to_string(),
                "skills/legacy".to_string(),
            );
            skill.installed = true;
            db.save_skill(&skill).unwrap();
        }

        let reopened = super::Database::new(db_path).unwrap();
        let repositories = reopened.get_repositories().unwrap();
        assert_eq!(repositories.len(), 1);
        assert_eq!(repositories[0].url, canonical_url);

        let skills = reopened.get_skills().unwrap();
        assert_eq!(skills.len(), 1);
        assert_eq!(skills[0].repository_url, canonical_url);
        assert!(skills[0].installed);
        assert_eq!(skills[0].id, format!("{}::skills/legacy", legacy_url));
        assert!(reopened.repository_url_exists(canonical_url).unwrap());
        assert!(!reopened.repository_url_exists(legacy_url).unwrap());
    }

    #[test]
    fn add_repository_is_idempotent_by_url_and_preserves_id_and_http_meta() {
        let dir = tempfile::tempdir().unwrap();
        let db = super::Database::new(dir.path().join("repo-upsert.db")).unwrap();

        let first = Repository::new(
            "https://github.com/owner/example".to_string(),
            "first-name".to_string(),
        );
        let original_id = first.id.clone();
        db.add_repository(&first).unwrap();
        db.update_repository_http_meta(&original_id, Some("main"), Some("\"etag-1\""))
            .unwrap();

        let second = Repository::new(
            "https://github.com/owner/example".to_string(),
            "updated-name".to_string(),
        );
        assert_ne!(second.id, original_id);
        db.add_repository(&second).unwrap();

        let fetched = db
            .get_repository_by_url("https://github.com/owner/example")
            .unwrap()
            .unwrap();
        assert_eq!(fetched.id, original_id);
        assert_eq!(fetched.name, "updated-name");
        assert_eq!(
            db.get_repository_http_meta(&original_id).unwrap(),
            (Some("main".to_string()), Some("\"etag-1\"".to_string()))
        );
    }

    /// 回归防线：`Database` 曾用 `RwLock<SyncConnection>` + `unsafe impl Sync`，
    /// 允许多个读者并发持有 `&Connection`。由于 `rusqlite::Connection` 内部是
    /// `RefCell`，且只读查询也会 `borrow_mut()`，这会造成数据竞争
    /// （panic `already mutably borrowed`，或借用计数错乱导致 UB）。
    ///
    /// 本测试从多个线程并发调用只读接口。若有人把锁改回 `RwLock`，
    /// 此测试会以 panic 或崩溃的形式暴露问题。
    #[test]
    fn concurrent_reads_do_not_race_on_connection() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(super::Database::new(dir.path().join("test.db")).unwrap());

        // 预置一些数据，让查询真正走到 prepare/query_map 路径
        for i in 0..20 {
            let repo = Repository::new(
                format!("https://github.com/owner/repo-{i}"),
                format!("repo-{i}"),
            );
            db.add_repository(&repo).unwrap();

            let mut skill = Skill::new(
                format!("skill-{i}"),
                format!("https://github.com/owner/repo-{i}"),
                format!("skills/skill-{i}"),
            );
            skill.installed = true;
            db.save_skill(&skill).unwrap();
        }

        let threads: Vec<_> = (0..8)
            .map(|_| {
                let db = Arc::clone(&db);
                std::thread::spawn(move || {
                    for _ in 0..50 {
                        db.get_skills().unwrap();
                        db.get_repositories().unwrap();
                        db.get_plugins().unwrap();
                        db.get_all_local_cli_tools().unwrap();
                    }
                })
            })
            .collect();

        for handle in threads {
            handle.join().expect("concurrent reader thread panicked");
        }

        assert_eq!(db.get_repositories().unwrap().len(), 20);
        assert_eq!(db.get_skills().unwrap().len(), 20);
    }

    /// 读写并发同样必须安全：写者持独占锁期间不得有读者进入。
    #[test]
    fn concurrent_reads_and_writes_do_not_race() {
        use std::sync::Arc;

        let dir = tempfile::tempdir().unwrap();
        let db = Arc::new(super::Database::new(dir.path().join("test.db")).unwrap());

        let writer = {
            let db = Arc::clone(&db);
            std::thread::spawn(move || {
                for i in 0..100 {
                    let mut skill = Skill::new(
                        format!("skill-{i}"),
                        "local".to_string(),
                        format!("skills/skill-{i}"),
                    );
                    skill.installed = true;
                    db.save_skill(&skill).unwrap();
                }
            })
        };

        let readers: Vec<_> = (0..4)
            .map(|_| {
                let db = Arc::clone(&db);
                std::thread::spawn(move || {
                    for _ in 0..100 {
                        db.get_skills().unwrap();
                    }
                })
            })
            .collect();

        writer.join().expect("writer thread panicked");
        for handle in readers {
            handle.join().expect("reader thread panicked");
        }

        assert_eq!(db.get_skills().unwrap().len(), 100);
    }

    #[test]
    fn local_cli_tools_table_round_trips() {
        let dir = tempfile::tempdir().unwrap();
        let db = super::Database::new(dir.path().join("test.db")).unwrap();

        db.upsert_local_cli_tool(
            "bruce-doc-converter",
            "/home/user/.local/bin/bruce-doc-converter",
            "pip",
            Some("0.3.1"),
            Some("0.4.0"),
            true,
            Some("2025-01-01T00:00:00Z"),
            Some("bruce-doc-converter"),
            Some("A document converter tool"),
        )
        .unwrap();

        let tool = db
            .get_local_cli_tool("/home/user/.local/bin/bruce-doc-converter")
            .unwrap();
        assert!(tool.is_some());
        let t = tool.unwrap();
        assert_eq!(t.id, "bruce-doc-converter");
        assert_eq!(t.manager, "pip");
        assert_eq!(t.current_version.as_deref(), Some("0.3.1"));
        assert_eq!(t.package_name.as_deref(), Some("bruce-doc-converter"));
        assert_eq!(t.description.as_deref(), Some("A document converter tool"));

        let all = db.get_all_local_cli_tools().unwrap();
        assert_eq!(all.len(), 1);
    }

    #[test]
    fn local_cli_upsert_clears_status_when_update_becomes_available() {
        let dir = tempfile::tempdir().unwrap();
        let db = super::Database::new(dir.path().join("test.db")).unwrap();

        db.upsert_local_cli_tool(
            "wheel",
            r"C:\Python314\Scripts\wheel.exe",
            "pip",
            Some("0.47.0"),
            Some("0.47.0"),
            false,
            Some("2026-05-15T04:13:21Z"),
            Some("wheel"),
            None,
        )
        .unwrap();
        db.set_local_cli_tool_update_status(
            r"C:\Python314\Scripts\wheel.exe",
            "success",
            Some("Requirement already satisfied: wheel"),
        )
        .unwrap();

        db.upsert_local_cli_tool(
            "wheel",
            r"C:\Python314\Scripts\wheel.exe",
            "pip",
            Some("0.47.0"),
            Some("0.48.0"),
            true,
            Some("2026-05-15T05:00:00Z"),
            Some("wheel"),
            None,
        )
        .unwrap();

        let row = db
            .get_local_cli_tool(r"C:\Python314\Scripts\wheel.exe")
            .unwrap()
            .unwrap();
        assert_eq!(row.update_status, None);
        assert_eq!(row.update_log, None);
        assert!(row.update_available);
    }

    #[test]
    fn stale_local_cli_rows_are_removed_after_a_fresh_scan() {
        let dir = tempfile::tempdir().unwrap();
        let db = super::Database::new(dir.path().join("test.db")).unwrap();
        for (id, path) in [("keep", "/bin/keep"), ("stale", "/bin/stale")] {
            db.upsert_local_cli_tool(id, path, "native", None, None, false, None, Some(id), None)
                .unwrap();
        }

        let deleted = db
            .delete_stale_local_cli_tools(&["/bin/keep".to_string()])
            .unwrap();

        assert_eq!(deleted, 1);
        assert!(db.get_local_cli_tool("/bin/keep").unwrap().is_some());
        assert!(db.get_local_cli_tool("/bin/stale").unwrap().is_none());
    }

    #[test]
    fn partial_scan_keeps_unreported_cli_when_entry_point_still_exists() {
        let dir = tempfile::tempdir().unwrap();
        let db = super::Database::new(dir.path().join("test.db")).unwrap();
        let existing_cli = dir.path().join("still-installed-cli");
        std::fs::write(&existing_cli, b"shim").unwrap();
        let existing_cli = existing_cli.to_string_lossy().to_string();
        db.upsert_local_cli_tool(
            "still-installed",
            &existing_cli,
            "npm",
            None,
            None,
            false,
            None,
            Some("still-installed"),
            None,
        )
        .unwrap();

        let deleted = db.delete_stale_local_cli_tools(&[]).unwrap();

        assert_eq!(deleted, 0);
        assert!(db.get_local_cli_tool(&existing_cli).unwrap().is_some());
    }
}

#[cfg(test)]
mod review_regressions {
    use super::*;
    #[test]
    fn stale_scan_cannot_resurrect_uninstalled_or_updated_skill() {
        let temp = tempfile::tempdir().unwrap();
        let db = Database::new(temp.path().join("db")).unwrap();
        let mut snapshot = Skill::new("test".into(), "local".into(), "test".into());
        snapshot.installed = true;
        snapshot.local_path = Some("old-path".into());
        snapshot.installed_at = Some(chrono::Utc::now());
        db.save_skill(&snapshot).unwrap();
        let report =
            crate::security::scan_file("Format text", "SKILL.md", "en", Default::default())
                .unwrap();
        assert!(db.update_skill_scan_if_current(&snapshot, &report).unwrap());
        let mut updated = snapshot.clone();
        updated.installed = false;
        updated.local_path = None;
        db.save_skill(&updated).unwrap();
        assert!(!db.update_skill_scan_if_current(&snapshot, &report).unwrap());
        assert!(!db.get_skills().unwrap()[0].installed);
        updated.installed = true;
        updated.local_path = snapshot.local_path.clone();
        updated.installed_commit_sha = Some("new-sha".into());
        db.save_skill(&updated).unwrap();
        assert!(!db.update_skill_scan_if_current(&snapshot, &report).unwrap());
        db.delete_skill(&snapshot.id).unwrap();
        assert!(!db.update_skill_scan_if_current(&snapshot, &report).unwrap());
        assert!(db.get_skills().unwrap().is_empty());
    }
    #[test]
    fn reset_clears_cli_cache_but_keeps_migrations() {
        let temp = tempfile::tempdir().unwrap();
        let db = Database::new(temp.path().join("db")).unwrap();
        db.mark_app_migration_completed("test-migration").unwrap();
        db.lock_conn().execute("INSERT INTO local_cli_tools (id, detected_path, manager) VALUES ('test', '/test', 'npm')", []).unwrap();
        db.reset_all_data().unwrap();
        let count: usize = db
            .lock_conn_read()
            .query_row("SELECT COUNT(*) FROM local_cli_tools", [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
        assert!(db.is_app_migration_completed("test-migration").unwrap());
    }

    #[test]
    fn schema_user_version_persists_across_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("schema_v2.db");
        {
            let db = Database::new(db_path.clone()).unwrap();
            let v: i64 = db
                .lock_conn_read()
                .query_row("PRAGMA user_version", [], |r| r.get(0))
                .unwrap();
            assert_eq!(v, 2);
        }
        let reopened = Database::new(db_path).unwrap();
        let v: i64 = reopened
            .lock_conn_read()
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap();
        assert_eq!(v, 2);
    }
}
