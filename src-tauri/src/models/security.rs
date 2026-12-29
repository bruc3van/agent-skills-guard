use serde::{Deserialize, Serialize};

/// Finding 产品展示维度
///
/// 用于控制 finding 的展示、评分和阻断策略，与 ThreatCategory（安全语义）分离。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum FindingKind {
    /// 安全风险：可执行风险、注入、外联、敏感数据、密钥、Prompt Injection
    Security,
    /// 不可审计：扫描覆盖不足、二进制内容、压缩包、PDF/Office/bytecode
    Auditability,
    /// 结构合规：包装规范、目录/扩展名/许可证等合规问题
    Structure,
}

impl FindingKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            FindingKind::Security => "Security",
            FindingKind::Auditability => "Auditability",
            FindingKind::Structure => "Structure",
        }
    }

    /// 根据 rule_id 前缀快速分类 FindingKind。
    ///
    /// 使用有序前缀查找表替代冗长的 if-else 链。
    /// 检查顺序：Security → Auditability → Structure，利用前缀优先级实现精确匹配。
    /// 返回 `None` 表示该 rule_id 无法仅凭前缀确定分类。
    pub fn classify_by_rule_id(rule_id: &str) -> Option<FindingKind> {
        use std::sync::LazyLock;

        // Security 类前缀：明确的可执行风险、注入、外联、密钥等
        static SECURITY_PREFIXES: LazyLock<Vec<&str>> = LazyLock::new(|| {
            vec![
                "CURL_PIPE_SH",
                "REVERSE_SHELL",
                "COMMAND_INJECTION",
                "CMD_INJECTION",
                "SQL_INJECTION",
                "PROMPT_INJECTION",
                "PI_",
                "SECRET_",
                "API_KEY",
                "PRIVATE_KEY",
                "DATA_EXFIL",
                "PIPELINE_",
                "TAINT_",
                "CONTENT_POISON_",
                "RAG_POISON_",
                "PICKLE_LOAD",
                "SUBPROCESS_CALL",
                "TOOL_ABUSE_",
                "RESOURCE_ABUSE_",
                "PATH_TRAVERSAL_",
                "GLOB_HIDDEN_FILE_TARGETING",
                "HIDDEN_FILE_WITH_CODE",
                "EVAL_",
                "EXEC_",
                "IEX_",
                "HOMOGLYPH_ATTACK",
                "FILE_MAGIC_MISMATCH",
                "OFFICE_VBA_MACRO",
                "OFFICE_EMBEDDED_OLE",
                "ALLOWED_TOOLS_READ_VIOLATION",
                "ASSET_",
                "ALLOWED_TOOLS_WRITE_VIOLATION",
                "ALLOWED_TOOLS_BASH_VIOLATION",
                "ALLOWED_TOOLS_GREP_VIOLATION",
                "ALLOWED_TOOLS_GLOB_VIOLATION",
                "ALLOWED_TOOLS_NETWORK_USAGE",
            ]
        });

        // Auditability 类前缀：不可审计、扫描覆盖不足
        static AUDITABILITY_PREFIXES: LazyLock<Vec<&str>> = LazyLock::new(|| {
            vec![
                "UNANALYZABLE_BINARY",
                "OVERSIZED_FILE",
                "LOW_ANALYZABILITY",
                "BYTECODE_",
                "PDF_",
                "OFFICE_", // 兜底：OFFICE_VBA_MACRO / OFFICE_EMBEDDED_OLE 已在 SECURITY_PREFIXES 中优先匹配
            ]
        });

        // Structure 类前缀：包装规范、目录/扩展名/许可证等合规问题
        static STRUCTURE_PREFIXES: LazyLock<Vec<&str>> = LazyLock::new(|| {
            vec![
                "STRUCTURE_DISALLOWED_SUBDIR",
                "STRUCTURE_DISALLOWED_EXTENSION",
                "STRUCTURE_NAME_DIR_MISMATCH",
                "STRUCTURE_MISSING_SKILL_MD",
                "STRUCTURE_INVALID_NAME",
                "STRUCTURE_INVALID_DESCRIPTION",
                "STRUCTURE_HIDDEN_FILE",
                "STRUCTURE_BINARY_CONTENT",
                "STRUCTURE_NON_UTF8",
                "STRUCTURE_COMPATIBILITY_TOO_LONG",
                "STRUCTURE_MISSING_REFERENCE",
                "STRUCTURE_ORPHAN_SCRIPT",
                "MANIFEST_MISSING_LICENSE",
                "FRONTMATTER_PARSE_ERROR",
                "HIDDEN_EXECUTABLE_SCRIPT",
                "HIDDEN_DATA_FILE",
                "PYCACHE_FILES_DETECTED",
                "TRIGGER_DESCRIPTION_TOO_SHORT",
                "TRIGGER_KEYWORD_BAITING",
                "TRIGGER_VAGUE_DESCRIPTION",
                "SOCIAL_ENG_MISLEADING_DESC",
                "TRIGGER_OVERLY_GENERIC",
            ]
        });

        let upper = rule_id.to_uppercase();

        for prefix in SECURITY_PREFIXES.iter() {
            if upper.starts_with(prefix) {
                return Some(FindingKind::Security);
            }
        }
        for prefix in AUDITABILITY_PREFIXES.iter() {
            if upper.starts_with(prefix) {
                return Some(FindingKind::Auditability);
            }
        }
        for prefix in STRUCTURE_PREFIXES.iter() {
            if upper.starts_with(prefix) {
                return Some(FindingKind::Structure);
            }
        }

        None
    }
}

impl std::str::FromStr for FindingKind {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Security" => Ok(FindingKind::Security),
            "Auditability" => Ok(FindingKind::Auditability),
            "Structure" => Ok(FindingKind::Structure),
            _ => Err(()),
        }
    }
}

/// 安全检查结果
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityReport {
    pub skill_id: String,
    pub score: i32,
    pub level: SecurityLevel,
    pub issues: Vec<SecurityIssue>,
    pub recommendations: Vec<String>,
    pub blocked: bool,                    // 是否被硬触发规则阻止安装
    pub hard_trigger_issues: Vec<String>, // 触发的硬阻止规则列表
    /// 已扫描的文件列表。
    ///
    /// 仅在扫描过程中有用（日志、跨插件聚合）。出站前会被
    /// [`SecurityReport::without_scanned_file_list`] 清空，因此序列化时直接省略，
    /// 让 IPC / DB 里连 `"scanned_files": []` 都不出现。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub scanned_files: Vec<String>,
    pub partial_scan: bool,         // 是否存在未完整扫描
    pub skipped_files: Vec<String>, // 跳过扫描的文件列表
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<SecurityReportMetadata>,
    /// 各 kind 的 finding 数量统计
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind_counts: Option<KindCounts>,
}

impl SecurityReport {
    /// 返回适合持久化 / 发送给前端的精简副本。
    ///
    /// `scanned_files` 每份报告最多可达 2000 条路径（见 `policy::default_max_files`），
    /// 会被写入 SQLite 并随每次 `get_skills` / `get_installed_skills` 反序列化、
    /// 经 IPC 传给前端再 `JSON.parse` —— 而前端从未读取该字段
    /// （只用到 `skipped_files` 的数量与前几条预览）。
    ///
    /// 它在扫描过程中仍有用（日志、跨插件聚合），因此只在出站边界剥离，
    /// 不改变扫描器内部行为。
    pub fn without_scanned_file_list(mut self) -> Self {
        self.scanned_files = Vec::new();
        self
    }
}

/// 各 FindingKind 的数量统计
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct KindCounts {
    #[serde(default)]
    pub security: usize,
    #[serde(default)]
    pub auditability: usize,
    #[serde(default)]
    pub structure: usize,
}

/// 跨 Skill 关联分析的轻量摘要（单次目录扫描时直接产出并持久化，刷新跨 Skill 报告时免磁盘内容重读）
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CrossSkillSummary {
    #[serde(default)]
    pub is_collector: bool,
    #[serde(default)]
    pub is_exfiltrator: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub external_domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub suspicious_patterns: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub desc_tokens: Vec<String>,
    #[serde(default)]
    pub desc_is_collector: bool,
    #[serde(default)]
    pub desc_is_sender: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dir_fingerprint: Option<String>,
}

/// 报告级元数据（策略指纹、增量缓存键、跨 Skill 摘要等）
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SecurityReportMetadata {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_cache_key: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cross_skill_summary: Option<CrossSkillSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_partial_before_cross_skill: Option<bool>,
}

/// 安全等级
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SecurityLevel {
    Safe,     // 90-100
    Low,      // 70-89
    Medium,   // 50-69
    High,     // 30-49
    Critical, // 0-29
}

impl SecurityLevel {
    pub fn from_score(score: i32) -> Self {
        match score {
            90..=100 => SecurityLevel::Safe,
            70..=89 => SecurityLevel::Low,
            50..=69 => SecurityLevel::Medium,
            30..=49 => SecurityLevel::High,
            _ => SecurityLevel::Critical,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            SecurityLevel::Safe => "Safe",
            SecurityLevel::Low => "Low",
            SecurityLevel::Medium => "Medium",
            SecurityLevel::High => "High",
            SecurityLevel::Critical => "Critical",
        }
    }
}

impl std::str::FromStr for SecurityLevel {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "Safe" => Ok(SecurityLevel::Safe),
            "Low" => Ok(SecurityLevel::Low),
            "Medium" => Ok(SecurityLevel::Medium),
            "High" => Ok(SecurityLevel::High),
            "Critical" => Ok(SecurityLevel::Critical),
            _ => Err(()),
        }
    }
}

/// 安全问题
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityIssue {
    pub severity: IssueSeverity,
    pub category: IssueCategory,
    pub description: String,
    pub line_number: Option<usize>,
    pub code_snippet: Option<String>,
    pub file_path: Option<String>, // 记录哪个文件有风险
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remediation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub threat_category: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub same_path_other_rule_ids: Option<Vec<String>>,
    /// Finding 产品展示维度（Security/Auditability/Structure）
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_kind: Option<String>,
    /// 扫描当时已经应用置信度、文档降级等策略后的实际评分权重。
    ///
    /// 跨技能分析追加 finding 后会仅凭 issues 重算分数，因此必须把显式的 0 权重
    /// 一并持久化，避免重新回退到 YAML 原始权重。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub effective_weight: Option<i32>,
}

impl Default for SecurityIssue {
    fn default() -> Self {
        Self {
            severity: IssueSeverity::Info,
            category: IssueCategory::Other,
            description: String::new(),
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
        }
    }
}

/// 问题严重程度（5 级统一模型）
///
/// 向后兼容旧的 4 级枚举（`Info`/`Warning`/`Error`/`Critical`）：
/// 旧 `Critical` → 新 `Critical`
/// 旧 `Error` → 新 `High`
/// 旧 `Warning` → 新 `Medium`
/// 旧 `Info` → 新 `Low`（旧数据中 Info 是最低级别）
///
/// 通过自定义反序列化器实现零迁移成本，无需数据迁移脚本。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum IssueSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl IssueSeverity {
    pub fn as_str(&self) -> &'static str {
        match self {
            IssueSeverity::Critical => "Critical",
            IssueSeverity::High => "High",
            IssueSeverity::Medium => "Medium",
            IssueSeverity::Low => "Low",
            IssueSeverity::Info => "Info",
        }
    }
}

impl<'de> serde::Deserialize<'de> for IssueSeverity {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error;
        let s = String::deserialize(deserializer)?;
        match s.as_str() {
            "Critical" => Ok(IssueSeverity::Critical),
            "High" => Ok(IssueSeverity::High),
            "Medium" => Ok(IssueSeverity::Medium),
            "Low" => Ok(IssueSeverity::Low),
            "Info" => Ok(IssueSeverity::Info),
            // 旧 4 级枚举向后兼容映射
            "Error" => Ok(IssueSeverity::High),
            "Warning" => Ok(IssueSeverity::Medium),
            _ => Err(D::Error::unknown_variant(
                &s,
                &[
                    "Critical", "High", "Medium", "Low", "Info", "Error", "Warning",
                ],
            )),
        }
    }
}

/// 问题分类（对外 UI 模型，保持向后兼容）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum IssueCategory {
    FileSystem,        // 文件系统操作
    Network,           // 网络请求
    ProcessExecution,  // 进程执行
    DataExfiltration,  // 数据泄露风险
    DangerousFunction, // 危险函数调用
    ObfuscatedCode,    // 代码混淆
    Other,
}

/// 威胁分类（内部统一分类体系，覆盖 Cisco 语义和现有分类）
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatCategory {
    Destructive,         // 破坏性操作
    RemoteExec,          // 远程下载执行
    CmdInjection,        // 命令注入
    Network,             // 网络外传
    PrivilegeEscalation, // 权限提升
    Secrets,             // 凭据/密钥泄露
    Persistence,         // 持久化
    SensitiveFileAccess, // 敏感文件访问
    PromptInjection,     // Prompt 注入/指令覆盖
    SocialEngineering,   // 社会工程/误导描述
    PolicyViolation,     // 策略违规（allowed-tools 等）
    Obfuscation,         // 混淆/伪装/隐写
}

impl ThreatCategory {
    pub fn as_str(&self) -> &'static str {
        match self {
            ThreatCategory::Destructive => "Destructive",
            ThreatCategory::RemoteExec => "RemoteExec",
            ThreatCategory::CmdInjection => "CmdInjection",
            ThreatCategory::Network => "Network",
            ThreatCategory::PrivilegeEscalation => "PrivilegeEscalation",
            ThreatCategory::Secrets => "Secrets",
            ThreatCategory::Persistence => "Persistence",
            ThreatCategory::SensitiveFileAccess => "SensitiveFileAccess",
            ThreatCategory::PromptInjection => "PromptInjection",
            ThreatCategory::SocialEngineering => "SocialEngineering",
            ThreatCategory::PolicyViolation => "PolicyViolation",
            ThreatCategory::Obfuscation => "Obfuscation",
        }
    }

    /// 映射到对外 IssueCategory（保持 UI 兼容）
    pub fn to_issue_category(&self) -> IssueCategory {
        match self {
            ThreatCategory::Destructive => IssueCategory::FileSystem,
            ThreatCategory::RemoteExec => IssueCategory::ProcessExecution,
            ThreatCategory::CmdInjection => IssueCategory::DangerousFunction,
            ThreatCategory::Network => IssueCategory::Network,
            ThreatCategory::PrivilegeEscalation => IssueCategory::Other,
            ThreatCategory::Secrets => IssueCategory::DataExfiltration,
            ThreatCategory::Persistence => IssueCategory::Other,
            ThreatCategory::SensitiveFileAccess => IssueCategory::FileSystem,
            ThreatCategory::PromptInjection => IssueCategory::Other,
            ThreatCategory::SocialEngineering => IssueCategory::Other,
            ThreatCategory::PolicyViolation => IssueCategory::Other,
            ThreatCategory::Obfuscation => IssueCategory::ObfuscatedCode,
        }
    }
}

/// 内部 Finding（多 analyzer 产出的统一安全发现）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Finding {
    /// 稳定 ID：rule_id + file + line + snippet_hash
    pub id: String,
    /// 规则 ID
    pub rule_id: String,
    /// 威胁分类
    pub category: ThreatCategory,
    /// 严重程度
    pub severity: IssueSeverity,
    /// 标题
    pub title: String,
    /// 详细描述
    pub description: String,
    /// 文件路径
    pub file_path: Option<String>,
    /// 行号
    pub line_number: Option<usize>,
    /// 代码片段（secret 类 finding 需脱敏）
    pub snippet: Option<String>,
    /// 修复建议
    pub remediation: Option<String>,
    /// 产出该 finding 的分析器名称
    pub analyzer: String,
    /// 扩展元数据
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<FindingMetadata>,
}

/// Finding 扩展元数据
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct FindingMetadata {
    /// 同路径下其他规则 ID（规则共现）
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub same_path_other_rule_ids: Vec<String>,
    /// CWE 编号
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    /// 置信度
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<String>,
    /// 规则来源
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_source: Option<String>,
    /// 原始规则权重
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub weight: Option<i32>,
    /// 原始 hard_trigger 标记
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hard_trigger: Option<bool>,
    /// Finding 产品展示维度
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finding_kind: Option<FindingKind>,
}

/// Skill 扫描结果（用于前端展示）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SkillScanResult {
    pub skill_id: String,
    pub skill_name: String,
    pub score: i32,
    pub level: String,
    pub scanned_at: String,
    pub report: SecurityReport,
}
