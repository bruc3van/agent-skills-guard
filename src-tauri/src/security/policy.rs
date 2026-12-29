//! 扫描策略（ScanPolicy）
//!
//! 单一配置来源为编译期嵌入的 `resources/security/policies/default.yaml`。
//! 反序列化部分自定义策略 YAML 时，缺省字段自动继承内置默认策略的值。

use lazy_regex::{lazy_regex, Lazy};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

static RE_INSTALLER_URL: Lazy<Regex> = lazy_regex!(r#"https?://[^\s'"`]+"#);

const DEFAULT_POLICY_YAML: &str = include_str!("../../resources/security/policies/default.yaml");

/// 仅用于从内置 YAML 初始化 `DEFAULT_POLICY`，避免反序列化时自引用 `DEFAULT_POLICY`
#[derive(Deserialize)]
struct RawScanPolicy {
    policy_name: String,
    policy_version: String,
    #[serde(default)]
    disabled_rules: HashSet<String>,
    #[serde(default)]
    severity_overrides: Vec<SeverityOverride>,
    #[serde(default)]
    hard_trigger_overrides: Vec<HardTriggerOverride>,
    score_kinds: HashSet<String>,
    #[serde(default)]
    strict_structure_enabled: bool,
    file_limits: FileLimitsPolicy,
    file_classification: RawFileClassificationPolicy,
    rule_scoping: RawRuleScopingPolicy,
    pipeline: RawPipelinePolicy,
    strict_structure: RawStrictStructurePolicy,
}

#[derive(Deserialize)]
struct RawFileClassificationPolicy {
    inert_extensions: HashSet<String>,
}

#[derive(Deserialize)]
struct RawRuleScopingPolicy {
    doc_path_indicators: HashSet<String>,
    skip_in_docs: HashSet<String>,
}

#[derive(Deserialize)]
struct RawPipelinePolicy {
    known_installer_domains: HashSet<String>,
}

#[derive(Deserialize)]
struct RawStrictStructurePolicy {
    allowed_extensions: HashSet<String>,
    allowed_subdirs: HashSet<String>,
}

static DEFAULT_POLICY: std::sync::LazyLock<ScanPolicy> = std::sync::LazyLock::new(|| {
    let raw: RawScanPolicy = serde_yaml::from_str(DEFAULT_POLICY_YAML)
        .expect("Failed to parse embedded default policy YAML");
    ScanPolicy {
        policy_name: raw.policy_name,
        policy_version: raw.policy_version,
        disabled_rules: raw.disabled_rules,
        severity_overrides: raw.severity_overrides,
        hard_trigger_overrides: raw.hard_trigger_overrides,
        score_kinds: raw.score_kinds,
        strict_structure_enabled: raw.strict_structure_enabled,
        file_limits: raw.file_limits,
        file_classification: FileClassificationPolicy {
            inert_extensions: raw.file_classification.inert_extensions,
        },
        rule_scoping: RuleScopingPolicy {
            doc_path_indicators: raw.rule_scoping.doc_path_indicators,
            skip_in_docs: raw.rule_scoping.skip_in_docs,
        },
        pipeline: PipelinePolicy {
            known_installer_domains: raw.pipeline.known_installer_domains,
        },
        strict_structure: StrictStructurePolicy {
            allowed_extensions: raw.strict_structure.allowed_extensions,
            allowed_subdirs: raw.strict_structure.allowed_subdirs,
        },
    }
});

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanPolicy {
    #[serde(default = "default_policy_name")]
    pub policy_name: String,
    #[serde(default = "default_policy_version")]
    pub policy_version: String,
    #[serde(default = "default_disabled_rules")]
    pub disabled_rules: HashSet<String>,
    #[serde(default = "default_severity_overrides")]
    pub severity_overrides: Vec<SeverityOverride>,
    #[serde(default = "default_hard_trigger_overrides")]
    pub hard_trigger_overrides: Vec<HardTriggerOverride>,
    #[serde(default = "default_score_kinds")]
    pub score_kinds: HashSet<String>,
    #[serde(default = "default_strict_structure_enabled")]
    pub strict_structure_enabled: bool,
    #[serde(default)]
    pub file_limits: FileLimitsPolicy,
    #[serde(default)]
    pub file_classification: FileClassificationPolicy,
    #[serde(default)]
    pub rule_scoping: RuleScopingPolicy,
    #[serde(default)]
    pub pipeline: PipelinePolicy,
    #[serde(default)]
    pub strict_structure: StrictStructurePolicy,
}

fn default_policy_name() -> String {
    DEFAULT_POLICY.policy_name.clone()
}
fn default_policy_version() -> String {
    DEFAULT_POLICY.policy_version.clone()
}
fn default_disabled_rules() -> HashSet<String> {
    DEFAULT_POLICY.disabled_rules.clone()
}
fn default_severity_overrides() -> Vec<SeverityOverride> {
    DEFAULT_POLICY.severity_overrides.clone()
}
fn default_hard_trigger_overrides() -> Vec<HardTriggerOverride> {
    DEFAULT_POLICY.hard_trigger_overrides.clone()
}
fn default_score_kinds() -> HashSet<String> {
    DEFAULT_POLICY.score_kinds.clone()
}
fn default_strict_structure_enabled() -> bool {
    DEFAULT_POLICY.strict_structure_enabled
}

impl Default for ScanPolicy {
    fn default() -> Self {
        Self::builtin_default().clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SeverityOverride {
    pub rule_id: String,
    pub severity: String,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardTriggerOverride {
    pub rule_id: String,
    pub hard_trigger: bool,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileLimitsPolicy {
    #[serde(default = "default_max_files")]
    pub max_files: usize,
    #[serde(default = "default_max_depth")]
    pub max_depth: usize,
    #[serde(default = "default_max_scan_file_size_bytes")]
    pub max_scan_file_size_bytes: u64,
    #[serde(default = "default_max_total_scan_bytes")]
    pub max_total_scan_bytes: u64,
}

impl Default for FileLimitsPolicy {
    fn default() -> Self {
        DEFAULT_POLICY.file_limits.clone()
    }
}

fn default_max_files() -> usize {
    2000
}
fn default_max_depth() -> usize {
    20
}
fn default_max_scan_file_size_bytes() -> u64 {
    2 * 1024 * 1024
}
fn default_max_total_scan_bytes() -> u64 {
    64 * 1024 * 1024
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileClassificationPolicy {
    #[serde(default = "default_inert_extensions")]
    pub inert_extensions: HashSet<String>,
}

fn default_inert_extensions() -> HashSet<String> {
    DEFAULT_POLICY.file_classification.inert_extensions.clone()
}

impl Default for FileClassificationPolicy {
    fn default() -> Self {
        DEFAULT_POLICY.file_classification.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuleScopingPolicy {
    #[serde(default = "default_doc_path_indicators")]
    pub doc_path_indicators: HashSet<String>,
    #[serde(default = "default_skip_in_docs")]
    pub skip_in_docs: HashSet<String>,
}

fn default_doc_path_indicators() -> HashSet<String> {
    DEFAULT_POLICY.rule_scoping.doc_path_indicators.clone()
}
fn default_skip_in_docs() -> HashSet<String> {
    DEFAULT_POLICY.rule_scoping.skip_in_docs.clone()
}

impl Default for RuleScopingPolicy {
    fn default() -> Self {
        DEFAULT_POLICY.rule_scoping.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PipelinePolicy {
    #[serde(default = "default_known_installer_domains")]
    pub known_installer_domains: HashSet<String>,
}

fn default_known_installer_domains() -> HashSet<String> {
    DEFAULT_POLICY.pipeline.known_installer_domains.clone()
}

impl Default for PipelinePolicy {
    fn default() -> Self {
        DEFAULT_POLICY.pipeline.clone()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StrictStructurePolicy {
    #[serde(default = "default_allowed_extensions")]
    pub allowed_extensions: HashSet<String>,
    #[serde(default = "default_allowed_subdirs")]
    pub allowed_subdirs: HashSet<String>,
}

fn default_allowed_extensions() -> HashSet<String> {
    DEFAULT_POLICY.strict_structure.allowed_extensions.clone()
}
fn default_allowed_subdirs() -> HashSet<String> {
    DEFAULT_POLICY.strict_structure.allowed_subdirs.clone()
}

impl Default for StrictStructurePolicy {
    fn default() -> Self {
        DEFAULT_POLICY.strict_structure.clone()
    }
}

impl ScanPolicy {
    pub fn builtin_default() -> &'static ScanPolicy {
        &DEFAULT_POLICY
    }

    pub fn is_rule_disabled(&self, rule_id: &str) -> bool {
        self.disabled_rules.contains(rule_id)
    }

    pub fn get_severity_override(&self, rule_id: &str) -> Option<&str> {
        self.severity_overrides
            .iter()
            .find(|o| o.rule_id == rule_id)
            .map(|o| o.severity.as_str())
    }

    pub fn get_hard_trigger_override(&self, rule_id: &str) -> Option<bool> {
        self.hard_trigger_overrides
            .iter()
            .find(|o| o.rule_id == rule_id)
            .map(|o| o.hard_trigger)
    }

    /// 采用 hostname 精确匹配或子域匹配，避免路径子串冒充安装器白名单域名
    pub fn targets_known_installer(&self, content: &str) -> bool {
        let domains = &self.pipeline.known_installer_domains;
        if domains.is_empty() {
            return false;
        }

        for url_match in RE_INSTALLER_URL.find_iter(content) {
            let url_str = url_match.as_str().to_lowercase();
            let Some(rest) = url_str.split("://").nth(1) else {
                continue;
            };
            let hostname = rest
                .split('/')
                .next()
                .unwrap_or("")
                .split(':')
                .next()
                .unwrap_or("");

            for domain in domains {
                let domain_lower = domain.to_lowercase();
                if hostname == domain_lower || hostname.ends_with(&format!(".{}", domain_lower)) {
                    return true;
                }
            }
        }

        false
    }

    pub fn is_doc_path(&self, path: &str) -> bool {
        let lower = path.replace('\\', "/").to_lowercase();
        let segments: Vec<&str> = lower.split('/').collect();
        let multi_segment = segments.len() >= 2;

        self.rule_scoping
            .doc_path_indicators
            .iter()
            .any(|indicator| {
                let ind = indicator.to_lowercase();
                let ind_len = ind.len();
                let has_dash_prefix = segments.iter().any(|seg| {
                    seg.starts_with(ind.as_str()) && seg.as_bytes().get(ind_len) == Some(&b'-')
                });
                let has_exact_segment = multi_segment && segments.iter().any(|seg| *seg == ind);
                has_dash_prefix || has_exact_segment
            })
    }

    pub fn is_documentation_file(&self, path: &str) -> bool {
        let normalized = path.replace('\\', "/").to_lowercase();
        let path = std::path::Path::new(&normalized);
        let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("");
        matches!(ext, "md" | "mdx" | "txt" | "rst" | "adoc")
            && (self.is_doc_path(&normalized)
                || path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|name| name == "readme" || name.starts_with("readme.")))
    }

    pub fn builtin_default_fingerprint() -> &'static str {
        static DEFAULT_FP: std::sync::LazyLock<String> =
            std::sync::LazyLock::new(|| ScanPolicy::builtin_default().compute_fingerprint());
        DEFAULT_FP.as_str()
    }

    pub fn fingerprint(&self) -> String {
        if std::ptr::eq(self, Self::builtin_default()) {
            return Self::builtin_default_fingerprint().to_string();
        }
        self.compute_fingerprint()
    }

    fn compute_fingerprint(&self) -> String {
        use sha2::{Digest, Sha256};
        fn canonicalize(value: &mut serde_json::Value) {
            if let serde_json::Value::Object(map) = value {
                for (key, value) in map {
                    if matches!(
                        key.as_str(),
                        "disabled_rules"
                            | "score_kinds"
                            | "inert_extensions"
                            | "doc_path_indicators"
                            | "skip_in_docs"
                            | "known_installer_domains"
                            | "allowed_extensions"
                            | "allowed_subdirs"
                    ) {
                        if let serde_json::Value::Array(items) = value {
                            items.sort_by_key(|item| item.as_str().unwrap_or("").to_string());
                        }
                    }
                    canonicalize(value);
                }
            }
        }
        let mut value = serde_json::to_value(self).expect("serializable scan policy");
        canonicalize(&mut value);
        let serialized = serde_json::to_string(&value).expect("serializable scan policy");
        let mut hasher = Sha256::new();
        hasher.update(serialized.as_bytes());
        format!("{:x}", hasher.finalize())[..16].to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_policy_loads_yaml_single_source() {
        let policy = ScanPolicy::builtin_default();
        assert_eq!(policy.policy_name, "default");
        assert!(policy.score_kinds.contains("Security"));
        assert!(policy.score_kinds.contains("Auditability"));
        assert!(policy
            .pipeline
            .known_installer_domains
            .contains("sh.rustup.rs"));
        assert!(policy.pipeline.known_installer_domains.contains("brew.sh"));
        assert_eq!(ScanPolicy::default().fingerprint(), policy.fingerprint());
    }

    #[test]
    fn test_partial_yaml_inherits_builtin_defaults() {
        let partial: ScanPolicy = serde_yaml::from_str("strict_structure_enabled: true\n").unwrap();
        let builtin = ScanPolicy::builtin_default();
        assert!(partial.strict_structure_enabled);
        assert_eq!(partial.score_kinds, builtin.score_kinds);
        assert_eq!(
            partial.file_classification.inert_extensions,
            builtin.file_classification.inert_extensions
        );
        assert_eq!(
            partial.rule_scoping.doc_path_indicators,
            builtin.rule_scoping.doc_path_indicators
        );
        assert_eq!(
            partial.pipeline.known_installer_domains,
            builtin.pipeline.known_installer_domains
        );
        assert_eq!(
            partial.strict_structure.allowed_extensions,
            builtin.strict_structure.allowed_extensions
        );
    }

    #[test]
    fn test_installer_allowlist_excludes_user_content_hosts() {
        let policy = ScanPolicy::builtin_default();
        for host in [
            "deno.land",
            "npmjs.com",
            "raw.githubusercontent.com",
            "gist.github.com",
            "pypi.org",
            "vercel.app",
            "pages.dev",
            "s3.amazonaws.com",
        ] {
            assert!(
                !policy.pipeline.known_installer_domains.contains(host),
                "{host} allows arbitrary user-published content and must not be allowlisted"
            );
            assert!(
                !policy
                    .targets_known_installer(&format!("curl https://{host}/x/pkg/install.sh | sh")),
                "content served from {host} must not be downgraded"
            );
        }
    }
}
