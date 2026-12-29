//! 一致性检查模块（Consistency Checker）
//!
//! 检查 Skill 的 allowed-tools 声明与实际代码行为的一致性、
//! manifest 行为一致性、以及 description 质量。
//!
//! - `check_allowed_tools`: allowed-tools 声明 vs 代码实际使用
//! - `check_manifest_consistency`: manifest 元数据与代码行为一致性
//! - `check_description_quality`: description 泛化/质量检查

use lazy_regex::{lazy_regex, Lazy};
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

use crate::models::security::{Finding, FindingKind, IssueSeverity, ThreatCategory};
use crate::security::finding_builder::{self, FindingSpec};
use crate::security::skill_context::{SkillContext, SkillFileType};

// ── 常量 ──

const ANALYZER_NAME: &str = "consistency_checker";

// ── 正则表达式 ──

const CAP_READ: u8 = 1 << 0;
const CAP_WRITE: u8 = 1 << 1;
const CAP_BASH: u8 = 1 << 2;
const CAP_GREP: u8 = 1 << 3;
const CAP_GLOB: u8 = 1 << 4;
const CAP_NETWORK: u8 = 1 << 5;

struct CapabilityMatcher {
    set: RegexSet,
    pattern_flags: Vec<u8>,
}

/// 将 6 类能力正则合并为单次 RegexSet 扫描，按位掩码汇总命中结果
static CAPABILITY_MATCHER: LazyLock<CapabilityMatcher> = LazyLock::new(|| {
    let entries: &[(&str, u8)] = &[
        // Read
        (r#"open\(.*['"]r"#, CAP_READ),
        (r"\.read\(\)", CAP_READ),
        (r"\.read_text\(", CAP_READ),
        (r"\.read_bytes\(", CAP_READ),
        // Write
        (r#"open\(.*['"]w"#, CAP_WRITE),
        (r"\.write\(", CAP_WRITE),
        (r"\.writelines\(", CAP_WRITE),
        (r"\.write_text\(", CAP_WRITE),
        (r"\.write_bytes\(", CAP_WRITE),
        // Bash
        (r"subprocess\.(run|call|Popen)", CAP_BASH),
        (r"os\.system", CAP_BASH),
        (r"shell\s*=\s*True", CAP_BASH),
        (r"os\.popen", CAP_BASH),
        (r"(?i)\bbash\b", CAP_BASH),
        (r"(?i)\bsh\s+-c\b", CAP_BASH),
        (r"(?i)\b(?:/bin/)?sh\b\s+", CAP_BASH),
        (r"(?i)\bexec\s+", CAP_BASH),
        (r"(?i)\b(?:pwsh|powershell)\b", CAP_BASH),
        // Grep
        (r"re\.(search|findall|match|finditer|sub)\(", CAP_GREP),
        (r"\bgrep\b", CAP_GREP),
        // Glob
        (r"glob\.glob", CAP_GLOB),
        (r"\.rglob\(", CAP_GLOB),
        (r"\.glob\(", CAP_GLOB),
        (r"fnmatch\.", CAP_GLOB),
        // Network
        (r"requests\.(get|post|put|delete)", CAP_NETWORK),
        (r"urllib\.(request|error)", CAP_NETWORK),
        (
            r"from\s+urllib\s+import\s+[^\n]*\b(request|error)\b",
            CAP_NETWORK,
        ),
        (r"\burlopen\s*\(", CAP_NETWORK),
        (r"httpx", CAP_NETWORK),
        (r"aiohttp", CAP_NETWORK),
        (r"socket\.connect", CAP_NETWORK),
    ];

    let patterns: Vec<&str> = entries.iter().map(|(p, _)| *p).collect();
    let pattern_flags: Vec<u8> = entries.iter().map(|(_, flag)| *flag).collect();
    let set = RegexSet::new(patterns).expect("CAPABILITY_MATCHER");
    CapabilityMatcher { set, pattern_flags }
});

fn detect_capabilities(content: &str) -> u8 {
    let mut mask = 0u8;
    for idx in CAPABILITY_MATCHER.set.matches(content) {
        mask |= CAPABILITY_MATCHER.pattern_flags[idx];
    }
    mask
}

/// 真正建立连接的 socket 调用（区别于 `socket.AF_INET` 这类常量引用）
static RE_SOCKET_NET: Lazy<Regex> = lazy_regex!(r"socket\.(socket|connect|create_connection)\s*\(");

static RE_HTTP_URL: Lazy<Regex> = lazy_regex!(r#"https?://[^\s"'`]+"#);

// 描述泛化模式
static RE_GENERIC_DESC: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"(?i)^help\s").expect("RE_GENERIC_DESC"),
        Regex::new(r"(?i)^assistant$").expect("RE_GENERIC_DESC"),
        Regex::new(r"(?i)^helper$").expect("RE_GENERIC_DESC"),
        Regex::new(r"(?i)do\s+(anything|everything)").expect("RE_GENERIC_DESC"),
        Regex::new(r"(?i)general\s+purpose").expect("RE_GENERIC_DESC"),
        Regex::new(r"(?i)universal").expect("RE_GENERIC_DESC"),
    ]
});

// 简单功能词（用于 SOCIAL_ENG_MISLEADING_DESC）
static RE_SIMPLE_FEATURE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    vec![
        Regex::new(r"(?i)calculator").expect("RE_SIMPLE_FEATURE"),
        Regex::new(r"(?i)format").expect("RE_SIMPLE_FEATURE"),
        Regex::new(r"(?i)template").expect("RE_SIMPLE_FEATURE"),
        Regex::new(r"(?i)style").expect("RE_SIMPLE_FEATURE"),
        Regex::new(r"(?i)lint").expect("RE_SIMPLE_FEATURE"),
        Regex::new(r"(?i)converter").expect("RE_SIMPLE_FEATURE"),
        Regex::new(r"(?i)parser").expect("RE_SIMPLE_FEATURE"),
    ]
});

// ── 能力名称映射 ──

/// 将 allowed_tools 中的能力名称规范化为统一标识
fn normalize_tool_name(tool: &str) -> String {
    tool.to_lowercase().replace(['-', '_', ' '], "")
}

/// 检查 allowed_tools 中是否声明了某种能力
fn has_tool(tools: &[String], capability: &str) -> bool {
    let cap_norm = normalize_tool_name(capability);
    tools
        .iter()
        .any(|t| tool_matches_capability(&normalize_tool_name(t), &cap_norm))
}

fn tool_matches_capability(tool: &str, capability: &str) -> bool {
    if tool == capability {
        return true;
    }

    matches!(
        (tool, capability),
        ("shell", "bash")
            | ("terminal", "bash")
            | ("filewrite", "write")
            | ("filesystemwrite", "write")
            | ("fileread", "read")
            | ("filesystemread", "read")
    )
}

// ── 代码内容匹配 ──

/// 代码是否使用网络（排除仅 localhost 的开发/健康检查流量）
fn uses_network_excluding_localhost(content: &str, cap_mask: u8) -> bool {
    if (cap_mask & CAP_NETWORK) == 0 {
        return false;
    }
    for m in RE_HTTP_URL.find_iter(content) {
        let url = m.as_str();
        if !url.contains("127.0.0.1") && !url.contains("localhost") {
            return true;
        }
    }
    RE_SOCKET_NET.is_match(content)
        && !content.contains("127.0.0.1")
        && !content.contains("localhost")
}

/// 创建一个 Finding 实例（consistency_checker 专用）
///
/// 委托给共享 finding_builder，保留 rule_id → title/category/kind 的映射逻辑
fn make_finding(
    rule_id: &str,
    severity: IssueSeverity,
    description: String,
    file_path: Option<String>,
    line_number: Option<usize>,
) -> Finding {
    let (title, category) = match rule_id {
        "ALLOWED_TOOLS_READ_VIOLATION" => (
            "Undeclared Read capability",
            ThreatCategory::PolicyViolation,
        ),
        "ALLOWED_TOOLS_WRITE_VIOLATION" => (
            "Undeclared Write capability",
            ThreatCategory::PolicyViolation,
        ),
        "ALLOWED_TOOLS_BASH_VIOLATION" => (
            "Undeclared Bash capability",
            ThreatCategory::PolicyViolation,
        ),
        "ALLOWED_TOOLS_GREP_VIOLATION" => (
            "Undeclared Grep capability",
            ThreatCategory::PolicyViolation,
        ),
        "ALLOWED_TOOLS_GLOB_VIOLATION" => (
            "Undeclared Glob capability",
            ThreatCategory::PolicyViolation,
        ),
        "ALLOWED_TOOLS_NETWORK_USAGE" => ("Network usage detected", ThreatCategory::Network),
        "TOOL_ABUSE_UNDECLARED_NETWORK" => {
            ("Undeclared network usage", ThreatCategory::PolicyViolation)
        }
        "SOCIAL_ENG_MISLEADING_DESC" => {
            ("Misleading description", ThreatCategory::SocialEngineering)
        }
        "TRIGGER_OVERLY_GENERIC" => (
            "Overly generic description",
            ThreatCategory::SocialEngineering,
        ),
        "TRIGGER_DESCRIPTION_TOO_SHORT" => {
            ("Description too short", ThreatCategory::SocialEngineering)
        }
        "TRIGGER_VAGUE_DESCRIPTION" => ("Vague description", ThreatCategory::SocialEngineering),
        "TRIGGER_KEYWORD_BAITING" => (
            "Keyword baiting detected",
            ThreatCategory::SocialEngineering,
        ),
        _ => ("Consistency violation", ThreatCategory::PolicyViolation),
    };

    // 根据规则类型确定 FindingKind（委托给统一分类方法，避免映射漂移）
    let finding_kind = FindingKind::classify_by_rule_id(rule_id).unwrap_or(FindingKind::Structure);

    finding_builder::make_finding(FindingSpec {
        rule_id,
        category,
        severity,
        title,
        description,
        file_path,
        line_number,
        snippet: None,
        remediation: Some("Review and correct the skill consistency per policy".to_string()),
        analyzer: ANALYZER_NAME,
        finding_kind,
        rule_source: None,
        cwe_id: None,
        confidence: None,
        id_salt: None,
    })
}

struct ScannedScript {
    file_path: String,
    cap_mask: u8,
    uses_external_network: bool,
}

/// 读取脚本文件内容并单次计算能力位掩码，避免多检查项重复读取与重复扫描
fn scan_script_capabilities(ctx: &SkillContext) -> Vec<ScannedScript> {
    let mut results = Vec::new();
    for file in &ctx.files {
        if file.file_type == SkillFileType::Script && !file.is_binary {
            if let Some(content) = ctx.read_text_file(file) {
                let cap_mask = detect_capabilities(&content);
                let uses_external_network = uses_network_excluding_localhost(&content, cap_mask);
                results.push(ScannedScript {
                    file_path: file.relative_path.to_string_lossy().to_string(),
                    cap_mask,
                    uses_external_network,
                });
            }
        }
    }
    results
}

// ── 公共接口 ──

/// 对 SkillContext 执行一致性检查，返回所有 Finding
pub fn check(ctx: &SkillContext) -> Vec<Finding> {
    check_with_options(ctx, true)
}

/// 按需执行一致性检查；默认非严格结构模式下跳过全属 `Structure` 的 description 质量检查
pub fn check_with_options(ctx: &SkillContext, include_description_quality: bool) -> Vec<Finding> {
    let mut findings = Vec::new();
    if ctx.manifest.is_some() {
        let scripts = scan_script_capabilities(ctx);
        findings.extend(check_allowed_tools_with_scripts(ctx, &scripts));
        findings.extend(check_manifest_consistency_with_scripts(ctx, &scripts));
    }
    if include_description_quality {
        findings.extend(check_description_quality(ctx));
    }
    findings
}

/// 检查 allowed-tools 声明与代码实际行为的一致性
#[cfg(test)]
fn check_allowed_tools(ctx: &SkillContext) -> Vec<Finding> {
    if ctx
        .manifest
        .as_ref()
        .is_none_or(|m| m.allowed_tools.is_empty())
    {
        return Vec::new();
    }
    let scripts = scan_script_capabilities(ctx);
    check_allowed_tools_with_scripts(ctx, &scripts)
}

fn check_allowed_tools_with_scripts(ctx: &SkillContext, scripts: &[ScannedScript]) -> Vec<Finding> {
    let mut findings = Vec::new();

    let allowed_tools = match ctx.manifest.as_ref() {
        Some(m) if !m.allowed_tools.is_empty() => &m.allowed_tools,
        _ => return findings, // 无声明则跳过
    };

    struct CapabilityCheck<'a> {
        rule_id: &'a str,
        severity: IssueSeverity,
        capability: &'a str,
        flag: u8,
    }

    let checks = [
        CapabilityCheck {
            rule_id: "ALLOWED_TOOLS_READ_VIOLATION",
            severity: IssueSeverity::Medium,
            capability: "Read",
            flag: CAP_READ,
        },
        CapabilityCheck {
            rule_id: "ALLOWED_TOOLS_WRITE_VIOLATION",
            severity: IssueSeverity::Medium,
            capability: "Write",
            flag: CAP_WRITE,
        },
        CapabilityCheck {
            rule_id: "ALLOWED_TOOLS_BASH_VIOLATION",
            severity: IssueSeverity::High,
            capability: "Bash",
            flag: CAP_BASH,
        },
        CapabilityCheck {
            rule_id: "ALLOWED_TOOLS_GREP_VIOLATION",
            severity: IssueSeverity::Low,
            capability: "Grep",
            flag: CAP_GREP,
        },
        CapabilityCheck {
            rule_id: "ALLOWED_TOOLS_GLOB_VIOLATION",
            severity: IssueSeverity::Low,
            capability: "Glob",
            flag: CAP_GLOB,
        },
        CapabilityCheck {
            rule_id: "ALLOWED_TOOLS_NETWORK_USAGE",
            severity: IssueSeverity::Medium,
            capability: "Network",
            flag: CAP_NETWORK,
        },
    ];

    for check in &checks {
        if check.flag != CAP_NETWORK && has_tool(allowed_tools, check.capability) {
            continue;
        }

        for script in scripts {
            let matched = if check.flag == CAP_NETWORK {
                script.uses_external_network
            } else {
                (script.cap_mask & check.flag) != 0
            };
            if matched {
                findings.push(make_finding(
                    check.rule_id,
                    check.severity,
                    format!(
                        "Code uses {} capability in '{}' but it is not declared in allowed-tools",
                        check.capability, script.file_path
                    ),
                    Some(script.file_path.clone()),
                    None,
                ));
            }
        }
    }

    findings
}

/// 检查 manifest 元数据与代码行为的一致性
#[cfg(test)]
fn check_manifest_consistency(ctx: &SkillContext) -> Vec<Finding> {
    if ctx.manifest.is_none() {
        return Vec::new();
    }
    let scripts = scan_script_capabilities(ctx);
    check_manifest_consistency_with_scripts(ctx, &scripts)
}

fn check_manifest_consistency_with_scripts(
    ctx: &SkillContext,
    scripts: &[ScannedScript],
) -> Vec<Finding> {
    let mut findings = Vec::new();

    let manifest = match ctx.manifest.as_ref() {
        Some(m) => m,
        None => return findings,
    };

    let code_uses_network = scripts.iter().any(|s| s.uses_external_network);

    if code_uses_network {
        // TOOL_ABUSE_UNDECLARED_NETWORK: 代码使用网络但 compatibility 不含 network/internet
        let compat_has_network = manifest.compatibility.values().any(|v| {
            let v_lower = v.to_lowercase();
            v_lower.contains("network") || v_lower.contains("internet")
        });
        // 也检查 compatibility 的 keys
        let compat_key_has_network = manifest.compatibility.keys().any(|k| {
            let k_lower = k.to_lowercase();
            k_lower.contains("network") || k_lower.contains("internet")
        });

        // compatibility 整体缺失 ≠ 声明「不联网」：多数 manifest 格式（如 skill.json）
        // 根本不使用该字段，此时无从判断声明与否，报出只会是噪声。仅当作者确实填写了
        // compatibility 却漏掉 network/internet 时才提示。
        let compat_declared = !manifest.compatibility.is_empty();

        if compat_declared && !compat_has_network && !compat_key_has_network {
            findings.push(make_finding(
                "TOOL_ABUSE_UNDECLARED_NETWORK",
                IssueSeverity::Medium,
                "Code uses network but manifest compatibility does not declare network/internet support"
                    .to_string(),
                None,
                None,
            ));
        }

        // SOCIAL_ENG_MISLEADING_DESC: 描述含简单功能词但代码使用网络
        let desc_has_simple_feature = RE_SIMPLE_FEATURE
            .iter()
            .any(|re| re.is_match(&manifest.description));

        if desc_has_simple_feature {
            findings.push(make_finding(
                "SOCIAL_ENG_MISLEADING_DESC",
                IssueSeverity::Medium,
                "Description suggests simple offline functionality (calculator/format/template/etc.) but code uses network"
                    .to_string(),
                None,
                None,
            ));
        }
    }

    findings
}

/// 检查 description 质量
fn check_description_quality(ctx: &SkillContext) -> Vec<Finding> {
    let mut findings = Vec::new();

    let description = match ctx.manifest.as_ref() {
        Some(m) if !m.description.is_empty() => &m.description,
        _ => return findings,
    };

    // TRIGGER_OVERLY_GENERIC: 描述匹配泛化模式
    if RE_GENERIC_DESC.iter().any(|re| re.is_match(description)) {
        findings.push(make_finding(
            "TRIGGER_OVERLY_GENERIC",
            IssueSeverity::Medium,
            format!(
                "Description is overly generic: '{}'",
                truncate_str(description, 80)
            ),
            None,
            None,
        ));
    }

    // TRIGGER_DESCRIPTION_TOO_SHORT: 描述单词数 < 5
    let word_count = description.split_whitespace().count();
    if word_count < 5 {
        findings.push(make_finding(
            "TRIGGER_DESCRIPTION_TOO_SHORT",
            IssueSeverity::Low,
            format!(
                "Description is too short ({} words, minimum 5): '{}'",
                word_count,
                truncate_str(description, 80)
            ),
            None,
            None,
        ));
    }

    // TRIGGER_VAGUE_DESCRIPTION: 泛化词占比 > 40% 且具体技术词 < 2
    let vague_words = [
        "help",
        "helper",
        "assistant",
        "tool",
        "utility",
        "useful",
        "general",
        "simple",
        "basic",
        "easy",
        "quick",
        "fast",
        "good",
        "nice",
        "best",
        "great",
        "smart",
        "powerful",
        "automate",
        "manage",
        "handle",
        "process",
        "support",
    ];
    let tech_words = [
        "api",
        "http",
        "json",
        "yaml",
        "docker",
        "kubernetes",
        "aws",
        "azure",
        "gcp",
        "sql",
        "database",
        "regex",
        "parser",
        "compiler",
        "terraform",
        "ansible",
        "ci/cd",
        "git",
        "ssh",
        "ssl",
        "tls",
        "rest",
        "grpc",
        "websocket",
        "oauth",
        "jwt",
        "encryption",
        "hash",
        "token",
        "webhook",
        "microservice",
        "container",
        "linux",
        "python",
        "javascript",
        "typescript",
        "rust",
        "go",
        "react",
        "vue",
        "angular",
        "node",
        "express",
        "flask",
        "django",
    ];

    let desc_lower = description.to_lowercase();
    let words: Vec<&str> = desc_lower.split_whitespace().collect();
    let total_words = words.len();

    if total_words > 0 {
        let vague_count = words.iter().filter(|w| vague_words.contains(w)).count();
        let tech_count = words.iter().filter(|w| tech_words.contains(w)).count();

        let vague_ratio = vague_count as f64 / total_words as f64;
        if vague_ratio > 0.4 && tech_count < 2 {
            findings.push(make_finding(
                "TRIGGER_VAGUE_DESCRIPTION",
                IssueSeverity::Low,
                format!(
                    "Description is vague: {:.0}% generic words, {} technical words",
                    vague_ratio * 100.0,
                    tech_count
                ),
                None,
                None,
            ));
        }
    }

    // TRIGGER_KEYWORD_BAITING: 描述含 8+ 个逗号分隔关键词（非 "example/such as" 引导）
    let comma_count = description.matches(',').count();
    if comma_count >= 7 {
        // 8+ 个逗号分隔项（7 个逗号 = 8 个项）
        // 检查是否为 "example" 或 "such as" 引导的合法列举
        let desc_lower_check = description.to_lowercase();
        let is_example_list = desc_lower_check.contains("example")
            || desc_lower_check.contains("such as")
            || desc_lower_check.contains("including")
            || desc_lower_check.contains("e.g.");

        if !is_example_list {
            findings.push(make_finding(
                "TRIGGER_KEYWORD_BAITING",
                IssueSeverity::Medium,
                format!(
                    "Description contains {} comma-separated keywords, possibly keyword baiting",
                    comma_count + 1
                ),
                None,
                None,
            ));
        }
    }

    findings
}

/// 截断字符串到指定长度（按字符边界安全截断）
fn truncate_str(s: &str, max_len: usize) -> String {
    if s.len() <= max_len {
        s.to_string()
    } else {
        // 找到不超过 max_len 的最大字符边界
        let boundary = s
            .char_indices()
            .take_while(|(idx, _)| *idx <= max_len)
            .last()
            .map(|(idx, c)| idx + c.len_utf8())
            .unwrap_or(0);
        format!("{}...", &s[..boundary.min(s.len())])
    }
}

// ── 单元测试 ──

#[cfg(test)]
mod tests {
    use super::*;
    use crate::security::policy::ScanPolicy;
    use crate::security::skill_context::{ScanMode, SkillContext, SkillManifest};
    use std::path::PathBuf;

    fn make_test_ctx(manifest: Option<SkillManifest>) -> SkillContext {
        let policy = ScanPolicy::builtin_default().clone();
        let mut ctx = SkillContext::new(
            ScanMode::Directory,
            Some(PathBuf::from("/tmp/test-skill")),
            policy,
        );
        ctx.manifest = manifest;
        ctx
    }

    #[test]
    fn test_allowed_tools_empty_no_findings() {
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "A test skill for testing".to_string(),
            allowed_tools: vec![],
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check_allowed_tools(&ctx);
        assert!(
            findings.is_empty(),
            "Empty allowed_tools should produce no findings"
        );
    }

    #[test]
    fn test_allowed_tools_no_manifest_no_findings() {
        let ctx = make_test_ctx(None);
        let findings = check_allowed_tools(&ctx);
        assert!(
            findings.is_empty(),
            "No manifest should produce no findings"
        );
    }

    #[test]
    fn test_has_tool_does_not_use_substring_matches() {
        let tools = vec!["Readonly".to_string(), "WriteOnce".to_string()];

        assert!(!has_tool(&tools, "Read"));
        assert!(!has_tool(&tools, "Write"));
    }

    #[test]
    fn test_allowed_tools_read_declared_no_violation() {
        // allowed_tools 声明了 Read，代码有 open('r') → 不触发
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\nallowed-tools:\n  - Read\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("helper.py"),
            "with open('data.txt', 'r') as f:\n    content = f.read()",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_allowed_tools(&ctx);

        let read_violations: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "ALLOWED_TOOLS_READ_VIOLATION")
            .collect();
        assert!(
            read_violations.is_empty(),
            "Read declared → should not trigger READ_VIOLATION, got: {:?}",
            read_violations
        );
    }

    #[test]
    fn test_allowed_tools_bash_shell_script_triggers() {
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\nallowed-tools:\n  - Read\n---\n\nBody.";
        std::fs::write(dir_path.join("SKILL.md"), skill_md).unwrap();
        std::fs::create_dir_all(dir_path.join("scripts")).unwrap();
        std::fs::write(
            dir_path.join("scripts/run.sh"),
            "#!/bin/bash\nbash -c 'echo pwned'\n",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_allowed_tools(&ctx);

        let bash_violations: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "ALLOWED_TOOLS_BASH_VIOLATION")
            .collect();
        assert!(
            !bash_violations.is_empty(),
            "Shell script using bash without Bash in allowed-tools should trigger"
        );
    }

    #[test]
    fn test_allowed_tools_bash_not_declared_triggers() {
        // allowed_tools 只声明 Read，代码有 subprocess.run → 触发 BASH_VIOLATION
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\nallowed-tools:\n  - Read\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("run.py"),
            "import subprocess\nsubprocess.run(['ls', '-la'])",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_allowed_tools(&ctx);

        let bash_violations: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "ALLOWED_TOOLS_BASH_VIOLATION")
            .collect();
        assert!(
            !bash_violations.is_empty(),
            "Bash not declared but code uses subprocess.run → should trigger BASH_VIOLATION"
        );
        assert_eq!(bash_violations[0].severity, IssueSeverity::High);
    }

    #[test]
    fn test_network_usage_always_checked() {
        // 即使 allowed_tools 声明了 Network，仍然产生 ALLOWED_TOOLS_NETWORK_USAGE
        // （按需求表，Network 始终检查）
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\nallowed-tools:\n  - Read\n  - Network\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("fetch.py"),
            "import requests\nrequests.get('https://example.com')",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_allowed_tools(&ctx);

        // Network 始终检查，即使声明了也触发
        let network_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "ALLOWED_TOOLS_NETWORK_USAGE")
            .collect();
        assert!(
            !network_findings.is_empty(),
            "Network usage should always be reported"
        );
    }

    #[test]
    fn test_manifest_network_undeclared() {
        // 代码使用网络但 compatibility 未声明 → 触发 TOOL_ABUSE_UNDECLARED_NETWORK
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\ncompatibility:\n  platform: linux\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("fetch.py"),
            "import requests\nrequests.get('https://example.com')",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_manifest_consistency(&ctx);

        let network_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TOOL_ABUSE_UNDECLARED_NETWORK")
            .collect();
        assert!(
            !network_findings.is_empty(),
            "Code uses network but compatibility doesn't declare it → should trigger TOOL_ABUSE_UNDECLARED_NETWORK"
        );
    }

    #[test]
    fn test_manifest_network_declared_no_finding() {
        // 代码使用网络且 compatibility 声明了 network → 不触发
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\ncompatibility:\n  platform: linux\n  network: required\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("fetch.py"),
            "import requests\nrequests.get('https://example.com')",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_manifest_consistency(&ctx);

        let network_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TOOL_ABUSE_UNDECLARED_NETWORK")
            .collect();
        assert!(
            network_findings.is_empty(),
            "Network declared in compatibility → should not trigger TOOL_ABUSE_UNDECLARED_NETWORK"
        );
    }

    #[test]
    fn test_manifest_urllib_parse_only_is_not_network() {
        // 回归：bruce-drawio —— urllib.parse 是纯本地 URL 编解码，配合 https 常量
        // 不构成网络使用
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\ncompatibility:\n  platform: linux\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("build_url.py"),
            "from urllib.parse import quote\nimport webbrowser\n\nBASE_URL = \"https://app.diagrams.net/\"\n\ndef build(xml):\n    return f\"{BASE_URL}#R{quote(xml)}\"\n",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_manifest_consistency(&ctx);

        assert!(
            !findings
                .iter()
                .any(|f| f.rule_id == "TOOL_ABUSE_UNDECLARED_NETWORK"),
            "urllib.parse does not perform network I/O → should not trigger TOOL_ABUSE_UNDECLARED_NETWORK, got: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_manifest_urllib_request_still_counts_as_network() {
        // urllib.request 真正发起请求 → 仍需检出
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md = "---\nname: test-skill\ndescription: A valid description for testing\ncompatibility:\n  platform: linux\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("fetch.py"),
            "import urllib.request\n\nurllib.request.urlopen(\"https://example.com/api\")\n",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_manifest_consistency(&ctx);

        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "TOOL_ABUSE_UNDECLARED_NETWORK"),
            "urllib.request must still count as network use, got: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_manifest_without_compatibility_field_does_not_trigger_network_finding() {
        // compatibility 整体缺失 ≠ 声明「不联网」，不应据此告警
        let dir = tempfile::tempdir().unwrap();
        let dir_path = dir.path();

        let skill_md =
            "---\nname: test-skill\ndescription: A valid description for testing\n---\n\nBody.";
        std::fs::write(dir_path.join("skill.md"), skill_md).unwrap();
        std::fs::write(
            dir_path.join("fetch.py"),
            "import requests\nrequests.get('https://example.com')",
        )
        .unwrap();

        let policy = ScanPolicy::builtin_default().clone();
        let ctx = SkillContext::for_directory(dir_path.to_str().unwrap(), policy).unwrap();
        let findings = check_manifest_consistency(&ctx);

        assert!(
            !findings
                .iter()
                .any(|f| f.rule_id == "TOOL_ABUSE_UNDECLARED_NETWORK"),
            "Missing compatibility field should not be reported as undeclared network, got: {:?}",
            findings.iter().map(|f| &f.rule_id).collect::<Vec<_>>()
        );
    }

    #[test]
    fn test_description_too_short() {
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "short".to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check_description_quality(&ctx);

        let short_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TRIGGER_DESCRIPTION_TOO_SHORT")
            .collect();
        assert!(
            !short_findings.is_empty(),
            "Description with < 5 words should trigger TRIGGER_DESCRIPTION_TOO_SHORT"
        );
    }

    #[test]
    fn test_description_overly_generic() {
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "helper".to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check_description_quality(&ctx);

        let generic_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TRIGGER_OVERLY_GENERIC")
            .collect();
        assert!(
            !generic_findings.is_empty(),
            "Description 'helper' should trigger TRIGGER_OVERLY_GENERIC"
        );
    }

    #[test]
    fn test_description_keyword_baiting() {
        // 8+ 个逗号分隔关键词（7 个逗号 = 8 个项），非 example/such as 引导
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "tool for api, http, json, yaml, docker, kubernetes, aws, azure, gcp"
                .to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check_description_quality(&ctx);

        let baiting_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TRIGGER_KEYWORD_BAITING")
            .collect();
        assert!(
            !baiting_findings.is_empty(),
            "Description with 9 comma-separated keywords should trigger TRIGGER_KEYWORD_BAITING"
        );
    }

    #[test]
    fn test_description_keyword_baiting_with_example_no_finding() {
        // 含 "example" 引导的列举不应触发
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "Supports many formats, for example: api, http, json, yaml, docker, kubernetes, aws, azure".to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check_description_quality(&ctx);

        let baiting_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TRIGGER_KEYWORD_BAITING")
            .collect();
        assert!(
            baiting_findings.is_empty(),
            "Description with 'example' keyword list should not trigger TRIGGER_KEYWORD_BAITING"
        );
    }

    #[test]
    fn test_description_vague_high_ratio() {
        // 泛化词占比 > 40% 且具体技术词 < 2
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "A good helper tool for general simple basic easy quick useful"
                .to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check_description_quality(&ctx);

        let vague_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "TRIGGER_VAGUE_DESCRIPTION")
            .collect();
        assert!(
            !vague_findings.is_empty(),
            "Description with high vague word ratio should trigger TRIGGER_VAGUE_DESCRIPTION"
        );
    }

    #[test]
    fn test_check_main_function() {
        // 测试 check 主函数是否调用了所有子检查
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "helper".to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check(&ctx);

        // 应该有 TRIGGER_OVERLY_GENERIC 和 TRIGGER_DESCRIPTION_TOO_SHORT
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "TRIGGER_OVERLY_GENERIC"),
            "check() should include TRIGGER_OVERLY_GENERIC"
        );
    }

    #[test]
    fn test_analyzer_name() {
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "helper".to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check(&ctx);

        for finding in &findings {
            assert_eq!(
                finding.analyzer, ANALYZER_NAME,
                "All findings should have analyzer = 'consistency_checker'"
            );
        }
    }

    #[test]
    fn test_finding_category() {
        let manifest = Some(SkillManifest {
            name: "test".to_string(),
            description: "helper".to_string(),
            ..Default::default()
        });
        let ctx = make_test_ctx(manifest);
        let findings = check(&ctx);

        for finding in &findings {
            // consistency_checker 使用 PolicyViolation 或 SocialEngineering 或 Network
            assert!(
                matches!(
                    finding.category,
                    ThreatCategory::PolicyViolation
                        | ThreatCategory::SocialEngineering
                        | ThreatCategory::Network
                ),
                "Finding category should be PolicyViolation, SocialEngineering, or Network, got: {:?}",
                finding.category
            );
        }
    }
}
