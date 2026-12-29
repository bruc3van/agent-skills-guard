//! Homoglyph/Unicode 隐写检测模块
//!
//! 检测同形字攻击（homoglyph attacks）、零宽字符隐写和不可见控制字符。
//! 这些技术常用于：
//! - 伪装代码/文件名（如用西里尔字母 'а' 伪装拉丁字母 'a'）
//! - 在文本中隐藏秘密信息（零宽字符隐写）
//! - 插入不可见控制字符以绕过检测

use sha2::{Digest, Sha256};

use crate::models::security::{Finding, FindingMetadata, IssueSeverity, ThreatCategory};

// ── 常量 ──

const ANALYZER_NAME: &str = "homoglyph";

/// 零宽字符密度阈值：每 1000 字符超过此数量则报警
const ZERO_WIDTH_DENSITY_THRESHOLD: usize = 5;

/// Homoglyph 检测的最小西里尔字母数量
const MIN_CYRILLIC_COUNT: usize = 3;

/// Homoglyph 检测：西里尔字母占比低于此值时视为混入攻击
const CYRILLIC_RATIO_THRESHOLD: f64 = 0.3;

// ── 公共接口 ──

#[inline]
fn homoglyph_to_latin(c: char) -> Option<char> {
    match c {
        '\u{0430}' | '\u{03B1}' | '\u{0251}' | '\u{2100}' | '\u{2101}' => Some('a'),
        '\u{0435}' | '\u{03B5}' => Some('e'),
        '\u{043E}' | '\u{03BF}' | '\u{03C3}' => Some('o'),
        '\u{0440}' | '\u{03C1}' => Some('p'),
        '\u{0441}' => Some('c'),
        '\u{0443}' | '\u{0423}' => Some('y'),
        '\u{0445}' | '\u{03C7}' => Some('x'),
        '\u{0456}' | '\u{03B9}' => Some('i'),
        '\u{0458}' => Some('j'),
        '\u{04BB}' => Some('h'),
        '\u{0410}' | '\u{0391}' | '\u{FF21}' => Some('A'),
        '\u{0412}' | '\u{0392}' | '\u{FF22}' => Some('B'),
        '\u{0415}' | '\u{0395}' | '\u{FF25}' => Some('E'),
        '\u{041A}' | '\u{039A}' | '\u{FF2B}' => Some('K'),
        '\u{041C}' | '\u{039C}' | '\u{FF2D}' => Some('M'),
        '\u{041D}' | '\u{0397}' | '\u{029C}' | '\u{210B}' | '\u{210D}' | '\u{FF28}' => Some('H'),
        '\u{041E}' | '\u{039F}' | '\u{FF2F}' => Some('O'),
        '\u{0420}' | '\u{03A1}' | '\u{2119}' | '\u{FF30}' => Some('P'),
        '\u{0421}' | '\u{2102}' | '\u{FF23}' => Some('C'),
        '\u{0422}' | '\u{03A4}' | '\u{FF34}' => Some('T'),
        '\u{0425}' | '\u{03A7}' | '\u{FF38}' => Some('X'),
        '\u{0406}' | '\u{0399}' | '\u{2110}' | '\u{FF29}' => Some('I'),
        '\u{0408}' | '\u{FF2A}' => Some('J'),
        '\u{04AE}' | '\u{03A5}' | '\u{FF39}' => Some('Y'),
        '\u{03BA}' => Some('k'),
        '\u{03BD}' | '\u{028C}' => Some('v'),
        '\u{03C4}' => Some('t'),
        '\u{03C5}' => Some('u'),
        '\u{0396}' | '\u{2124}' | '\u{2128}' | '\u{FF3A}' => Some('Z'),
        '\u{039D}' | '\u{2115}' | '\u{FF2E}' => Some('N'),
        '\u{0261}' | '\u{210A}' => Some('g'),
        '\u{2112}' | '\u{FF2C}' => Some('L'),
        '\u{2113}' => Some('l'),
        '\u{211A}' | '\u{FF31}' => Some('Q'),
        '\u{211B}' | '\u{211D}' | '\u{FF32}' => Some('R'),
        '\u{FF24}' => Some('D'),
        '\u{FF26}' => Some('F'),
        '\u{FF27}' => Some('G'),
        '\u{FF33}' => Some('S'),
        '\u{FF35}' => Some('U'),
        '\u{FF36}' => Some('V'),
        '\u{FF37}' => Some('W'),
        _ => None,
    }
}

#[inline]
fn is_zero_width(c: char) -> bool {
    matches!(
        c,
        '\u{200B}'
            | '\u{200C}'
            | '\u{200D}'
            | '\u{FEFF}'
            | '\u{2060}'
            | '\u{00AD}'
            | '\u{2028}'
            | '\u{2029}'
            | '\u{2064}'
            | '\u{2062}'
            | '\u{2061}'
            | '\u{2063}'
            | '\u{FE0E}'
            | '\u{FE0F}'
    )
}

#[inline]
fn is_invisible_control(c: char) -> bool {
    let cp = c as u32;
    (cp < 0x20 && cp != 0x0A && cp != 0x0D && cp != 0x09)
        || cp == 0x7F
        || (0x80..=0x9F).contains(&cp)
}

/// 检查内容中的 homoglyph/unicode 隐写（纯 ASCII 快路径 + 非 ASCII 单遍扫描）
pub fn check(content: &str, file_path: &str) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 纯 ASCII 文本不可能含同形字或零宽字符，只需 O(N) 字节快扫检测 C0/DEL 控制字节。
    if content.is_ascii() {
        let has_invisible = content
            .as_bytes()
            .iter()
            .any(|&b| (b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) || b == 0x7F);
        if has_invisible {
            if let Some(finding) = check_invisible_chars(content, file_path) {
                findings.push(finding);
            }
        }
        return findings;
    }

    // 非 ASCII 文本：单遍扫描同时统计同形字、拉丁字母、零宽字符、总字符数与控制字符
    let mut suspicious_count = 0usize;
    let mut suspicious_sample: Vec<(char, char)> = Vec::new();
    let mut latin_count = 0usize;
    let mut zw_count = 0usize;
    let mut char_count = 0usize;
    let mut has_invisible = false;

    for c in content.chars() {
        char_count += 1;
        if c.is_ascii() {
            if c.is_ascii_alphabetic() {
                latin_count += 1;
            } else if is_invisible_control(c) {
                has_invisible = true;
            }
            continue;
        }
        if let Some(latin) = homoglyph_to_latin(c) {
            suspicious_count += 1;
            if suspicious_sample.len() < 10 {
                suspicious_sample.push((c, latin));
            }
        }
        if is_zero_width(c) {
            zw_count += 1;
        }
        if is_invisible_control(c) {
            has_invisible = true;
        }
    }

    if suspicious_count >= MIN_CYRILLIC_COUNT && latin_count > 0 {
        let ratio = suspicious_count as f64 / (latin_count + suspicious_count) as f64;
        if ratio < CYRILLIC_RATIO_THRESHOLD {
            let (line_number, snippet) = find_suspicious_char_location(content);
            let char_display: String = suspicious_sample
                .iter()
                .map(|(c, latin)| format!("'{}' (U+{:04X}) → '{}'", c, *c as u32, latin))
                .collect::<Vec<_>>()
                .join(", ");
            findings.push(make_finding_with_location(
                "HOMOGLYPH_ATTACK",
                IssueSeverity::High,
                "Homoglyph attack detected",
                format!(
                    "Found {} character(s) that visually resemble Latin letters. \
                     This could be used to disguise malicious code or filenames. \
                     Suspicious characters: {}",
                    suspicious_count, char_display
                ),
                Some(file_path.to_string()),
                ThreatCategory::Obfuscation,
                line_number,
                snippet,
            ));
        }
    }

    let threshold = (char_count.max(1) / 1000).max(1) * ZERO_WIDTH_DENSITY_THRESHOLD;
    if zw_count > threshold {
        if let Some(finding) = check_zero_width(content, file_path) {
            findings.push(finding);
        }
    }

    if has_invisible {
        if let Some(finding) = check_invisible_chars(content, file_path) {
            findings.push(finding);
        }
    }

    findings
}

// ── 内部检测函数 ──

/// 检测零宽字符隐写
///
/// 零宽字符常被用于隐藏秘密信息（隐写术），如在文本中嵌入水印或隐藏指令
fn check_zero_width(content: &str, file_path: &str) -> Option<Finding> {
    let zw_count = content.chars().filter(|&c| is_zero_width(c)).count();

    // 计算阈值：每 1000 Unicode 码点允许 ZERO_WIDTH_DENSITY_THRESHOLD 个零宽字符
    // 使用 chars().count() 而非 len()，确保中文/日文等多字节字符不会被夸大
    let content_char_count = content.chars().count().max(1);
    let threshold = (content_char_count / 1000).max(1) * ZERO_WIDTH_DENSITY_THRESHOLD;

    if zw_count > threshold {
        // 分类零宽字符类型
        let mut char_counts = std::collections::HashMap::new();
        for c in content.chars() {
            if is_zero_width(c) {
                *char_counts.entry(c).or_insert(0) += 1;
            }
        }

        let breakdown: String = char_counts
            .iter()
            .map(|(c, count)| {
                let name = match *c {
                    '\u{200B}' => "ZERO WIDTH SPACE",
                    '\u{200C}' => "ZERO WIDTH NON-JOINER",
                    '\u{200D}' => "ZERO WIDTH JOINER",
                    '\u{FEFF}' => "BOM/ZERO WIDTH NO-BREAK SPACE",
                    '\u{2060}' => "WORD JOINER",
                    '\u{00AD}' => "SOFT HYPHEN",
                    _ => "UNKNOWN",
                };
                format!("U+{:04X} ({}): {}", *c as u32, name, count)
            })
            .collect::<Vec<_>>()
            .join(", ");

        // 查找第一个零宽字符的位置
        let (line_number, snippet) = find_zero_width_location(content);

        return Some(make_finding_with_location(
            "UNICODE_STEGANOGRAPHY",
            IssueSeverity::Medium,
            "Suspicious density of zero-width characters",
            format!(
                "Found {} zero-width character(s) in {} characters of content (threshold: {}). \
                 Zero-width characters can be used for steganography to hide secrets. \
                 Breakdown: {}",
                zw_count, content_char_count, threshold, breakdown
            ),
            Some(file_path.to_string()),
            ThreatCategory::Obfuscation,
            line_number,
            snippet,
        ));
    }

    None
}

/// 检测不可见控制字符
///
/// 控制字符（U+0000-U+001F 除了 \n \r \t，以及 U+007F DEL 和 C1 控制字符）
/// 可能被用于隐藏恶意内容或绕过检测
fn check_invisible_chars(content: &str, file_path: &str) -> Option<Finding> {
    let mut invisible_positions: Vec<(usize, char)> = Vec::new();

    for (pos, c) in content.char_indices() {
        let cp = c as u32;
        let is_invisible = (cp < 0x20 && cp != 0x0A && cp != 0x0D && cp != 0x09) // 控制字符（除 \n \r \t）
            || cp == 0x7F // DEL
            || (0x80..=0x9F).contains(&cp); // C1 控制字符

        if is_invisible {
            invisible_positions.push((pos, c));
        }
    }

    if !invisible_positions.is_empty() {
        // 分类控制字符
        let mut categories = std::collections::HashMap::new();
        for (_, c) in &invisible_positions {
            let cp = *c as u32;
            let category = if cp < 0x20 {
                "C0 control"
            } else if cp == 0x7F {
                "DEL"
            } else {
                "C1 control"
            };
            *categories.entry(category).or_insert(0) += 1;
        }

        let breakdown: String = categories
            .iter()
            .map(|(cat, count)| format!("{}: {}", cat, count))
            .collect::<Vec<_>>()
            .join(", ");

        // 获取前几个位置作为示例
        let examples: String = invisible_positions
            .iter()
            .take(5)
            .map(|(pos, c)| format!("U+{:04X} at byte {}", *c as u32, pos))
            .collect::<Vec<_>>()
            .join(", ");

        // 查找第一个不可见字符的位置
        let (line_number, snippet) = find_invisible_char_location(content);

        return Some(make_finding_with_location(
            "UNICODE_INVISIBLE_CHARS",
            IssueSeverity::Medium,
            "Invisible control characters detected",
            format!(
                "Found {} invisible control character(s). \
                 These could be used to hide malicious content or bypass detection. \
                 Categories: {}. Examples: {}",
                invisible_positions.len(),
                breakdown,
                examples
            ),
            Some(file_path.to_string()),
            ThreatCategory::Obfuscation,
            line_number,
            snippet,
        ));
    }

    None
}

// ── 辅助函数 ──

/// 查找第一个满足谓词的字符位置（行号和代码片段）
fn find_first_match_location(
    content: &str,
    predicate: impl Fn(char) -> bool,
) -> (Option<usize>, Option<String>) {
    for (line_idx, line) in content.lines().enumerate() {
        if line.chars().any(&predicate) {
            let snippet: String = line.chars().take(200).collect();
            return (Some(line_idx + 1), Some(snippet));
        }
    }
    (None, None)
}

/// 查找第一个可疑同形字字符的位置（行号和代码片段）
fn find_suspicious_char_location(content: &str) -> (Option<usize>, Option<String>) {
    find_first_match_location(content, |c| homoglyph_to_latin(c).is_some())
}

/// 查找第一个零宽字符的位置（行号和代码片段）
fn find_zero_width_location(content: &str) -> (Option<usize>, Option<String>) {
    find_first_match_location(content, is_zero_width)
}

/// 查找第一个不可见字符的位置（行号和代码片段）
fn find_invisible_char_location(content: &str) -> (Option<usize>, Option<String>) {
    find_first_match_location(content, is_invisible_control)
}

/// 创建带位置信息的 Finding 实例
#[allow(clippy::too_many_arguments)]
fn make_finding_with_location(
    rule_id: &str,
    severity: IssueSeverity,
    title: &str,
    description: String,
    file_path: Option<String>,
    category: ThreatCategory,
    line_number: Option<usize>,
    snippet: Option<String>,
) -> Finding {
    let id_input = format!(
        "{}|{}|{}|{}",
        rule_id,
        file_path.as_deref().unwrap_or(""),
        line_number.unwrap_or(0),
        snippet
            .as_deref()
            .unwrap_or("")
            .chars()
            .take(50)
            .collect::<String>(),
    );
    let mut hasher = Sha256::new();
    hasher.update(id_input.as_bytes());
    let hash = format!("{:x}", hasher.finalize());
    let id = hash[..20].to_string();

    Finding {
        id,
        rule_id: rule_id.to_string(),
        category,
        severity,
        title: title.to_string(),
        description,
        file_path,
        line_number,
        snippet,
        remediation: Some(
            "Review the file for suspicious Unicode characters and remove any unauthorized homoglyphs or invisible characters".to_string()
        ),
        analyzer: ANALYZER_NAME.to_string(),
        metadata: Some(FindingMetadata {
            rule_source: Some("homoglyph".to_string()),
            ..Default::default()
        }),
    }
}

// ── 单元测试 ──

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_normal_english_text_no_findings() {
        let content = "Hello, this is a normal English text with no suspicious characters.";
        let findings = check(content, "test.txt");
        assert!(
            findings.is_empty(),
            "Normal English text should not produce any findings"
        );
    }

    #[test]
    fn test_cyrillic_homoglyph_attack() {
        // "аdmin" 用西里尔字母 'а' (U+0430) 伪装 'a'
        // 混入足够多的西里尔字母但主要是拉丁文本
        let content = "аdmin pаssword is sаfe аnd secure";
        let findings = check(content, "test.txt");

        let homoglyph_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "HOMOGLYPH_ATTACK")
            .collect();
        assert!(
            !homoglyph_findings.is_empty(),
            "Should detect Cyrillic homoglyph attack"
        );
        assert_eq!(homoglyph_findings[0].analyzer, "homoglyph");
        assert!(matches!(
            homoglyph_findings[0].severity,
            IssueSeverity::High
        ));
    }

    #[test]
    fn test_cyrillic_only_text_no_false_positive() {
        // 纯西里尔文本（如俄语）不应误报
        let content = "Это текст на русском языке для тестирования.";
        let findings = check(content, "test.txt");

        let homoglyph_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "HOMOGLYPH_ATTACK")
            .collect();
        assert!(
            homoglyph_findings.is_empty(),
            "Pure Cyrillic text should not trigger homoglyph attack"
        );
    }

    #[test]
    fn test_zero_width_steganography() {
        // 创建包含大量零宽字符的文本
        let mut content = String::from("Normal text ");
        for _ in 0..100 {
            content.push('\u{200B}'); // ZERO WIDTH SPACE
        }
        content.push_str(" more text");

        let findings = check(&content, "test.txt");

        let zw_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UNICODE_STEGANOGRAPHY")
            .collect();
        assert!(
            !zw_findings.is_empty(),
            "Should detect zero-width character steganography"
        );
        assert!(matches!(zw_findings[0].severity, IssueSeverity::Medium));
    }

    #[test]
    fn test_zero_width_single_bom_no_false_positive() {
        // 单个 BOM 字符（正常文件开头）不应误报
        let content = "\u{FEFF}This is a file with BOM";
        let findings = check(content, "test.txt");

        let zw_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UNICODE_STEGANOGRAPHY")
            .collect();
        assert!(
            zw_findings.is_empty(),
            "Single BOM character should not trigger steganography detection"
        );
    }

    #[test]
    fn test_invisible_control_chars() {
        // 包含不可见控制字符
        let content = "Hello\x00World\x07Test\x1BEnd";
        let findings = check(content, "test.txt");

        let invisible_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UNICODE_INVISIBLE_CHARS")
            .collect();
        assert!(
            !invisible_findings.is_empty(),
            "Should detect invisible control characters"
        );
        assert!(matches!(
            invisible_findings[0].severity,
            IssueSeverity::Medium
        ));
    }

    #[test]
    fn test_normal_newlines_tabs_no_false_positive() {
        // 正常的换行和制表符不应误报
        let content = "Line 1\nLine 2\tTabbed\r\nWindows line ending";
        let findings = check(content, "test.txt");

        let invisible_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UNICODE_INVISIBLE_CHARS")
            .collect();
        assert!(
            invisible_findings.is_empty(),
            "Normal \\n, \\r, \\t should not trigger invisible character detection"
        );
    }

    #[test]
    fn test_cjk_text_no_false_positive() {
        // 中文/日文/韩文文本不应被误报为 homoglyph
        let content = "这是一个中文测试文本，包含日文假名：あいうえお";
        let findings = check(content, "test.txt");

        let homoglyph_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "HOMOGLYPH_ATTACK")
            .collect();
        assert!(
            homoglyph_findings.is_empty(),
            "CJK characters should not trigger homoglyph detection"
        );
    }

    #[test]
    fn test_mixed_latin_and_cyrillic_few_no_attack() {
        // 少量西里尔字母（低于阈值）不应触发
        let content = "This has а couple of cyrillic chars but not enough";
        let findings = check(content, "test.txt");

        let homoglyph_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "HOMOGLYPH_ATTACK")
            .collect();
        assert!(
            homoglyph_findings.is_empty(),
            "Few Cyrillic chars should not trigger homoglyph attack"
        );
    }

    #[test]
    fn test_finding_analyzer_is_homoglyph() {
        let content = "аdmin pаssword is sаfe аnd secure";
        let findings = check(content, "test.txt");

        for finding in &findings {
            assert_eq!(finding.analyzer, "homoglyph");
        }
    }

    #[test]
    fn test_finding_category_is_obfuscation() {
        let content = "аdmin pаssword is sаfe аnd secure";
        let findings = check(content, "test.txt");

        for finding in &findings {
            assert!(
                matches!(finding.category, ThreatCategory::Obfuscation),
                "All homoglyph findings should have Obfuscation category"
            );
        }
    }

    #[test]
    fn test_finding_has_stable_id() {
        let content = "аdmin pаssword is sаfe аnd secure";
        let f1 = check(content, "test.txt");
        let f2 = check(content, "test.txt");

        if let (Some(f1), Some(f2)) = (f1.first(), f2.first()) {
            assert_eq!(f1.id, f2.id, "Same inputs should produce same finding ID");
        }
    }

    #[test]
    fn test_multiple_detection_types() {
        // 包含多种问题的文本
        let mut content = String::from("аdmin pаssword is sаfe"); // 西里尔字母 (а, а, а = 3)
        for _ in 0..20 {
            content.push('\u{200B}'); // 零宽字符
        }
        content.push_str("test\x00file"); // 控制字符

        let findings = check(&content, "test.txt");

        // 应该检测到多种问题
        assert!(
            findings.iter().any(|f| f.rule_id == "HOMOGLYPH_ATTACK"),
            "Should detect homoglyph"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UNICODE_STEGANOGRAPHY"),
            "Should detect steganography"
        );
        assert!(
            findings
                .iter()
                .any(|f| f.rule_id == "UNICODE_INVISIBLE_CHARS"),
            "Should detect invisible chars"
        );
    }

    #[test]
    fn test_del_character_detected() {
        // DEL 字符 (U+007F) 应该被检测
        let content = "Hello\x7FWorld";
        let findings = check(content, "test.txt");

        let invisible_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UNICODE_INVISIBLE_CHARS")
            .collect();
        assert!(
            !invisible_findings.is_empty(),
            "DEL character should be detected"
        );
    }

    #[test]
    fn test_c1_control_chars_detected() {
        // C1 控制字符 (U+0080-U+009F) 应该被检测
        let content = "Hello\u{0080}\u{0081}\u{0082}World";
        let findings = check(content, "test.txt");

        let invisible_findings: Vec<_> = findings
            .iter()
            .filter(|f| f.rule_id == "UNICODE_INVISIBLE_CHARS")
            .collect();
        assert!(
            !invisible_findings.is_empty(),
            "C1 control characters should be detected"
        );
    }
}
