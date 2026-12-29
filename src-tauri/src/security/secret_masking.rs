use lazy_regex::{lazy_regex, Lazy};
use regex::{Regex, RegexSet};
use std::sync::LazyLock;

const AWS_KEY_PAT: &str = r"(AKIA|ASIA)[A-Z0-9]{16}";
const GITHUB_TOKEN_PAT: &str = r"(gh[opusr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{36,})";
const PRIVATE_KEY_PAT: &str = r"-----BEGIN\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE KEY-----[\s\S]*?-----END\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE KEY-----";
const JWT_PAT: &str = r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}";
const DB_CONN_PAT: &str = r#"(mongodb|mysql|postgresql|postgres)://[^\s"'\\]{10,}"#;
const GENERIC_TOKEN_PAT: &str = r#"(?:secret|token|key)\s*[=:]\s*["']([a-zA-Z0-9_-]{16,})["']"#;
const STRIPE_LIVE_KEY_PAT: &str = r"sk_live_[a-zA-Z0-9]{24,}";
const STRIPE_TEST_KEY_PAT: &str = r"pk_test_[a-zA-Z0-9]{24,}";
const OPENAI_KEY_PAT: &str = r"sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}";

static SECRET_PREFILTER: LazyLock<RegexSet> = LazyLock::new(|| {
    RegexSet::new([
        AWS_KEY_PAT,
        GITHUB_TOKEN_PAT,
        PRIVATE_KEY_PAT,
        JWT_PAT,
        DB_CONN_PAT,
        GENERIC_TOKEN_PAT,
        STRIPE_LIVE_KEY_PAT,
        STRIPE_TEST_KEY_PAT,
        OPENAI_KEY_PAT,
    ])
    .expect("valid secret masking regex set")
});

static AWS_KEY_RE: Lazy<Regex> = lazy_regex!(r"(AKIA|ASIA)[A-Z0-9]{16}");
static GITHUB_TOKEN_RE: Lazy<Regex> =
    lazy_regex!(r"(gh[opusr]_[a-zA-Z0-9]{36}|github_pat_[a-zA-Z0-9_]{36,})");
static PRIVATE_KEY_RE: Lazy<Regex> = lazy_regex!(
    r"-----BEGIN\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE KEY-----[\s\S]*?-----END\s+(?:RSA|OPENSSH|EC|DSA)?\s*PRIVATE KEY-----"
);
static JWT_RE: Lazy<Regex> =
    lazy_regex!(r"eyJ[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}\.[a-zA-Z0-9_-]{10,}");
static DB_CONN_RE: Lazy<Regex> =
    lazy_regex!(r#"(mongodb|mysql|postgresql|postgres)://[^\s"'\\]{10,}"#);
static GENERIC_TOKEN_RE: Lazy<Regex> =
    lazy_regex!(r#"(?:secret|token|key)\s*[=:]\s*["']([a-zA-Z0-9_-]{16,})["']"#);
static STRIPE_LIVE_KEY_RE: Lazy<Regex> = lazy_regex!(r"sk_live_[a-zA-Z0-9]{24,}");
static STRIPE_TEST_KEY_RE: Lazy<Regex> = lazy_regex!(r"pk_test_[a-zA-Z0-9]{24,}");
static OPENAI_KEY_RE: Lazy<Regex> = lazy_regex!(r"sk-[a-zA-Z0-9]{20,}T3BlbkFJ[a-zA-Z0-9]{20,}");

/// 保留前 `prefix_len` 与后 `suffix_len` 字节，中间用 `*` 填充。
fn mask_keep_ends(s: &str, prefix_len: usize, suffix_len: usize) -> String {
    if s.len() < prefix_len + suffix_len {
        return "[REDACTED]".to_string();
    }
    let masked_len = s.len() - prefix_len - suffix_len;
    format!(
        "{}{}{}",
        &s[..prefix_len],
        "*".repeat(masked_len),
        &s[s.len() - suffix_len..]
    )
}

/// 保留前 `prefix_len` 字节，其余替换为 `[REDACTED]`。
fn mask_prefix_redacted(s: &str, prefix_len: usize) -> String {
    if s.len() < prefix_len {
        return "[REDACTED]".to_string();
    }
    format!("{}[REDACTED]", &s[..prefix_len])
}

/// 对代码片段中的 secret 进行脱敏处理（SIMD RegexSet 预筛，仅对命中的模式执行替换）。
pub fn mask_secrets(snippet: &str) -> String {
    let matches = SECRET_PREFILTER.matches(snippet);
    if !matches.matched_any() {
        return snippet.to_string();
    }

    let mut result = snippet.to_string();
    if matches.matched(0) {
        result = AWS_KEY_RE
            .replace_all(&result, |caps: &regex::Captures| {
                mask_keep_ends(&caps[0], 4, 4)
            })
            .into_owned();
    }
    if matches.matched(1) {
        result = GITHUB_TOKEN_RE
            .replace_all(&result, |caps: &regex::Captures| {
                mask_keep_ends(&caps[0], 8, 4)
            })
            .into_owned();
    }
    if matches.matched(2) {
        result = PRIVATE_KEY_RE
            .replace_all(&result, "[REDACTED]")
            .into_owned();
    }
    if matches.matched(3) {
        result = JWT_RE
            .replace_all(&result, |caps: &regex::Captures| {
                mask_prefix_redacted(&caps[0], 10)
            })
            .into_owned();
    }
    if matches.matched(4) {
        result = DB_CONN_RE
            .replace_all(&result, |caps: &regex::Captures| {
                format!("{}://[REDACTED]", &caps[1])
            })
            .into_owned();
    }
    if matches.matched(5) {
        result = GENERIC_TOKEN_RE
            .replace_all(&result, |caps: &regex::Captures| {
                let full = caps.get(0).unwrap().as_str();
                let secret_val = &caps[1];
                let prefix = &secret_val[..4];
                let masked = "*".repeat(secret_val.len() - 4);
                let secret_start = caps.get(1).unwrap().start() - caps.get(0).unwrap().start();
                let secret_end = secret_start + secret_val.len();
                format!(
                    "{}{}{}{}",
                    &full[..secret_start],
                    prefix,
                    masked,
                    &full[secret_end..]
                )
            })
            .into_owned();
    }
    if matches.matched(6) {
        result = STRIPE_LIVE_KEY_RE
            .replace_all(&result, |caps: &regex::Captures| {
                mask_keep_ends(&caps[0], 8, 4)
            })
            .into_owned();
    }
    if matches.matched(7) {
        result = STRIPE_TEST_KEY_RE
            .replace_all(&result, |caps: &regex::Captures| {
                mask_keep_ends(&caps[0], 8, 4)
            })
            .into_owned();
    }
    if matches.matched(8) {
        result = OPENAI_KEY_RE
            .replace_all(&result, |caps: &regex::Captures| {
                mask_prefix_redacted(&caps[0], 8)
            })
            .into_owned();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_mask_aws_key() {
        let input = "AKIAIOSFODNN7EXAMPLE";
        let masked = mask_secrets(input);
        assert!(!masked.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(masked.starts_with("AKIA"));
        assert!(masked.ends_with("MPLE"));
        assert!(masked.contains("*"));
    }

    #[test]
    fn test_mask_github_token() {
        let input = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij";
        let masked = mask_secrets(input);
        assert!(!masked.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghij"));
        assert!(masked.starts_with("ghp_ABCD"));
        assert!(masked.ends_with("hij"));
        assert!(masked.contains("*"));
    }

    #[test]
    fn test_mask_private_key() {
        let input =
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA...\n-----END RSA PRIVATE KEY-----";
        let masked = mask_secrets(input);
        assert!(!masked.contains("BEGIN RSA PRIVATE KEY"));
        assert!(!masked.contains("MIIEpAIBAAKCAQEA"));
        assert!(masked.contains("[REDACTED]"));
    }

    #[test]
    fn test_mask_jwt() {
        let input = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let masked = mask_secrets(input);
        assert!(!masked.contains("eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"));
        assert!(masked.starts_with("eyJhbGciOi"));
        assert!(masked.contains("[REDACTED]"));
    }

    #[test]
    fn test_mask_db_connection_string() {
        let input = "mongodb://user:pass@host:27017/mydb";
        let masked = mask_secrets(input);
        assert!(!masked.contains("user:pass@host"));
        assert!(masked.contains("mongodb://[REDACTED]"));
    }

    #[test]
    fn test_mask_db_postgresql() {
        let input = "postgresql://admin:secret123@db.example.com:5432/app";
        let masked = mask_secrets(input);
        assert!(masked.contains("postgresql://[REDACTED]"));
        assert!(!masked.contains("admin:secret123"));
    }

    #[test]
    fn test_no_masking_on_normal_text() {
        let input = "fn main() { println!(\"hello world\"); }";
        let masked = mask_secrets(input);
        assert_eq!(masked, input);
    }

    #[test]
    fn test_mask_stripe_live_key() {
        let input = concat!("sk_live_", "abc123def456ghi789jkl012mno345");
        let masked = mask_secrets(input);
        // Stripe key should be masked
        assert!(masked.contains("*"), "Should contain masked characters");
        assert!(masked.starts_with("sk_live_"), "Should preserve prefix");
    }

    #[test]
    fn test_mask_stripe_test_key() {
        let input = concat!("pk_test_", "abc123def456ghi789jkl012mno345");
        let masked = mask_secrets(input);
        // Stripe key should be masked
        assert!(masked.contains("*"), "Should contain masked characters");
        assert!(masked.starts_with("pk_test_"), "Should preserve prefix");
    }

    #[test]
    fn test_mask_openai_key() {
        // OpenAI key format: sk-{20+}T3BlbkFJ{20+}
        let input = concat!(
            "sk-",
            "abcdefghijklmnopqrst",
            "T3BlbkFJ",
            "abcdefghijklmnopqrst"
        );
        let masked = mask_secrets(input);
        // OpenAI key should be masked
        assert!(
            masked.contains("[REDACTED]"),
            "Should contain [REDACTED], got: {}",
            masked
        );
        assert!(
            masked.starts_with("sk-abcde"),
            "Should preserve prefix, got: {}",
            masked
        );
    }
}
