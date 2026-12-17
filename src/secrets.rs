//! Secret detection rules

use std::{
    collections::hash_map::DefaultHasher,
    hash::{Hash, Hasher},
    path::Path,
};

use anyhow::{Context, Result};
use regex::Regex;
use serde::Serialize;

/// Lines containing this marker are never reported
pub const IGNORE_MARKER: &str = "can-opener:ignore";

/// How a rule decides whether a match is a real secret
#[derive(Debug, Clone, Copy, PartialEq)]
enum Validation {
    /// The pattern is specific enough on its own
    None,
    /// Reject placeholders and low-entropy values
    Generic { min_entropy: f64 },
    /// Reject local development defaults like `postgres:postgres@localhost`
    CredentialUrl,
    /// Specific shape, but commonly faked in tests
    Heuristic,
    /// Require real key material between the armor lines
    PrivateKey,
}

#[derive(Debug)]
struct Rule {
    id: String,
    regex: Regex,
    validation: Validation,
}

/// A detected secret within a text
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Finding {
    pub rule: String,
    /// 1-based line number
    pub line: usize,
    /// Byte range of the secret in the text
    #[serde(skip)]
    pub start: usize,
    #[serde(skip)]
    pub end: usize,
    /// Masked preview, safe to print
    pub preview: String,
    /// Hash of the secret, for deduplication
    #[serde(skip)]
    pub fingerprint: u64,
}

/// Compiled secret rule set
#[derive(Debug)]
pub struct Scanner {
    rules: Vec<Rule>,
}

/// Built-in rules: id, pattern (group 1 is the secret when present), validation
const BUILTIN: &[(&str, &str, Validation)] = &[
    (
        "private-key",
        r"-----BEGIN[A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----[\s\S]{0,8000}?-----END[A-Z ]{0,20}PRIVATE KEY(?: BLOCK)?-----",
        Validation::PrivateKey,
    ),
    (
        "aws-access-key-id",
        r"\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b",
        Validation::None,
    ),
    (
        "aws-secret-access-key",
        r#"(?i)aws_?secret_?access_?key["']?\s*[:=]\s*["']?([A-Za-z0-9/+=]{40})\b"#,
        Validation::None,
    ),
    (
        "github-token",
        r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255})\b",
        Validation::None,
    ),
    (
        "github-fine-grained-token",
        r"\b(github_pat_[A-Za-z0-9_]{82})\b",
        Validation::None,
    ),
    (
        "gitlab-token",
        r"\b(glpat-[A-Za-z0-9_\-]{20,})\b",
        Validation::None,
    ),
    (
        "slack-token",
        r"\b(xox[abprs]-[A-Za-z0-9-]{10,})\b",
        Validation::None,
    ),
    (
        "slack-webhook",
        r"(https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+)",
        Validation::None,
    ),
    (
        "discord-webhook",
        r"(https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+)",
        Validation::None,
    ),
    (
        "stripe-key",
        r"\b((?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,})\b",
        Validation::None,
    ),
    (
        "google-api-key",
        r"\b(AIza[0-9A-Za-z_\-]{35})\b",
        Validation::None,
    ),
    (
        "llm-api-key",
        r"\b(sk-(?:ant-(?:api|admin)\d{2}-[A-Za-z0-9_\-]{80,}|proj-[A-Za-z0-9_\-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))",
        Validation::None,
    ),
    ("npm-token", r"\b(npm_[A-Za-z0-9]{36})\b", Validation::None),
    (
        "pypi-token",
        r"\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_\-]{50,})",
        Validation::None,
    ),
    (
        "sendgrid-key",
        r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})\b",
        Validation::None,
    ),
    ("twilio-key", r"\b(SK[0-9a-f]{32})\b", Validation::None),
    (
        "telegram-bot-token",
        r"\b(\d{8,10}:AA[0-9A-Za-z_\-]{33})\b",
        Validation::None,
    ),
    (
        "jwt",
        r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,})",
        Validation::Heuristic,
    ),
    (
        "credential-url",
        r#"\b[a-zA-Z][a-zA-Z0-9+.\-]{1,20}://[^\s/:@'"`]{1,128}:([^\s/@'"`]{3,128})@[^\s'"`/]+"#,
        Validation::CredentialUrl,
    ),
    (
        "generic-secret",
        r#"(?i)[\w.\-]*(?:api[_\-]?key|apikey|secret|token|passw(?:or)?d|pwd|auth[_\-]?key|access[_\-]?key|private[_\-]?key|client[_\-]?secret)[\w.\-]*["']?\s*(?::=|=>|[:=])\s*["'`]([^"'`\s]{8,256})["'`]"#,
        Validation::Generic { min_entropy: 3.0 },
    ),
    (
        "generic-secret",
        r"(?m)^\s*(?:export\s+)?[A-Za-z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD)[A-Za-z0-9_]*\s*=\s*([^\s#'`]{8,256})\s*$",
        Validation::Generic { min_entropy: 3.0 },
    ),
];

impl Scanner {
    /// Compile the built-in rules plus user-supplied patterns.
    pub fn new(extra: &[String]) -> Result<Self> {
        let mut rules = Vec::with_capacity(BUILTIN.len() + extra.len());
        for (id, pattern, validation) in BUILTIN {
            rules.push(Rule {
                id: (*id).to_string(),
                regex: Regex::new(pattern).with_context(|| format!("bad builtin rule {id}"))?,
                validation: *validation,
            });
        }
        for (i, pattern) in extra.iter().enumerate() {
            rules.push(Rule {
                id: format!("custom-{}", i + 1),
                regex: Regex::new(pattern)
                    .with_context(|| format!("invalid sanitize pattern: {pattern}"))?,
                validation: Validation::None,
            });
        }
        Ok(Self { rules })
    }

    /// Find every secret in `text`, non-overlapping, in order.
    pub fn scan(&self, text: &str) -> Vec<Finding> {
        self.scan_path(None, text)
    }

    /// Like [`Scanner::scan`], but heuristic rules are skipped in test and fixture files.
    pub fn scan_path(&self, path: Option<&Path>, text: &str) -> Vec<Finding> {
        let mut found: Vec<Finding> = Vec::new();
        let in_tests = path.is_some_and(is_test_path);

        for rule in &self.rules {
            if in_tests
                && rule.validation != Validation::None
                && rule.validation != Validation::PrivateKey
            {
                continue;
            }
            for caps in rule.regex.captures_iter(text) {
                let Some(m) = caps.get(1).or_else(|| caps.get(0)) else {
                    continue;
                };
                let secret = m.as_str();
                let full = caps.get(0).map_or(secret, |c| c.as_str());
                if !validate(rule.validation, secret, full) {
                    continue;
                }
                if line_of(text, m.start()).contains(IGNORE_MARKER) {
                    continue;
                }
                found.push(Finding {
                    rule: rule.id.clone(),
                    line: text[..m.start()].matches('\n').count() + 1,
                    start: m.start(),
                    end: m.end(),
                    preview: mask(secret),
                    fingerprint: {
                        let mut hasher = DefaultHasher::new();
                        secret.hash(&mut hasher);
                        hasher.finish()
                    },
                });
            }
        }

        // keep the earliest, then longest, match for overlapping ranges
        found.sort_by(|a, b| a.start.cmp(&b.start).then(b.end.cmp(&a.end)));
        let mut kept: Vec<Finding> = Vec::with_capacity(found.len());
        for finding in found {
            if kept.last().is_some_and(|last| finding.start < last.end) {
                continue;
            }
            kept.push(finding);
        }
        kept
    }

    /// Replace every detected secret with `replacement`, returning the new text and count.
    pub fn redact(&self, path: Option<&Path>, text: &str, replacement: &str) -> (String, usize) {
        let findings = self.scan_path(path, text);
        if findings.is_empty() {
            return (text.to_string(), 0);
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for finding in &findings {
            out.push_str(&text[cursor..finding.start]);
            out.push_str(replacement);
            cursor = finding.end;
        }
        out.push_str(&text[cursor..]);
        (out, findings.len())
    }
}

impl Scanner {
    /// Replace every detected secret with its masked preview, for safe display
    pub fn mask_text(&self, text: &str) -> String {
        let findings = self.scan(text);
        if findings.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for finding in &findings {
            out.push_str(&text[cursor..finding.start]);
            out.push_str(&finding.preview);
            cursor = finding.end;
        }
        out.push_str(&text[cursor..]);
        out
    }
}

/// `1 secret`, `2 secrets`
pub fn plural(count: usize, noun: &str) -> String {
    if count == 1 {
        format!("{count} {noun}")
    } else {
        format!("{count} {noun}s")
    }
}

fn line_of(text: &str, offset: usize) -> &str {
    let start = text[..offset].rfind('\n').map_or(0, |i| i + 1);
    let end = text[offset..].find('\n').map_or(text.len(), |i| offset + i);
    &text[start..end]
}

/// Test suites and fixtures, where heuristic matches are almost always fake values
pub fn is_test_path(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let in_test_dir = path.components().any(|c| {
        matches!(
            c.as_os_str().to_str(),
            Some(
                "test"
                    | "tests"
                    | "__tests__"
                    | "spec"
                    | "specs"
                    | "fixtures"
                    | "__fixtures__"
                    | "testdata"
                    | "__mocks__"
                    | "e2e"
            )
        )
    });
    in_test_dir
        || name.contains(".test.")
        || name.contains(".spec.")
        || name.contains("_test.")
        || name.starts_with("test_")
}

/// Passwords that only ever guard local development databases
const DEV_PASSWORDS: &[&str] = &[
    "postgres", "password", "pass", "root", "admin", "secret", "test", "dev", "local", "guest",
    "mysql", "redis", "mongo", "user", "example", "changeme",
];

fn is_dev_credential(secret: &str, full: &str) -> bool {
    let lower = secret.to_ascii_lowercase();
    if DEV_PASSWORDS.contains(&lower.as_str()) {
        return true;
    }
    // user equals password, e.g. app:app@db
    let user = full
        .split_once("://")
        .and_then(|(_, rest)| rest.split_once(':'))
        .map(|(u, _)| u);
    if user.is_some_and(|u| u.eq_ignore_ascii_case(secret)) {
        return true;
    }
    let host = full
        .rsplit_once('@')
        .map_or("", |(_, h)| h)
        .to_ascii_lowercase();
    [
        "localhost",
        "127.0.0.1",
        "0.0.0.0",
        "[::1]",
        "host.docker.internal",
    ]
    .iter()
    .any(|local| host.starts_with(local))
}

fn validate(validation: Validation, secret: &str, full: &str) -> bool {
    match validation {
        Validation::None | Validation::Heuristic => true,
        Validation::CredentialUrl => {
            !is_placeholder(secret) && !is_dev_credential(secret, full) && secret.len() >= 3
        }
        Validation::Generic { min_entropy } => {
            !is_placeholder(secret)
                && looks_random(secret)
                && shannon_entropy(secret) >= min_entropy
        }
        Validation::PrivateKey => {
            let body: usize = secret
                .lines()
                .filter(|l| !l.starts_with("-----") && !l.contains(':'))
                .map(|l| {
                    l.chars()
                        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '='))
                        .count()
                })
                .sum();
            body >= 64
        }
    }
}

/// Mixed letters and digits with no regex or template syntax, like real key material
fn looks_random(value: &str) -> bool {
    value.chars().any(|c| c.is_ascii_digit())
        && value.chars().any(|c| c.is_ascii_alphabetic())
        && !value.chars().any(|c| {
            matches!(
                c,
                '[' | ']' | '(' | ')' | '{' | '}' | '\\' | '^' | '|' | '*'
            )
        })
}

/// Values that are obviously not real secrets
fn is_placeholder(value: &str) -> bool {
    const HINTS: &[&str] = &[
        "example",
        "placeholder",
        "changeme",
        "change_me",
        "change-me",
        "your",
        "xxxx",
        "****",
        "redacted",
        "dummy",
        "sample",
        "fake",
        "secret_here",
        "test",
        "mock",
        "insert",
        "<",
        "${",
        "{{",
        "%s",
        "process.env",
        "os.environ",
        "env(",
        "getenv",
    ];
    let lower = value.to_ascii_lowercase();
    if HINTS.iter().any(|h| lower.contains(h)) {
        return true;
    }
    let first = value.chars().next();
    value.chars().all(|c| Some(c) == first)
}

#[allow(clippy::cast_precision_loss)]
fn shannon_entropy(value: &str) -> f64 {
    let mut counts = [0usize; 256];
    let bytes = value.as_bytes();
    for b in bytes {
        counts[usize::from(*b)] += 1;
    }
    let len = bytes.len() as f64;
    counts
        .iter()
        .filter(|c| **c > 0)
        .map(|c| {
            let p = *c as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// Mask a secret for display: first four characters plus its length
pub fn mask(secret: &str) -> String {
    let head: String = secret.chars().take(4).collect();
    format!("{head}…({} chars)", secret.chars().count())
}

/// Fake credentials for tests, assembled at runtime so no whole key sits in the source
#[cfg(test)]
pub mod fixtures {
    pub fn aws_key() -> String {
        ["AKIA", "IOSFODNN7EXAMPLE"].concat()
    }

    pub fn github_token() -> String {
        ["ghp", "_abcdefghijklmnopqrstuvwxyz0123456789"].concat()
    }

    pub fn random_value() -> String {
        ["Zq8v2Lr9", "Wm4Kp7Xt1Bn6"].concat()
    }

    pub fn password() -> String {
        ["Hk29", "xLq81"].concat()
    }

    /// PEM armor around `body`, e.g. `kind = "RSA "`
    pub fn armor(kind: &str, body: &str) -> String {
        let label = format!("{kind}{} KEY", "PRIVATE");
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }
}

#[cfg(test)]
mod tests {
    use super::{fixtures::*, *};

    fn rules(text: &str) -> Vec<String> {
        Scanner::new(&[])
            .unwrap()
            .scan(text)
            .into_iter()
            .map(|f| f.rule)
            .collect()
    }

    #[test]
    fn detects_provider_tokens() {
        assert_eq!(
            rules(&format!("key = {}", aws_key())),
            vec!["aws-access-key-id"]
        );
        assert_eq!(
            rules(&format!("token: {}", github_token())),
            vec!["github-token"]
        );
        assert_eq!(
            rules(&format!("STRIPE = \"sk_live_{}\"", "a1B2c3D4e5F6g7H8i9J0")),
            vec!["stripe-key"]
        );
    }

    #[test]
    fn detects_generic_assignments_and_skips_placeholders() {
        assert_eq!(
            rules(&format!(r#"const apiKey = "{}";"#, random_value())),
            vec!["generic-secret"]
        );
        assert_eq!(rules(r#"const apiKey = "your-api-key-here";"#).len(), 0);
        assert_eq!(rules(r#"password = "${DB_PASSWORD}""#).len(), 0);
        assert_eq!(rules("DB_PASSWORD=aaaaaaaaaaaa").len(), 0);
        assert_eq!(rules(r#"const HEADER_KEY = "x-service-api-key";"#).len(), 0);
        assert_eq!(rules(r#"const TOKEN = "[A-Za-z0-9!#$&^_.+-]+";"#).len(), 0);
        assert_eq!(
            rules(&format!("DB_PASSWORD={}\n", random_value())),
            vec!["generic-secret"]
        );
    }

    #[test]
    fn detects_credential_urls() {
        let found = Scanner::new(&[]).unwrap().scan(&format!(
            "DATABASE_URL=postgres://app:{}@db.internal:5432/app",
            password()
        ));
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "credential-url");
        assert_eq!(
            rules("postgres://postgres:postgres@localhost:5432/app").len(),
            0
        );
        assert_eq!(
            rules(&format!("postgres://app:{}@localhost:5432/app", password())).len(),
            0
        );
        assert_eq!(rules("redis://default:default@cache:6379").len(), 0);
    }

    #[test]
    fn private_key_needs_material() {
        assert_eq!(rules(&armor("", "...")).len(), 0);
        let body = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7".repeat(3);
        assert_eq!(rules(&armor("RSA ", &body)), vec!["private-key"]);
    }

    #[test]
    fn heuristics_are_skipped_in_tests() {
        let scanner = Scanner::new(&[]).unwrap();
        let text = format!(
            r#"const apiKey = "{}"; const id = "{}";"#,
            random_value(),
            aws_key()
        );
        let found = scanner.scan_path(Some(Path::new("src/__tests__/a.test.ts")), &text);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].rule, "aws-access-key-id");
        assert_eq!(
            scanner.scan_path(Some(Path::new("src/a.ts")), &text).len(),
            2
        );
    }

    #[test]
    fn masks_secrets_for_display() {
        let scanner = Scanner::new(&[]).unwrap();
        let masked = scanner.mask_text(&format!("-KEY={}\n", aws_key()));
        assert_eq!(masked, "-KEY=AKIA…(20 chars)\n");
    }

    #[test]
    fn ignore_marker_suppresses() {
        assert_eq!(
            rules(&format!("{} // can-opener:ignore", aws_key())).len(),
            0
        );
    }

    #[test]
    fn redacts_and_reports_lines() {
        let scanner = Scanner::new(&["ACME_[A-Z0-9]{8}".into()]).unwrap();
        let text = "a\nid = ACME_ABCD1234\n";
        let found = scanner.scan(text);
        assert_eq!(found[0].line, 2);
        let (out, n) = scanner.redact(None, text, "REDACTED");
        assert_eq!(n, 1);
        assert_eq!(out, "a\nid = REDACTED\n");
    }
}
