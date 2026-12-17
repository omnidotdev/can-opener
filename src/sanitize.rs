//! Secret, env file, and internal domain sanitization

use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use globset::GlobSet;
use regex::Regex;

use crate::{
    config::{Config, SanitizeConfig},
    secrets::Scanner,
    workspace::{self, StepReport, Workspace},
};

/// Binary credential containers that are always removed
const KEYSTORE_EXTS: &[&str] = &["p12", "pfx", "jks", "keystore"];

/// Lines added to `.gitignore` so env files stay local
const GITIGNORE_LINES: &[&str] = &[".env", ".env.local", ".env.*.local"];

/// Shared rewriting rules used by `sanitize` and `history`
#[derive(Debug)]
pub struct Sanitizer {
    pub scanner: Scanner,
    replacement: String,
    domains: Vec<Regex>,
    public_domain: String,
}

impl Sanitizer {
    pub fn new(config: &SanitizeConfig) -> Result<Self> {
        let domains = config
            .internal_domains
            .iter()
            .filter(|d| !d.trim().is_empty())
            .map(|d| {
                let escaped =
                    regex::escape(d.trim().trim_start_matches("*.").trim_start_matches('.'));
                Regex::new(&format!(r"(?i)\b((?:[a-z0-9-]+\.)*){escaped}\b"))
                    .with_context(|| format!("invalid internal domain: {d}"))
            })
            .collect::<Result<_>>()?;
        Ok(Self {
            scanner: Scanner::new(&config.patterns)?,
            replacement: config.replacement.clone(),
            domains,
            public_domain: config.public_domain.clone(),
        })
    }

    /// Redact secrets and internal domains, returning the new text and counts
    pub fn clean(&self, path: Option<&Path>, text: &str) -> (String, usize, usize) {
        let (mut out, secrets) = self.scanner.redact(path, text, &self.replacement);
        let mut domains = 0;
        for re in &self.domains {
            let count = re.find_iter(&out).count();
            if count > 0 {
                domains += count;
                out = re
                    .replace_all(&out, format!("${{1}}{}", self.public_domain).as_str())
                    .into_owned();
            }
        }
        (out, secrets, domains)
    }

    /// Count internal domain references without rewriting
    pub fn domain_hits(&self, text: &str) -> usize {
        self.domains
            .iter()
            .map(|re| re.find_iter(text).count())
            .sum()
    }
}

/// Paths `sanitize` never scans or rewrites
pub struct Skip {
    exclude: GlobSet,
    config_path: Option<PathBuf>,
}

impl Skip {
    pub fn new(config: &Config, config_path: Option<&Path>) -> Result<Self> {
        Ok(Self {
            exclude: workspace::glob_set(&config.sanitize.exclude_paths)?,
            config_path: config_path.map(Path::to_path_buf),
        })
    }

    pub fn skips(&self, path: &Path) -> bool {
        workspace::is_lockfile(path)
            || self.exclude.is_match(path)
            || self.config_path.as_deref() == Some(path)
    }
}

/// Whether `path` is a local env file: `.env`, `.env.local`, or `.env.<mode>.local`
///
/// Mode files such as `.env.production` are often committed on purpose (public build
/// config), so they are scanned and redacted like any other file instead of removed
pub fn is_env_file(path: &Path, extra: &GlobSet) -> bool {
    if extra.is_match(path) {
        return true;
    }
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let local = path
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("local"));
    name == ".env" || (name.starts_with(".env.") && local)
}

/// Blank out every value in an env file, keeping keys and comments
fn env_to_example(text: &str) -> String {
    let re = Regex::new(r"^(\s*(?:export\s+)?[A-Za-z_][A-Za-z0-9_.\-]*\s*=).*$").ok();
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        match re.as_ref().and_then(|re| re.captures(line)) {
            Some(caps) => out.push_str(&caps[1]),
            None => out.push_str(line),
        }
        out.push('\n');
    }
    out
}

fn example_path(env: &Path) -> PathBuf {
    let name = env
        .file_name()
        .map_or_else(String::new, |n| n.to_string_lossy().into_owned());
    env.with_file_name(format!("{name}.example"))
}

/// Whether a file holds nothing but a private key
fn is_key_file(path: &Path, text: Option<&str>, scanner: &Scanner) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    if ext.as_deref().is_some_and(|e| KEYSTORE_EXTS.contains(&e)) {
        return true;
    }
    let Some(text) = text else { return false };
    let findings = scanner.scan(text);
    findings.len() == 1
        && findings[0].rule == "private-key"
        && text[..findings[0].start].trim().is_empty()
        && text[findings[0].end..].trim().is_empty()
}

/// Remove env files and key files, redact secrets, and replace internal domains.
pub fn run(
    ws: &mut Workspace,
    config: &Config,
    config_path: Option<&Path>,
    sanitizer: &Sanitizer,
) -> Result<StepReport> {
    let mut report = StepReport::default();
    let skip = Skip::new(config, config_path)?;
    let env_globs = workspace::glob_set(&config.sanitize.env_files)?;

    let mut env_files = 0;
    let mut key_files = 0;
    let mut secrets = 0;
    let mut domains = 0;
    let mut touched = 0;

    for path in ws.files() {
        if skip.skips(&path) {
            continue;
        }
        let text = ws.read(&path);

        if is_env_file(&path, &env_globs) {
            let example = example_path(&path);
            if !ws.exists(&example)
                && let Some(text) = &text
            {
                ws.write(&example, env_to_example(text));
                report.note(format!("created {}", example.display()));
            }
            ws.delete(&path);
            env_files += 1;
            report.note(format!("removed env file {}", path.display()));
            continue;
        }

        if is_key_file(&path, text.as_deref(), &sanitizer.scanner) {
            ws.delete(&path);
            key_files += 1;
            report.note(format!("removed key file {}", path.display()));
            continue;
        }

        let Some(text) = text else { continue };
        let (cleaned, s, d) = sanitizer.clean(Some(&path), &text);
        if s + d > 0 {
            secrets += s;
            domains += d;
            touched += usize::from(s > 0);
            ws.write(path, cleaned);
        }
    }

    if env_files > 0 {
        ensure_gitignore(ws, &mut report);
    }
    if secrets > 0 {
        report.note(format!(
            "redacted {} across {}",
            crate::secrets::plural(secrets, "secret"),
            crate::secrets::plural(touched, "file")
        ));
        report.warn("rotate every redacted credential: it was exposed in the private repo");
    }
    if domains > 0 {
        report.note(format!(
            "replaced {} with {}",
            crate::secrets::plural(domains, "internal domain reference"),
            config.sanitize.public_domain
        ));
    }
    if env_files + key_files + secrets + domains == 0 {
        report.note("no secrets, env files, or internal domains found");
    }
    Ok(report)
}

fn ensure_gitignore(ws: &mut Workspace, report: &mut StepReport) {
    let path = Path::new(".gitignore");
    let current = ws.read(path).unwrap_or_default();
    let existing: Vec<&str> = current.lines().map(str::trim).collect();
    let missing: Vec<&str> = GITIGNORE_LINES
        .iter()
        .copied()
        .filter(|l| !existing.contains(l))
        .collect();
    if missing.is_empty() {
        return;
    }
    let mut updated = current.clone();
    if !updated.is_empty() && !updated.ends_with('\n') {
        updated.push('\n');
    }
    if !updated.is_empty() {
        updated.push('\n');
    }
    updated.push_str("# Local environment files\n");
    for line in missing {
        updated.push_str(line);
        updated.push('\n');
    }
    ws.write(path, updated);
    report.note("ignored env files in .gitignore");
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn env_example_keeps_keys_and_comments() {
        assert_eq!(
            env_to_example("# db\nDB_URL=postgres://x\nexport TOKEN=\"abc\"\n\n"),
            "# db\nDB_URL=\nexport TOKEN=\n\n"
        );
    }

    #[test]
    fn env_detection() {
        let none = workspace::glob_set(&[]).unwrap();
        assert!(is_env_file(Path::new(".env"), &none));
        assert!(is_env_file(Path::new("apps/web/.env.local"), &none));
        assert!(is_env_file(Path::new(".env.production.local"), &none));
        assert!(!is_env_file(Path::new(".env.production"), &none));
        assert!(!is_env_file(Path::new(".env.example"), &none));
        assert!(!is_env_file(Path::new("env.ts"), &none));
    }

    #[test]
    fn sanitizes_a_project() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(
            root.join(".env"),
            format!("API_KEY={}\n", crate::secrets::fixtures::random_value()),
        )
        .unwrap();
        fs::write(
            root.join("main.py"),
            format!(
                "KEY = \"{}\"\nURL = \"https://api.corp.acme.com/v1\"\n",
                crate::secrets::fixtures::aws_key()
            ),
        )
        .unwrap();

        let mut config = Config::default();
        config.sanitize.internal_domains = vec!["corp.acme.com".into()];
        let sanitizer = Sanitizer::new(&config.sanitize).unwrap();
        let mut ws = Workspace::open(root).unwrap();
        run(&mut ws, &config, None, &sanitizer).unwrap();

        assert!(!ws.exists(Path::new(".env")));
        assert_eq!(ws.read(Path::new(".env.example")).unwrap(), "API_KEY=\n");
        assert_eq!(
            ws.read(Path::new("main.py")).unwrap(),
            "KEY = \"REDACTED\"\nURL = \"https://api.example.com/v1\"\n"
        );
        assert!(
            ws.read(Path::new(".gitignore"))
                .unwrap()
                .contains(".env.*.local")
        );
    }
}
