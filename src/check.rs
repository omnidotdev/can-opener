//! Readiness scan and score

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::Serialize;

use crate::{
    community::{self, CONTACT_PLACEHOLDER},
    config::Config,
    git, history, license, readme, redact,
    sanitize::{self, Sanitizer, Skip},
    secrets::Finding,
    workspace::{self, Workspace},
};

/// One scored category
#[derive(Debug, Serialize)]
pub struct Item {
    pub id: &'static str,
    pub label: &'static str,
    pub earned: f64,
    pub max: f64,
    pub summary: String,
    /// Command that fixes this category
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fix: Option<&'static str>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<String>,
}

impl Item {
    pub fn passed(&self) -> bool {
        self.earned >= self.max
    }
}

/// A secret found in the working tree
#[derive(Debug, Serialize)]
pub struct TreeHit {
    pub path: PathBuf,
    #[serde(flatten)]
    pub finding: Finding,
}

/// Full readiness report
#[derive(Debug, Serialize)]
pub struct Report {
    pub project: String,
    pub score: u8,
    pub min_score: u8,
    pub passed: bool,
    pub items: Vec<Item>,
    pub secrets: Vec<TreeHit>,
    pub history_secrets: Vec<history::HistoryHit>,
}

/// Options for `check`
#[derive(Debug, Default)]
pub struct Options {
    pub no_history: bool,
    pub min_score: Option<u8>,
}

const fn all_or_nothing(ok: bool, max: f64) -> f64 {
    if ok { max } else { 0.0 }
}

/// Scan the project and score its readiness.
#[allow(clippy::too_many_lines)]
pub fn run(
    ws: &Workspace,
    config: &Config,
    config_path: Option<&Path>,
    project_name: &str,
    opts: &Options,
) -> Result<Report> {
    let sanitizer = Sanitizer::new(&config.sanitize)?;
    let skip = Skip::new(config, config_path)?;
    let env_globs = workspace::glob_set(&config.sanitize.env_files)?;
    let mut items = Vec::new();

    // secrets in the working tree
    let mut secrets = Vec::new();
    let mut domain_hits = Vec::new();
    for path in ws.files() {
        if skip.skips(&path) {
            continue;
        }
        let Some(text) = ws.read(&path) else { continue };
        for finding in sanitizer.scanner.scan_path(Some(&path), &text) {
            secrets.push(TreeHit {
                path: path.clone(),
                finding,
            });
        }
        let hits = sanitizer.domain_hits(&text);
        if hits > 0 {
            domain_hits.push(format!("{} ({hits})", path.display()));
        }
    }
    items.push(Item {
        id: "secrets",
        label: "No secrets in files",
        earned: all_or_nothing(secrets.is_empty(), 30.0),
        max: 30.0,
        summary: if secrets.is_empty() {
            "none found".into()
        } else {
            format!("{} found", secrets.len())
        },
        fix: Some("can-opener sanitize"),
        details: secrets
            .iter()
            .map(|h| {
                format!(
                    "{}:{}  {}  {}",
                    h.path.display(),
                    h.finding.line,
                    h.finding.rule,
                    h.finding.preview
                )
            })
            .collect(),
    });

    // secrets in history
    let is_repo = git::is_repo(ws.root());
    let mut history_secrets = Vec::new();
    if is_repo && config.check.history && !opts.no_history {
        history_secrets = history::scan(ws.root(), &sanitizer, &skip)?;
        items.push(Item {
            id: "history",
            label: "No secrets in past commits",
            earned: all_or_nothing(history_secrets.is_empty(), 15.0),
            max: 15.0,
            summary: if history_secrets.is_empty() {
                "none found".into()
            } else {
                format!("{} found", history_secrets.len())
            },
            fix: Some("can-opener history"),
            details: history_secrets
                .iter()
                .map(|h| {
                    format!(
                        "{}:{}  {}  {}",
                        h.path.display(),
                        h.finding.line,
                        h.finding.rule,
                        h.finding.preview
                    )
                })
                .collect(),
        });
    }

    // env files
    let candidates: Vec<PathBuf> = if is_repo {
        git::tracked_files(ws.root())?
    } else {
        ws.files()
    };
    let env_files: Vec<String> = candidates
        .iter()
        .filter(|p| sanitize::is_env_file(p, &env_globs))
        .map(|p| p.display().to_string())
        .collect();
    items.push(Item {
        id: "env_files",
        label: "No env files committed",
        earned: all_or_nothing(env_files.is_empty(), 10.0),
        max: 10.0,
        summary: if env_files.is_empty() {
            "none".into()
        } else {
            format!("{} committed", env_files.len())
        },
        fix: Some("can-opener sanitize"),
        details: env_files,
    });

    // license file
    let detected = license::license_files(ws).into_iter().find_map(|p| {
        ws.read(&p)
            .as_deref()
            .and_then(license::detect)
            .map(|id| (p, id))
    });
    items.push(Item {
        id: "license",
        label: "License file",
        earned: all_or_nothing(detected.is_some(), 10.0),
        max: 10.0,
        summary: detected.as_ref().map_or_else(
            || "missing".into(),
            |(p, id)| format!("{id} ({})", p.display()),
        ),
        fix: Some("can-opener license"),
        details: Vec::new(),
    });

    // license headers
    if config.license.headers {
        let exclude = workspace::glob_set(&config.license.header_exclude)?;
        let mut eligible = 0usize;
        let mut covered = 0usize;
        let mut missing = Vec::new();
        for path in ws.files() {
            if exclude.is_match(&path) || license::is_vendored(&path) || !is_source(&path) {
                continue;
            }
            let Some(text) = ws.read(&path) else { continue };
            if text.trim().is_empty() || text.contains("@generated") || text.contains("DO NOT EDIT")
            {
                continue;
            }
            eligible += 1;
            let head: String = text.lines().take(30).collect::<Vec<_>>().join("\n");
            if head.contains("SPDX-License-Identifier") {
                covered += 1;
            } else {
                missing.push(path.display().to_string());
            }
        }
        #[allow(clippy::cast_precision_loss)]
        let ratio = if eligible == 0 {
            1.0
        } else {
            covered as f64 / eligible as f64
        };
        missing.truncate(20);
        items.push(Item {
            id: "headers",
            label: "SPDX headers",
            earned: 5.0 * ratio,
            max: 5.0,
            summary: format!("{covered}/{eligible} source files"),
            fix: Some("can-opener license"),
            details: missing,
        });
    }

    // community files (only the ones enabled in config)
    let wanted: Vec<&str> = [
        ("CONTRIBUTING", config.community.contributing),
        ("CODE_OF_CONDUCT", config.community.code_of_conduct),
        ("SECURITY", config.community.security),
    ]
    .into_iter()
    .filter_map(|(name, on)| on.then_some(name))
    .collect();
    if !wanted.is_empty() {
        let mut ready = 0u32;
        let mut details = Vec::new();
        for name in &wanted {
            let placeholder = ws
                .read(Path::new(&format!("{name}.md")))
                .is_some_and(|t| t.contains(CONTACT_PLACEHOLDER));
            if !community::has(ws, name) {
                details.push(format!("{name}.md missing"));
            } else if placeholder {
                details.push(format!("{name}.md still has a contact placeholder"));
            } else {
                ready += 1;
            }
        }
        let total = u32::try_from(wanted.len()).unwrap_or(3);
        items.push(Item {
            id: "community",
            label: "Community files",
            earned: 10.0 * f64::from(ready) / f64::from(total),
            max: 10.0,
            summary: format!("{ready}/{total} ready"),
            fix: Some("can-opener community"),
            details,
        });
    }

    // readme
    let readme_ok = readme::find(ws)
        .and_then(|p| ws.read(&p))
        .is_some_and(|t| t.lines().filter(|l| !l.trim().is_empty()).count() >= 5);
    items.push(Item {
        id: "readme",
        label: "README",
        earned: all_or_nothing(readme_ok, 5.0),
        max: 5.0,
        summary: if readme_ok {
            "present".into()
        } else {
            "missing or empty".into()
        },
        fix: Some("can-opener readme"),
        details: Vec::new(),
    });

    // ci
    let ci_ok = ws.files().iter().any(|p| {
        p.starts_with(".github/workflows")
            || p == Path::new(".gitlab-ci.yml")
            || p.starts_with(".circleci")
            || p.starts_with(".woodpecker")
            || p.starts_with(".forgejo/workflows")
    });
    items.push(Item {
        id: "ci",
        label: "CI workflows",
        earned: all_or_nothing(ci_ok, 5.0),
        max: 5.0,
        summary: if ci_ok {
            "present".into()
        } else {
            "missing".into()
        },
        fix: Some("can-opener ci"),
        details: Vec::new(),
    });

    // proprietary markers
    let mut markers = redact::remaining(ws, config, config_path)?;
    items.push(Item {
        id: "proprietary",
        label: "No proprietary code",
        earned: all_or_nothing(markers.is_empty(), 5.0),
        max: 5.0,
        summary: if markers.is_empty() {
            "none marked".into()
        } else {
            format!("{} marked", markers.len())
        },
        fix: Some("can-opener redact"),
        details: {
            markers.truncate(20);
            markers
        },
    });

    // internal references
    if !config.sanitize.internal_domains.is_empty() {
        items.push(Item {
            id: "internal",
            label: "No internal domains",
            earned: all_or_nothing(domain_hits.is_empty(), 5.0),
            max: 5.0,
            summary: if domain_hits.is_empty() {
                "none found".into()
            } else {
                format!("{} files", domain_hits.len())
            },
            fix: Some("can-opener sanitize"),
            details: domain_hits,
        });
    }

    let earned: f64 = items.iter().map(|i| i.earned).sum();
    let max: f64 = items.iter().map(|i| i.max).sum();
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let score = ((earned / max) * 100.0).round().clamp(0.0, 100.0) as u8;
    let min_score = opts.min_score.unwrap_or(config.check.min_score);

    Ok(Report {
        project: project_name.to_string(),
        score,
        min_score,
        passed: score >= min_score,
        items,
        secrets,
        history_secrets,
    })
}

fn is_source(path: &Path) -> bool {
    matches!(
        path.extension().and_then(|e| e.to_str()),
        Some(
            "rs" | "js"
                | "jsx"
                | "ts"
                | "tsx"
                | "mjs"
                | "cjs"
                | "go"
                | "java"
                | "kt"
                | "swift"
                | "c"
                | "h"
                | "cc"
                | "cpp"
                | "hpp"
                | "cs"
                | "py"
                | "rb"
                | "sh"
                | "lua"
                | "css"
                | "scss"
                | "vue"
                | "svelte"
                | "dart"
                | "zig"
                | "ex"
                | "exs"
                | "scala"
        )
    )
}
