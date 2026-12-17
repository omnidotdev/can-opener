//! Proprietary code redaction via markers and excluded directories

use std::path::Path;

use anyhow::{Result, bail};

use crate::{
    config::Config,
    secrets::IGNORE_MARKER,
    workspace::{self, StepReport, Workspace},
};

/// Comment openers a marker line may start with
const COMMENT_STARTS: &[&str] = &["//", "#", "--", "/*", "*", "<!--", ";", "%", "{/*"];

/// What a single line marks
#[derive(Debug, PartialEq, Eq)]
enum Mark {
    File,
    Start,
    End,
}

fn classify(line: &str, marker: &str) -> Option<Mark> {
    if line.contains(IGNORE_MARKER) {
        return None;
    }
    let trimmed = line.trim_start();
    if !COMMENT_STARTS.iter().any(|c| trimmed.starts_with(c)) {
        return None;
    }
    let idx = trimmed.find(marker)?;
    let rest = &trimmed[idx + marker.len()..];
    if rest.starts_with("-start") {
        Some(Mark::Start)
    } else if rest.starts_with("-end") {
        Some(Mark::End)
    } else if rest
        .chars()
        .next()
        .is_none_or(|c| !(c.is_alphanumeric() || c == '-' || c == '_'))
    {
        Some(Mark::File)
    } else {
        None
    }
}

/// Outcome of redacting one file
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    Unchanged,
    RemoveFile,
    Blocks(String, usize),
}

/// Apply markers to a file's text.
pub fn redact_text(path: &Path, text: &str, markers: &[String]) -> Result<Outcome> {
    let mut out = String::with_capacity(text.len());
    let mut open: Option<usize> = None;
    let mut blocks = 0;

    for (i, line) in text.split_inclusive('\n').enumerate() {
        let mark = markers.iter().find_map(|m| classify(line, m));
        match (mark, open) {
            (Some(Mark::File), None) => return Ok(Outcome::RemoveFile),
            (Some(Mark::Start), None) => open = Some(i + 1),
            (Some(Mark::Start), Some(start)) => bail!(
                "{}:{}: nested proprietary block (previous one opened on line {start})",
                path.display(),
                i + 1
            ),
            (Some(Mark::End), Some(_)) => {
                open = None;
                blocks += 1;
            }
            (Some(Mark::End), None) => bail!(
                "{}:{}: proprietary block end without a start",
                path.display(),
                i + 1
            ),
            (_, Some(_)) => {}
            (None, None) => out.push_str(line),
        }
    }

    if let Some(start) = open {
        bail!(
            "{}:{start}: proprietary block is never closed",
            path.display()
        );
    }
    Ok(if blocks == 0 {
        Outcome::Unchanged
    } else {
        Outcome::Blocks(out, blocks)
    })
}

/// Remove excluded directories, marked files, and marked blocks.
pub fn run(ws: &mut Workspace, config: &Config, config_path: Option<&Path>) -> Result<StepReport> {
    let mut report = StepReport::default();
    let excluded = workspace::glob_set(&config.redact.exclude_dirs)?;
    let mut dropped_dirs = 0;
    let mut files = 0;
    let mut blocks = 0;

    for path in ws.files() {
        if config_path == Some(path.as_path()) {
            continue;
        }
        if excluded.is_match(&path) {
            ws.delete(&path);
            dropped_dirs += 1;
            continue;
        }
        let Some(text) = ws.read(&path) else { continue };
        match redact_text(&path, &text, &config.redact.markers)? {
            Outcome::Unchanged => {}
            Outcome::RemoveFile => {
                ws.delete(&path);
                files += 1;
                report.note(format!("removed {}", path.display()));
            }
            Outcome::Blocks(out, n) => {
                ws.write(&path, out);
                blocks += n;
                report.note(format!(
                    "stripped {} from {}",
                    crate::secrets::plural(n, "block"),
                    path.display()
                ));
            }
        }
    }

    if dropped_dirs > 0 {
        report.note(format!(
            "removed {dropped_dirs} files under excluded directories"
        ));
    }
    if dropped_dirs + files + blocks == 0 {
        report.note("no proprietary markers or excluded directories found");
    }
    Ok(report)
}

/// Count marker lines and excluded files still present (for `check`)
pub fn remaining(
    ws: &Workspace,
    config: &Config,
    config_path: Option<&Path>,
) -> Result<Vec<String>> {
    let excluded = workspace::glob_set(&config.redact.exclude_dirs)?;
    let mut hits = Vec::new();
    for path in ws.files() {
        if config_path == Some(path.as_path()) {
            continue;
        }
        if excluded.is_match(&path) {
            hits.push(format!("{} (excluded directory)", path.display()));
            continue;
        }
        let Some(text) = ws.read(&path) else { continue };
        for (i, line) in text.lines().enumerate() {
            if config
                .redact
                .markers
                .iter()
                .any(|m| classify(line, m).is_some())
            {
                hits.push(format!("{}:{}", path.display(), i + 1));
            }
        }
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn markers() -> Vec<String> {
        vec!["@proprietary".into()]
    }

    #[test]
    fn strips_blocks() {
        let text = "a\n// @proprietary-start\nsecret()\n// @proprietary-end\nb\n";
        assert_eq!(
            redact_text(Path::new("x.rs"), text, &markers()).unwrap(),
            Outcome::Blocks("a\nb\n".into(), 1)
        );
    }

    #[test]
    fn whole_file_marker_needs_a_comment() {
        assert_eq!(
            redact_text(Path::new("x.py"), "# @proprietary\nx = 1\n", &markers()).unwrap(),
            Outcome::RemoveFile
        );
        assert_eq!(
            redact_text(
                Path::new("README.md"),
                "Mark files with @proprietary.\n",
                &markers()
            )
            .unwrap(),
            Outcome::Unchanged
        );
    }

    #[test]
    fn rejects_unbalanced_blocks() {
        assert!(redact_text(Path::new("x.rs"), "// @proprietary-start\n", &markers()).is_err());
        assert!(redact_text(Path::new("x.rs"), "// @proprietary-end\n", &markers()).is_err());
    }
}
