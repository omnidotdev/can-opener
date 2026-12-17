//! Terminal output

use std::fmt::Write as _;

use console::style;
use similar::{ChangeTag, TextDiff};

use crate::{
    check,
    secrets::Scanner,
    workspace::{Change, StepReport},
};

/// Output verbosity
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Level {
    Quiet,
    Normal,
}

#[derive(Debug, Clone, Copy)]
pub struct Out {
    pub level: Level,
}

impl Out {
    pub fn step(self, name: &str) {
        if self.level != Level::Quiet {
            println!("{} {}", style("▸").cyan().bold(), style(name).bold());
        }
    }

    pub fn report(self, report: &StepReport) {
        if self.level != Level::Quiet {
            for note in &report.notes {
                println!("  {note}");
            }
        }
        for warning in &report.warnings {
            eprintln!("  {} {warning}", style("!").yellow().bold());
        }
    }

    pub fn info(self, msg: &str) {
        if self.level != Level::Quiet {
            println!("{msg}");
        }
    }
}

/// Render pending changes as a unified diff, masking any secret on any line
pub fn diff(changes: &[Change], color: bool, scanner: &Scanner) -> String {
    let mut out = String::new();
    for change in changes {
        let path = change.path.display();
        let before = change.before.as_deref().unwrap_or("");
        let after = change.after.as_deref().unwrap_or("");
        let (old, new) = match change.label() {
            "create" => ("/dev/null".to_string(), format!("b/{path}")),
            "delete" => (format!("a/{path}"), "/dev/null".to_string()),
            _ => (format!("a/{path}"), format!("b/{path}")),
        };

        if change.before.is_none() && change.after.is_none() {
            let _ = writeln!(
                out,
                "{}",
                paint(&format!("deleted binary file {path}"), "-", color)
            );
            continue;
        }

        let text = TextDiff::from_lines(before, after);
        let _ = writeln!(out, "{}", paint(&format!("--- {old}"), "h", color));
        let _ = writeln!(out, "{}", paint(&format!("+++ {new}"), "h", color));
        for group in text.grouped_ops(3) {
            let (Some(first), Some(last)) = (group.first(), group.last()) else {
                continue;
            };
            let old_range = first.old_range().start..last.old_range().end;
            let new_range = first.new_range().start..last.new_range().end;
            let _ = writeln!(
                out,
                "{}",
                paint(
                    &format!(
                        "@@ -{},{} +{},{} @@",
                        old_range.start + 1,
                        old_range.len(),
                        new_range.start + 1,
                        new_range.len()
                    ),
                    "@",
                    color
                )
            );
            for op in &group {
                for change in text.iter_changes(op) {
                    let (sign, kind) = match change.tag() {
                        ChangeTag::Delete => ("-", "-"),
                        ChangeTag::Insert => ("+", "+"),
                        ChangeTag::Equal => (" ", " "),
                    };
                    let mut line = format!("{sign}{}", scanner.mask_text(change.value()));
                    if !line.ends_with('\n') {
                        line.push('\n');
                    }
                    out.push_str(&paint(line.trim_end_matches('\n'), kind, color));
                    out.push('\n');
                }
            }
        }
    }
    out
}

fn paint(text: &str, kind: &str, color: bool) -> String {
    if !color {
        return text.to_string();
    }
    match kind {
        "+" => style(text).green().to_string(),
        "-" => style(text).red().to_string(),
        "@" => style(text).cyan().to_string(),
        "h" => style(text).bold().to_string(),
        _ => text.to_string(),
    }
}

/// One-line summary of pending changes
pub fn summary(changes: &[Change]) -> String {
    let count = |label: &str| changes.iter().filter(|c| c.label() == label).count();
    format!(
        "{} created, {} modified, {} deleted",
        count("create"),
        count("modify"),
        count("delete")
    )
}

/// Print a readiness report
pub fn check_report(report: &check::Report, verbose: bool) {
    println!(
        "{} {}\n",
        style("can-opener check").bold(),
        style(format!("· {}", report.project)).dim()
    );
    for item in &report.items {
        let mark = if item.passed() {
            style("✓").green().bold()
        } else {
            style("✗").red().bold()
        };
        let points = format!("{:>2}/{}", item.earned.round(), item.max);
        println!(
            "  {mark} {:<28} {}  {}",
            item.label,
            style(points).dim(),
            item.summary
        );
        if !item.passed() || verbose {
            let limit = if verbose { usize::MAX } else { 5 };
            for detail in item.details.iter().take(limit) {
                println!("      {}", style(detail).dim());
            }
            if !verbose && item.details.len() > limit {
                println!(
                    "      {}",
                    style(format!(
                        "… {} more (use --verbose)",
                        item.details.len() - limit
                    ))
                    .dim()
                );
            }
        }
    }

    let score = format!("{}/100", report.score);
    let score = if report.passed {
        style(score).green().bold()
    } else {
        style(score).red().bold()
    };
    println!(
        "\n  Readiness score: {score}  (minimum {})",
        report.min_score
    );

    let fixes: Vec<&str> = report
        .items
        .iter()
        .filter(|i| !i.passed())
        .filter_map(|i| i.fix)
        .collect();
    if !fixes.is_empty() {
        println!(
            "\n  Next: {} to preview every fix, or run {}",
            style("can-opener open --dry-run").cyan(),
            dedup(&fixes).join(", ")
        );
    }
}

fn dedup<'a>(items: &[&'a str]) -> Vec<&'a str> {
    let mut out: Vec<&str> = Vec::new();
    for item in items {
        if !out.contains(item) {
            out.push(item);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;

    #[test]
    fn renders_unified_diff() {
        let changes = vec![Change {
            path: PathBuf::from("a.txt"),
            before: Some("one\ntwo\n".into()),
            after: Some("one\nthree\n".into()),
        }];
        let out = diff(&changes, false, &Scanner::new(&[]).unwrap());
        assert!(out.contains("--- a/a.txt\n+++ b/a.txt\n"));
        assert!(out.contains("-two\n+three\n"));
        assert_eq!(summary(&changes), "0 created, 1 modified, 0 deleted");
    }
}
