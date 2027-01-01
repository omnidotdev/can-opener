//! Printing and reading of run artifacts

use can_opener_core::audit::report::{REPORT_JSON, Report};
use can_opener_core::run::{Run, Stage};
use can_opener_core::stages::scout::ScoutReport;
use can_opener_core::stages::stacks::StackChoice;
use can_opener_core::stages::study::stack_detect::StackFact;
use can_opener_core::stages::verify::Parity;

/// Confidence below which a detected fact is labeled "likely"
const SURE: f32 = 0.7;

pub fn read_scout(run: &Run) -> Option<ScoutReport> {
    let path = run.dir(Stage::Scout).ok()?.join("report.json");

    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn read_parity(run: &Run) -> Option<Parity> {
    let path = run.dir(Stage::Verify).ok()?.join("parity.json");

    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

pub fn read_audit(run: &Run) -> Option<Report> {
    let path = run.dir(Stage::Audit).ok()?.join(REPORT_JSON);

    serde_json::from_slice(&std::fs::read(path).ok()?).ok()
}

/// What Scout found, in a few lines
pub fn print_scout(report: &ScoutReport) {
    match (&report.license.id, report.is_open_source) {
        (Some(id), true) => say!("License: {id} (already open source)"),
        (Some(id), false) => say!("License: {id}"),
        (None, _) => say!("License: not detected"),
    }

    if !report.alternatives.is_empty() {
        say!("Existing open alternatives:");

        for alternative in &report.alternatives {
            let licenses = alternative.licenses.join(", ");

            say!(
                "  {} ({licenses}) {}",
                alternative.name,
                alternative.source_code_url
            );
        }
    }

    if !report.forks.is_empty() {
        say!("Popular forks:");

        for fork in &report.forks {
            say!(
                "  {} ({} stars) {}",
                fork.full_name,
                fork.stars,
                fork.html_url
            );
        }
    }

    for warning in &report.warnings {
        say!("Note: {warning}");
    }
}

/// The stack Study detected, for example `TypeScript, Next.js, likely Postgres`
pub fn detected_stack(run: &Run) -> Option<String> {
    let path = run.dir(Stage::Study).ok()?.join("stack.json");
    let facts: Vec<StackFact> = serde_json::from_slice(&std::fs::read(path).ok()?).ok()?;
    let mut parts = Vec::new();

    for component in ["language", "framework", "runtime", "database", "orm"] {
        for fact in facts.iter().filter(|fact| fact.component == component) {
            if fact.confidence < SURE {
                parts.push(format!("likely {}", fact.value));
            } else {
                parts.push(fact.value.clone());
            }
        }
    }

    (!parts.is_empty()).then(|| parts.join(", "))
}

/// The stack of a run: the resolved summary once Build resolved it, else the choice
pub fn stack_line(run: &Run) -> String {
    let resolved = run
        .stack_dir()
        .ok()
        .and_then(|dir| std::fs::read(dir.join("resolved.json")).ok())
        .and_then(|bytes| {
            serde_json::from_slice::<can_opener_core::stages::stacks::ResolvedStack>(&bytes).ok()
        });

    if let Some(resolved) = resolved {
        return resolved.summary;
    }

    match &run.state.options.stack {
        StackChoice::Mirror => detected_stack(run).map_or_else(
            || "mirror the original".to_owned(),
            |detected| format!("mirror the original ({detected})"),
        ),
        StackChoice::Profile { id } => id.clone(),
        StackChoice::Custom { description } => format!("custom: {description}"),
    }
}

/// Contents of the filter stage's `REVIEW.md`
pub fn read_review(run: &Run) -> Option<String> {
    let path = run.filter_dir().ok()?.join("REVIEW.md");

    std::fs::read_to_string(path).ok()
}
