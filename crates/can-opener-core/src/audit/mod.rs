//! Leak, clone, asset, and name checks plus the provenance report

pub mod assets;
pub mod deps;
pub mod files;
pub mod leak;
pub mod lex;
pub mod report;
pub mod winnow;

use crate::run::{Run, SignOff, Stage};
use crate::util::now_rfc3339;
use crate::{Error, Result};
use report::{REPORT_JSON, Report, Status};

/// Longest name accepted for a sign-off, in characters
const MAX_NAME: usize = 200;

/// Record a person's sign-off on the audit report
///
/// Needs a passing audit. The report is rewritten with the name and time (its hash does not
/// change) and the run state records the sign-off, which makes [`Run::is_complete`] true. Signing
/// again replaces the earlier sign-off. A rerun of the audit clears it
///
/// # Errors
///
/// Returns [`Error::Stage`] when the audit has not passed, `name` is empty, over 200 characters,
/// or holds control characters, or the report on disk no longer matches its hash, and an I/O
/// error when the files cannot be written
pub fn sign_off(run: &mut Run, name: &str) -> Result<Report> {
    let name = name.trim();

    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(sign_error(
            "a name of up to 200 characters is needed to sign off",
        ));
    }

    if !run.state.completed.contains(&Stage::Audit) {
        return Err(sign_error("the audit has not passed; run it first"));
    }

    let path = run.dir(Stage::Audit)?.join(REPORT_JSON);
    let mut report: Report = serde_json::from_slice(&std::fs::read(&path)?)?;

    if report.status != Status::Pass {
        return Err(sign_error("the audit report records a failure"));
    }

    if report.compute_sha256() != report.report_sha256 {
        return Err(sign_error(
            "the audit report was changed after it was written; run the audit again",
        ));
    }

    let signed = SignOff {
        name: name.to_owned(),
        signed_at: now_rfc3339(),
        report_sha256: report.report_sha256.clone(),
    };

    report.sign_off = Some(signed.clone());

    let names = leak::forbidden_names(run)?;
    let canaries = run.state.options.canaries.clone();

    crate::stages::audit::write_outputs(run, &report, &names, &canaries)?;
    run.record_sign_off(signed)?;

    Ok(report)
}

fn sign_error(reason: &str) -> Error {
    Error::Stage {
        stage: "audit",
        reason: reason.to_owned(),
    }
}
