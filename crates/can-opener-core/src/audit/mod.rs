//! Leak, clone, asset, and name checks plus the provenance report

pub mod assets;
pub mod deps;
pub mod files;
pub mod identical;
pub mod leak;
pub mod lex;
pub mod report;
pub mod text;
pub mod winnow;

use crate::run::{Run, SignOff, Stage};
use crate::util::now_rfc3339;
use crate::{Error, Result};
use report::{REPORT_JSON, Report, Status};

/// Longest name accepted for a sign-off, in characters
const MAX_NAME: usize = 200;

/// Check that the audit report on disk still describes the run, and return it
///
/// The report's hash must match its content (so no field was edited), every artifact it lists
/// must hash as recorded, the rebuild folder must hash to the build tree it recorded, and on a
/// pass `build/PROVENANCE.md` and `audit/REPORT.md` must be what the report renders to. Any
/// change after the audit, to the report or to what it covers, is refused
///
/// # Errors
///
/// Returns [`Error::Stage`] naming what changed, and an I/O error when a file cannot be read
pub fn verify_report(run: &Run) -> Result<Report> {
    let dir = run.dir(Stage::Audit)?;
    let report: Report = serde_json::from_slice(&std::fs::read(dir.join(REPORT_JSON))?)?;

    if report.compute_sha256() != report.report_sha256 {
        return Err(sign_error(
            "the audit report was changed after it was written; run `can-opener audit` again",
        ));
    }

    for artifact in &report.artifacts {
        let now = crate::stages::audit::hash_file(run, &artifact.path)?;

        if now.is_none_or(|hash| hash.sha256 != artifact.sha256) {
            return Err(sign_error(&format!(
                "`{}` changed after the audit; run `can-opener audit` again",
                artifact.path
            )));
        }
    }

    let build = run.dir(Stage::Build)?;

    if crate::stages::audit::build_tree(&build)? != report.build_tree_sha256 {
        return Err(sign_error(
            "the build changed since the audit; run `can-opener audit` again",
        ));
    }

    if report.status == Status::Pass {
        let names = leak::forbidden_names(run)?;
        let canaries = &run.state.options.canaries;
        let markdown = std::fs::read(dir.join(report::REPORT_MD))?;

        if markdown != report::render(&report, &names, canaries).into_bytes()
            || std::fs::read(build.join(files::PROVENANCE_FILE))? != markdown
        {
            return Err(sign_error(
                "REPORT.md or PROVENANCE.md was changed after the audit; run `can-opener audit` again",
            ));
        }
    }

    Ok(report)
}

/// Check that the run holds a passing audit that a person signed, and that nothing it covers
/// has changed since
///
/// # Errors
///
/// Returns [`Error::Stage`] naming what is wrong, and an I/O error when a file cannot be read
pub fn verify_signed(run: &Run) -> Result<()> {
    run.require_attested()?;

    let report = verify_report(run)?;

    if report.status != Status::Pass {
        return Err(sign_error("the audit report records a failure"));
    }

    match (&report.sign_off, &run.state.sign_off) {
        (Some(on_report), Some(on_run))
            if on_report.name == on_run.name
                && on_report.signed_at == on_run.signed_at
                && on_report.report_sha256 == report.report_sha256
                && on_run.report_sha256 == report.report_sha256 =>
        {
            Ok(())
        }
        _ => Err(sign_error("the sign-off does not match the audit report")),
    }
}

/// Record a person's sign-off on the audit report
///
/// Needs a passing audit that still describes the build: the report, the artifacts it lists,
/// and the rebuild folder are re-hashed, and any change since the audit is refused (run the
/// audit again). The report is rewritten with the name and time (its hash does not change) and
/// the run state records the sign-off, which makes [`Run::is_complete`] true. Signing again
/// replaces the earlier sign-off. A rerun of the audit clears it
///
/// # Errors
///
/// Returns [`Error::Blocked`] when an attestation is missing, [`Error::Stage`] when the audit has
/// not passed, `name` is empty, over 200 characters,
/// or holds control characters, or the report or the build no longer match what the audit
/// recorded, and an I/O error when the files cannot be written
pub fn sign_off(run: &mut Run, name: &str) -> Result<Report> {
    run.require_attested().map_err(|err| match err {
        Error::Blocked(reason) => {
            Error::Blocked(format!("record the attestations first: {reason}"))
        }
        other => other,
    })?;

    let name = name.trim();

    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(sign_error(
            "a name of up to 200 characters is needed to sign off",
        ));
    }

    if !run.state.completed.contains(&Stage::Audit) {
        return Err(sign_error("the audit has not passed; run it first"));
    }

    let mut report = verify_report(run)?;

    if report.status != Status::Pass {
        return Err(sign_error("the audit report records a failure"));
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
