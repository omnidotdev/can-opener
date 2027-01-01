//! Audit stage: deterministic final check of the rebuild against the original
//!
//! No model is involved. The stage compares the rebuild with the original material (code
//! clones, shared text, images, names, dependencies), gathers what the earlier stages recorded,
//! and writes the provenance report. A failed check blocks the run with
//! [`Error::AuditFailed`](crate::Error::AuditFailed) and leaves the report, with the failures
//! listed, for the user. A passing report goes into the rebuild as `PROVENANCE.md`; the run is
//! complete once a person signs it off (see [`crate::audit::sign_off`])

use std::collections::{BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use crate::audit::assets::{self, AssetReport, Budget};
use crate::audit::deps;
use crate::audit::files::{self, Coverage, Entry, PROVENANCE_FILE, Side, read_bytes, read_tree};
use crate::audit::identical;
use crate::audit::leak::{self, ForbiddenNames, redact_names};
use crate::audit::lex::Family;
use crate::audit::report::{
    AlternativeInfo, AttestationInfo, BuildSummary, Checks, FileHash, FilterSummary,
    IdenticalReport, NamesReport, ParitySummary, REPORT_JSON, REPORT_MD, REPORT_VERSION, Report,
    SplitSmallReport, StageModels, Status, TargetInfo, TextReport, TurnHash, render, tree_sha256,
};
use crate::audit::text::{Exempt, rebuild_exemption, text_of, token_family};
use crate::audit::winnow;
use crate::model::Usage;
use crate::run::{Run, Stage};
use crate::sandbox::Sandbox;
use crate::stages::build::BuildReport;
use crate::stages::build::post;
use crate::stages::filter::LeakCheckReport;
use crate::stages::scout::ScoutReport;
use crate::stages::spec::SECTIONS;
use crate::stages::stacks::ResolvedStack;
use crate::stages::verify::{ImporterReport, ImporterStatus, Parity};
use crate::target::Target;
use crate::util::{now_rfc3339, sha256_hex, write_bytes_atomic, write_json_atomic};
use crate::{Error, Result};

/// What the Audit stage produced
#[derive(Debug, Clone, PartialEq)]
pub struct AuditOutcome {
    /// The report, unsigned
    pub report: Report,
    /// `audit/REPORT.md`
    pub report_path: PathBuf,
}

/// Largest transcript read, in bytes
const MAX_TRANSCRIPT_BYTES: u64 = 256 * 1024 * 1024;

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: "audit",
        reason: reason.into(),
    }
}

/// Run the audit
///
/// Needs Verify done. Clears any earlier sign-off and un-marks the stage, runs the checks over
/// the rebuild folder and the study material, writes `audit/report.json` and `audit/REPORT.md`,
/// and on a pass copies the report to `build/PROVENANCE.md` and marks the stage done. This is
/// plain CPU and file work: call it from a blocking context
///
/// # Errors
///
/// Returns [`Error::Blocked`] when an attestation is missing (the audit does not start),
/// [`Error::Stage`] when Verify is not done or a report input is missing,
/// [`Error::Sandbox`] when the build folder holds symlinks or hard links,
/// [`Error::AuditFailed`] when a check fails (the report is still written), and an I/O error
pub fn run(run: &mut Run) -> Result<AuditOutcome> {
    run.require_attested()?;

    if !run.state.completed.contains(&Stage::Verify) {
        return Err(stage_error("Verify is not done; run it first"));
    }

    run.unmark_done(Stage::Audit)?;
    run.clear_sign_off()?;

    let build = run.dir(Stage::Build)?;

    // Nothing in the build folder is read until it is known to hold no links
    Sandbox::scan_build_dir(&build)?;

    let names = leak::forbidden_names(run)?;
    let canaries = run.state.options.canaries.clone();
    let (checks, coverage) = run_checks(run, &build, &names, &canaries)?;
    let mut report = gather(run, &build, checks, coverage)?;

    report.report_sha256 = report.compute_sha256();

    let path = write_outputs(run, &report, &names, &canaries)?;

    if report.status == Status::Fail {
        return Err(Error::AuditFailed {
            report: path,
            failures: report.failures,
        });
    }

    copy_provenance(&build, &path)?;
    run.mark_done(Stage::Audit)?;

    Ok(AuditOutcome {
        report,
        report_path: path,
    })
}

/// [`run`] on a blocking thread, for callers in async code
///
/// Takes the run and hands it back with the outcome, since the work needs it for as long as it
/// takes. The outer error is a failure to join the thread (a panic in the audit)
///
/// # Errors
///
/// Returns [`Error::Stage`] when the audit thread panicked or was cancelled
pub async fn run_blocking(mut run_state: Run) -> Result<(Run, Result<AuditOutcome>)> {
    tokio::task::spawn_blocking(move || {
        let outcome = run(&mut run_state);

        (run_state, outcome)
    })
    .await
    .map_err(|err| stage_error(format!("the audit did not finish: {err}")))
}

/// Write `report.json` and `REPORT.md` into `<run>/audit/`, and on a pass `build/PROVENANCE.md`
///
/// Returns the path of `REPORT.md`
pub(crate) fn write_outputs(
    run: &Run,
    report: &Report,
    names: &ForbiddenNames,
    canaries: &[String],
) -> Result<PathBuf> {
    let dir = run.dir(Stage::Audit)?;
    let markdown = dir.join(REPORT_MD);

    write_json_atomic(&dir.join(REPORT_JSON), report)?;
    write_bytes_atomic(&markdown, render(report, names, canaries).as_bytes())?;

    if report.status == Status::Pass {
        copy_provenance(&run.dir(Stage::Build)?, &markdown)?;
    }

    Ok(markdown)
}

fn copy_provenance(build: &Path, markdown: &Path) -> Result<()> {
    let bytes = std::fs::read(markdown)?;

    // The rename inside replaces a symlink at the destination instead of following it
    write_bytes_atomic(&build.join(PROVENANCE_FILE), &bytes)
}

/// Run every check over the rebuild and the original's material
///
/// The rebuild is read whole: nothing is left out of it but the root `.git`, and a file that cannot be
/// read is recorded in the coverage, which fails the audit. The original's side may skip files
/// (recorded)
#[allow(clippy::too_many_lines)]
fn run_checks(
    run: &Run,
    build: &Path,
    names: &ForbiddenNames,
    canaries: &[String],
) -> Result<(Checks, Coverage)> {
    let study = run.dir(Stage::Study)?;
    let repo = run.state.target.has_source_tree();
    let source = study.join("source");
    let pages = study.join("pages");
    let rebuild = read_tree(build, Side::Rebuild)?;
    let mut original = read_tree(if repo { &source } else { &pages }, Side::Original)?;

    let original_texts: Vec<String> = if repo {
        original
            .files
            .iter()
            .filter_map(|(path, text)| text_of(path, text).map(std::borrow::Cow::into_owned))
            .collect()
    } else {
        original
            .files
            .iter()
            .map(|(_, text)| text.clone())
            .collect()
    };

    // The canonical files the post-step writes are not compared while they are unchanged
    let expected = post::expected(run);
    let mut rebuild_texts: Vec<(String, std::borrow::Cow<'_, str>)> = Vec::new();

    for (path, text) in &rebuild.files {
        let (checked, stripped);

        match rebuild_exemption(path, text, expected.as_ref()) {
            Exempt::Whole => continue,
            Exempt::Stripped(readme) => {
                stripped = readme;
                checked = stripped.as_str();
            }
            Exempt::No => checked = text.as_str(),
        }

        if let Some(found) = text_of(path, checked) {
            rebuild_texts.push((path.clone(), std::borrow::Cow::Owned(found.into_owned())));
        }
    }

    let mut shared = leak::shared_text(&rebuild_texts, &original_texts);

    for finding in &mut shared {
        finding.excerpt = redact_names(&finding.excerpt, names, canaries);
    }

    // A scaffold file that fails the text check is compared for clones as well
    let text_failed: HashSet<String> = shared.iter().map(|found| found.file.clone()).collect();
    let clones = winnow::detect_with(&original.files, &rebuild.files, &text_failed);

    let text = TextReport {
        rebuild_texts: rebuild_texts.len(),
        original_texts: original_texts.len(),
        findings: shared,
    };

    // Images are hashed one at a time and dropped, so memory does not grow with the trees
    let image_root = if repo {
        source.clone()
    } else {
        study.join("assets")
    };
    let original_images = files::walk(&image_root, Side::Original)?;
    let rebuild_images = files::walk(build, Side::Rebuild)?;
    let original_scan = assets::scan_entries(
        &original_images.files,
        &mut Budget::for_images(count_images(&original_images.files)),
        &mut original.coverage,
    );
    let mut rebuild_coverage = rebuild.coverage;
    let rebuild_scan = assets::scan_entries(
        &rebuild_images.files,
        &mut Budget::for_images(count_images(&rebuild_images.files)),
        &mut rebuild_coverage,
    );
    let assets: AssetReport = assets::compare_scans(&original_scan, &rebuild_scan);

    let identical = identical_check(run, &rebuild_images.files, expected.as_ref())?;

    for path in &identical.unreadable_rebuild {
        rebuild_coverage.uncheckable.add(path);
    }

    let split_small = split_small_check(
        &original.files,
        &rebuild.files,
        &original_texts,
        expected.as_ref(),
    );

    let mut found = leak::check_texts(&rebuild.files, names, canaries);

    found.sort_by(|a, b| a.file.cmp(&b.file));

    let names_report = NamesReport {
        files_checked: rebuild.files.len(),
        findings: found,
    };

    let packages = if repo {
        deps::original_packages(&source)
    } else {
        BTreeSet::new()
    };
    let dependencies = deps::check(&packages, &rebuild.files);

    Ok((
        Checks {
            clones,
            text,
            assets,
            names: names_report,
            identical,
            dependencies,
            split_small,
        },
        Coverage {
            original: original.coverage,
            rebuild: rebuild_coverage,
        },
    ))
}

/// Most files named in the split-small report
const MAX_SPLIT_EXAMPLES: usize = 10;

/// The rebuild files under the identical check's size limit, joined per family (sorted by path),
/// against the original
///
/// A copy cut into pieces under the limit passes every per-file check, so each family's small
/// files are compared as one text for shared runs and as one source for clones
fn split_small_check(
    original: &[(String, String)],
    rebuild: &[(String, String)],
    original_texts: &[String],
    expected: Option<&post::Expected>,
) -> SplitSmallReport {
    // One slot per lexing family, and a last one for files with no family (documents and data)
    let slot_of = |path: &str| match token_family(path) {
        Some(Family::CLike) => 0,
        Some(Family::Python) => 1,
        Some(Family::Shell) => 2,
        Some(Family::Ruby) => 3,
        Some(Family::Words) => 4,
        None => 5,
    };
    let mut groups: Vec<Vec<(&str, std::borrow::Cow<'_, str>)>> = vec![Vec::new(); 6];

    let mut small: Vec<&(String, String)> = rebuild
        .iter()
        .filter(|(_, text)| (text.len() as u64) < identical::MIN_BYTES)
        .collect();

    small.sort_by(|a, b| a.0.cmp(&b.0));

    let files = small.len();

    for (path, text) in small {
        let slot = slot_of(path);

        if matches!(rebuild_exemption(path, text, expected), Exempt::Whole) {
            continue;
        }

        groups[slot].push((path.as_str(), std::borrow::Cow::Borrowed(text.as_str())));
    }

    let mut report = SplitSmallReport {
        files,
        ..SplitSmallReport::default()
    };
    let mut detector: Option<winnow::Detector> = None;

    for (slot, group) in groups.iter().enumerate() {
        if group.len() < 2 {
            continue;
        }

        let names: Vec<&str> = group.iter().map(|(path, _)| *path).collect();
        let pseudo = [
            "split.js",
            "split.py",
            "split.sh",
            "split.rb",
            "split.txt",
            "split.md",
        ][slot];
        let joined = group
            .iter()
            .map(|(_, text)| text.as_ref())
            .collect::<Vec<_>>()
            .join("\n");
        let prose = group
            .iter()
            .filter_map(|(path, text)| text_of(path, text).map(std::borrow::Cow::into_owned))
            .collect::<Vec<_>>()
            .join("\n");
        let runs = leak::shared_text(&[(pseudo.to_owned(), prose)], original_texts).len();
        let pairs = if slot < 5 {
            let index = detector.get_or_insert_with(|| {
                let mut index = winnow::Detector::new();

                for (path, text) in original {
                    index.add_original(path, text);
                }

                index
            });

            index
                .compare(pseudo, &joined)
                .iter()
                .filter(|pair| pair.fails())
                .count()
        } else {
            0
        };

        report.text_runs += runs;
        report.clone_pairs += pairs;

        if runs + pairs > 0 {
            for name in names {
                if report.examples.len() < MAX_SPLIT_EXAMPLES {
                    report.examples.push(name.to_owned());
                }
            }
        }
    }

    report
}

/// Every file of the original's material, whatever its type, against every rebuild file
fn identical_check(
    run: &Run,
    rebuild_files: &[Entry],
    expected: Option<&post::Expected>,
) -> Result<IdenticalReport> {
    let study = run.dir(Stage::Study)?;
    let mut original = if run.state.target.has_source_tree() {
        files::walk(&study.join("source"), Side::Rebuild)?.files
    } else {
        let mut all = files::walk(&study.join("pages"), Side::Rebuild)?.files;

        all.extend(files::walk(&study.join("assets"), Side::Rebuild)?.files);
        all
    };
    let canonical: Vec<&str> = expected.map_or_else(Vec::new, |canon| {
        let mut texts = vec![canon.license.as_str(), canon.notice.as_str()];

        texts.extend(canon.community.iter().map(|(_, content)| content.as_str()));
        texts
    });

    original.sort_by(|a, b| a.rel.cmp(&b.rel));

    Ok(identical::compare(&original, rebuild_files, &canonical))
}

fn count_images(entries: &[Entry]) -> usize {
    entries
        .iter()
        .filter(|entry| assets::is_image(&entry.rel))
        .count()
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T> {
    let bytes = std::fs::read(path)
        .map_err(|err| stage_error(format!("cannot read {what} ({}): {err}", path.display())))?;

    serde_json::from_slice(&bytes).map_err(|err| stage_error(format!("cannot parse {what}: {err}")))
}

pub(crate) fn hash_file(run: &Run, relative: &str) -> Result<Option<FileHash>> {
    let path = run.root.join(relative);

    match std::fs::read(&path) {
        Ok(bytes) => Ok(Some(FileHash {
            path: relative.to_owned(),
            sha256: sha256_hex(&bytes),
        })),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

/// Everything the report records besides the checks
#[allow(clippy::too_many_lines)]
fn gather(run: &Run, build: &Path, checks: Checks, coverage: Coverage) -> Result<Report> {
    let state = &run.state;
    let scout: ScoutReport = read_json(&run.root.join("scout/report.json"), "the Scout report")?;
    let leak_check: LeakCheckReport = read_json(
        &run.filter_dir()?.join("leak-check.json"),
        "the Filter leak check",
    )?;
    let build_report: BuildReport =
        read_json(&run.root.join("build-report.json"), "the Build report")?;
    let parity: Parity = read_json(
        &run.dir(Stage::Verify)?.join("parity.json"),
        "the parity report",
    )?;
    let stack: ResolvedStack = read_json(
        &run.stack_dir()?.join("resolved.json"),
        "the resolved stack",
    )?;
    let importer = match std::fs::read(run.dir(Stage::Verify)?.join("importer.json")) {
        Ok(bytes) => {
            serde_json::from_slice::<ImporterReport>(&bytes)
                .map_err(|err| stage_error(format!("cannot parse the importer report: {err}")))?
                .status
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => ImporterStatus::Skipped,
        Err(err) => return Err(err.into()),
    };

    let mut wall = Vec::new();

    for name in SECTIONS {
        if let Some(hash) = hash_file(run, &format!("spec/{name}"))? {
            wall.push(hash);
        }
    }

    let mut artifacts = wall.clone();

    for relative in [
        "scout/report.json",
        "filter/leak-check.json",
        "build-report.json",
        "verify/parity.json",
        "verify/importer.json",
        "stack/resolved.json",
    ] {
        artifacts.extend(hash_file(run, relative)?);
    }

    let (stages, transcripts) = transcripts(run)?;

    artifacts.extend(transcripts);
    artifacts.sort_by(|a, b| a.path.cmp(&b.path));

    let mut failures = checks.failures();

    failures.extend(coverage.rebuild.rebuild_failures());
    let (kind, location) = match &state.target {
        Target::Repo { location } => ("repository", location.clone()),
        Target::Web { url } => ("web app", url.clone()),
        Target::Folder { location, name } => ("folder of material", format!("{name} ({location})")),
    };

    Ok(Report {
        version: REPORT_VERSION,
        generated_at: now_rfc3339(),
        status: if failures.is_empty() {
            Status::Pass
        } else {
            Status::Fail
        },
        failures,
        target: TargetInfo {
            kind: kind.to_owned(),
            location,
        },
        new_name: state.options.new_name.clone(),
        output_license: state.options.license.clone(),
        original_license: scout.license.id.clone(),
        original_open_source: scout.is_open_source,
        alternatives: scout
            .alternatives
            .iter()
            .take(5)
            .map(AlternativeInfo::from)
            .collect(),
        terms_version: state.terms_version.clone(),
        terms_accepted_at: state.terms_accepted_at.clone(),
        attestations: state
            .attestations
            .iter()
            .map(|attestation| AttestationInfo {
                kind: attestation.kind,
                text_sha256: attestation.text_sha256.clone(),
                confirmed_at: attestation.confirmed_at.clone(),
            })
            .collect(),
        wall,
        stack_summary: stack.summary,
        stages,
        filter: FilterSummary {
            passed: leak_check.findings.is_empty(),
            findings: leak::count_kinds(&leak_check.findings),
            flags: leak_check.flags.len(),
            rounds: leak_check.rounds,
        },
        build: BuildSummary {
            tests_passed: build_report.tests.passed,
            features: build_report.features,
            files: build_report.files,
            usage: build_report.usage,
        },
        parity: ParitySummary {
            headline: parity.headline.text,
            matched: parity.headline.matched,
            total: parity.headline.total,
            unchecked: parity.headline.unchecked,
        },
        importer,
        toggles: state.options.toggles.clone(),
        checks,
        coverage,
        artifacts,
        build_tree_sha256: build_tree(build)?,
        report_sha256: String::new(),
        sign_off: None,
    })
}

/// SHA-256 over the rebuild's files (the provenance file and `.git` left out)
///
/// Every file the walk lists is hashed, streamed from disk without following links. A file that
/// cannot be read hashes as unreadable, which no later read reproduces by accident
pub(crate) fn build_tree(build: &Path) -> Result<String> {
    let walked = files::walk(build, Side::Rebuild)?;
    let mut hashes = Vec::new();

    for entry in &walked.files {
        // The build tree is hashed over what is on disk; an unreadable file gets a fixed marker
        // here, and fails the audit through the identical check
        hashes.push(FileHash {
            path: entry.rel.clone(),
            sha256: files::hash_entry(entry).unwrap_or_else(|| "unreadable".to_owned()),
        });
    }

    // Installed dependency folders are not walked, but a rebuild that holds one is not signable;
    // their names still go into the hash
    for dir in &walked.skipped_dirs {
        hashes.push(FileHash {
            path: format!("{dir}/"),
            sha256: "installed-dependencies".to_owned(),
        });
    }

    hashes.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(tree_sha256(&hashes))
}

/// The model turns recorded in `<run>/transcripts/*.jsonl` (the `.full.jsonl` files hold the
/// conversation text and are not part of the report), and a hash of each file
fn transcripts(run: &Run) -> Result<(Vec<StageModels>, Vec<FileHash>)> {
    let dir = run.transcripts_dir()?;
    let mut names: Vec<String> = std::fs::read_dir(&dir)?
        .filter_map(std::result::Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| {
            Path::new(name)
                .extension()
                .is_some_and(|ext| ext == "jsonl")
                && !name.ends_with(".full.jsonl")
        })
        .collect();
    let mut stages = Vec::new();
    let mut hashes = Vec::new();

    names.sort();

    for name in names {
        let entry = Entry {
            rel: name.clone(),
            path: dir.join(&name),
            size: std::fs::metadata(dir.join(&name))?.len(),
        };
        let Some(bytes) = read_bytes(&entry, MAX_TRANSCRIPT_BYTES) else {
            return Err(stage_error(format!("cannot read the transcript {name}")));
        };

        hashes.push(FileHash {
            path: format!("transcripts/{name}"),
            sha256: sha256_hex(&bytes),
        });

        let stage = name.trim_end_matches(".jsonl").to_owned();
        let mut providers = BTreeSet::new();
        let mut models = BTreeSet::new();
        let mut usage = Usage::default();
        let mut turns = Vec::new();

        for line in String::from_utf8_lossy(&bytes).lines() {
            let Ok(value) = serde_json::from_str::<serde_json::Value>(line) else {
                continue;
            };
            let text = |key: &str| value[key].as_str().unwrap_or_default().to_owned();

            providers.extend(value["provider"].as_str().map(str::to_owned));
            models.extend(value["model"].as_str().map(str::to_owned));

            let used = |key: &str| value["usage"][key].as_u64().unwrap_or(0);

            usage.input_tokens += used("input_tokens");
            usage.output_tokens += used("output_tokens");
            usage.cache_read_input_tokens += used("cache_read_input_tokens");
            usage.cache_creation_input_tokens += used("cache_creation_input_tokens");
            turns.push(TurnHash {
                turn: value["turn"].as_u64().unwrap_or(0),
                system_sha256: text("system_sha256"),
                tools_sha256: text("tools_sha256"),
                messages_sha256: text("messages_sha256"),
            });
        }

        stages.push(StageModels {
            stage,
            providers: providers.into_iter().collect(),
            models: models.into_iter().collect(),
            usage,
            turns,
        });
    }

    Ok((stages, hashes))
}

#[cfg(test)]
mod tests;
