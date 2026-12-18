//! Audit stage: deterministic final check of the rebuild against the original
//!
//! No model is involved. The stage compares the rebuild with the original material (code
//! clones, shared text, images, names, dependencies), gathers what the earlier stages recorded,
//! and writes the provenance report. A failed check blocks the run with
//! [`Error::AuditFailed`](crate::Error::AuditFailed) and leaves the report, with the failures
//! listed, for the user. A passing report goes into the rebuild as `PROVENANCE.md`; the run is
//! complete once a person signs it off (see [`crate::audit::sign_off`])

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::audit::assets::{self, AssetReport};
use crate::audit::deps;
use crate::audit::files::{
    self, Entry, MAX_IMAGE_BYTES, PROVENANCE_FILE, machine_written, read_bytes, read_tree,
};
use crate::audit::leak::{self, ForbiddenNames, redact_names};
use crate::audit::lex::{family_of, string_literals};
use crate::audit::report::{
    AlternativeInfo, AttestationInfo, BuildSummary, Checks, FileHash, FilterSummary, NamesReport,
    ParitySummary, REPORT_JSON, REPORT_MD, REPORT_VERSION, Report, StageModels, Status, TargetInfo,
    TextReport, TurnHash, render, tree_sha256,
};
use crate::audit::winnow;
use crate::model::Usage;
use crate::run::{Run, Stage};
use crate::sandbox::Sandbox;
use crate::stages::build::BuildReport;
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

/// Root-level files of the rebuild written from canonical text: license and community files
const BOILERPLATE: [&str; 6] = [
    "notice",
    "code_of_conduct",
    "contributing",
    "security",
    "changelog",
    "license",
];

/// Extensions of code files with markup in them, whose visible text is compared as well
const TEMPLATES: [&str; 5] = ["jsx", "tsx", "vue", "svelte", "astro"];

/// Extensions of documents compared as a whole
const DOCUMENTS: [&str; 6] = ["md", "mdx", "txt", "rst", "adoc", "markdown"];

/// Largest transcript read, in bytes
const MAX_TRANSCRIPT_BYTES: u64 = 256 * 1024 * 1024;

static TEXT_NODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r">([^<>{}]{3,})<").expect("static pattern"));

static ATTRIBUTE_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:alt|title|placeholder|aria-label)\s*=\s*"([^"]{3,})""#)
        .expect("static pattern")
});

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
/// Returns [`Error::Stage`] when Verify is not done or a report input is missing,
/// [`Error::Sandbox`] when the build folder holds symlinks or hard links,
/// [`Error::AuditFailed`] when a check fails (the report is still written), and an I/O error
pub fn run(run: &mut Run) -> Result<AuditOutcome> {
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
    let checks = run_checks(run, &build, &names, &canaries)?;
    let mut report = gather(run, &build, checks)?;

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
fn run_checks(
    run: &Run,
    build: &Path,
    names: &ForbiddenNames,
    canaries: &[String],
) -> Result<Checks> {
    let study = run.dir(Stage::Study)?;
    let repo = matches!(run.state.target, Target::Repo { .. });
    let source = study.join("source");
    let pages = study.join("pages");
    let rebuild = read_tree(build, false)?;
    let rebuild_source: Vec<(String, String)> = rebuild
        .iter()
        .filter(|(path, text)| !machine_written(path, text))
        .cloned()
        .collect();
    let original_source = if repo {
        read_tree(&source, true)?
    } else {
        Vec::new()
    };

    let clones = winnow::detect(&original_source, &rebuild_source);

    let original_texts: Vec<String> = if repo {
        original_source
            .iter()
            .filter_map(|(path, text)| text_of(path, text))
            .collect()
    } else {
        read_tree(&pages, true)?
            .into_iter()
            .map(|(_, text)| text)
            .collect()
    };
    let rebuild_texts: Vec<(String, String)> = rebuild_source
        .iter()
        .filter(|(path, _)| !boilerplate(path))
        .filter_map(|(path, text)| {
            let text = if is_readme(path) {
                strip_legal_sections(text)
            } else {
                text.clone()
            };

            text_of(path, &text).map(|text| (path.clone(), text))
        })
        .collect();
    let mut shared = leak::shared_text(&rebuild_texts, &original_texts);

    for finding in &mut shared {
        finding.excerpt = redact_names(&finding.excerpt, names, canaries);
    }

    let text = TextReport {
        rebuild_texts: rebuild_texts.len(),
        original_texts: original_texts.len(),
        findings: shared,
    };

    let original_images = if repo {
        images(&source)?
    } else {
        images(&study.join("assets"))?
    };
    let rebuild_images = images(build)?;
    let assets: AssetReport = assets::compare(&original_images, &rebuild_images);

    let mut found = leak::check_texts(&rebuild, names, canaries);

    found.sort_by(|a, b| a.file.cmp(&b.file));

    let names_report = NamesReport {
        files_checked: rebuild.len(),
        findings: found,
    };

    let packages = if repo {
        deps::original_packages(&source)
    } else {
        BTreeSet::new()
    };
    let dependencies = deps::check(&packages, &rebuild);

    Ok(Checks {
        clones,
        text,
        assets,
        names: names_report,
        dependencies,
    })
}

/// The images under `root`, `(relative path, bytes)`
fn images(root: &Path) -> Result<Vec<(String, Vec<u8>)>> {
    let walked = files::walk(root)?;

    Ok(walked
        .files
        .iter()
        .filter(|entry| assets::is_image(&entry.rel))
        .filter_map(|entry| {
            read_bytes(entry, MAX_IMAGE_BYTES).map(|bytes| (entry.rel.clone(), bytes))
        })
        .collect())
}

fn extension(path: &str) -> String {
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

/// The user-facing text of a file: documents whole, markup as visible text and attributes, other
/// code as its string literals; `None` for everything else
fn text_of(path: &str, text: &str) -> Option<String> {
    let ext = extension(path);

    if DOCUMENTS.contains(&ext.as_str()) {
        return Some(text.to_owned());
    }

    let mut parts: Vec<String> = Vec::new();

    if ext == "html" || ext == "htm" {
        parts.extend(markup_text(text));
    } else {
        let family = family_of(path)?;

        parts.extend(string_literals(text, family, ext == "rs"));

        if TEMPLATES.contains(&ext.as_str()) {
            parts.extend(markup_text(text));
        }
    }

    (!parts.is_empty()).then(|| parts.join("\n"))
}

/// Visible text nodes and descriptive attributes of markup
fn markup_text(text: &str) -> Vec<String> {
    TEXT_NODE
        .captures_iter(text)
        .chain(ATTRIBUTE_TEXT.captures_iter(text))
        .filter_map(|caps| caps.get(1))
        .map(|found| found.as_str().trim().to_owned())
        .filter(|text| text.split_whitespace().count() >= 2)
        .collect()
}

/// Whether a rebuild file is canonical boilerplate: a root-level license or community file, or
/// the report itself
fn boilerplate(path: &str) -> bool {
    if path.contains('/') {
        return false;
    }

    let lower = path.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or(&lower);

    path == PROVENANCE_FILE || BOILERPLATE.contains(&stem)
}

fn is_readme(path: &str) -> bool {
    path.eq_ignore_ascii_case("README.md")
}

/// `text` without the `## Disclaimer` and `## License` sections, which the post-step writes
fn strip_legal_sections(text: &str) -> String {
    let mut out = String::new();
    // Level of the heading that started the skipped section
    let mut skipping: Option<usize> = None;

    for line in text.lines() {
        if line.starts_with('#') {
            let level = line.chars().take_while(|c| *c == '#').count();
            let title = line.trim_start_matches('#').trim().to_ascii_lowercase();

            // A deeper heading stays inside the skipped section
            if skipping.is_none_or(|from| level <= from) {
                skipping =
                    (level >= 2 && (title == "disclaimer" || title == "license")).then_some(level);
            }
        }

        if skipping.is_none() {
            out.push_str(line);
            out.push('\n');
        }
    }

    out
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path, what: &str) -> Result<T> {
    let bytes = std::fs::read(path)
        .map_err(|err| stage_error(format!("cannot read {what} ({}): {err}", path.display())))?;

    serde_json::from_slice(&bytes).map_err(|err| stage_error(format!("cannot parse {what}: {err}")))
}

fn hash_file(run: &Run, relative: &str) -> Result<Option<FileHash>> {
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
fn gather(run: &Run, build: &Path, checks: Checks) -> Result<Report> {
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

    let failures = checks.failures();
    let (kind, location) = match &state.target {
        Target::Repo { location } => ("repository", location.clone()),
        Target::Web { url } => ("web app", url.clone()),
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
        artifacts,
        build_tree_sha256: build_tree(build)?,
        report_sha256: String::new(),
        sign_off: None,
    })
}

/// SHA-256 over the rebuild's files (the provenance file and skipped folders left out)
fn build_tree(build: &Path) -> Result<String> {
    let walked = files::walk(build)?;
    let mut hashes = Vec::new();

    for entry in &walked.files {
        hashes.push(FileHash {
            path: entry.rel.clone(),
            sha256: file_sha256(entry),
        });
    }

    hashes.sort_by(|a, b| a.path.cmp(&b.path));

    Ok(tree_sha256(&hashes))
}

fn file_sha256(entry: &Entry) -> String {
    read_bytes(entry, 256 * 1024 * 1024).map_or_else(
        || format!("unreadable-{}", entry.size),
        |bytes| sha256_hex(&bytes),
    )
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
