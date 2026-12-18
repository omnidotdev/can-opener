//! The provenance report: what the rebuild was made from and how it was checked
//!
//! `audit/report.json` holds everything; `audit/REPORT.md` is the readable form and is copied to
//! `build/PROVENANCE.md`. The Markdown never carries the original's names (they show as
//! `[name]`) or more than six tokens of the original's text, so it is safe to ship with the
//! rebuild. The JSON keeps the full target, for the person who signs

use std::fmt::Write as _;

use super::assets::AssetReport;
use super::deps::DependencyReport;
pub use super::files::{Coverage, SideCoverage, SkipClass};
use super::leak::{ForbiddenNames, LeakFinding, SharedText, redact_names};
use super::winnow::{self, CloneReport};
use crate::model::Usage;
use crate::run::{SignOff, Toggle};
use crate::stages::scout::Alternative;
use crate::stages::verify::ImporterStatus;
use crate::terms::{AttestationKind, REPORT_DISCLAIMER};
use crate::util::sha256_hex;

/// Report file name inside `<run>/audit/`
pub const REPORT_JSON: &str = "report.json";

/// Readable report file name inside `<run>/audit/`
pub const REPORT_MD: &str = "REPORT.md";

/// Version of the report layout
pub const REPORT_VERSION: u32 = 2;

/// Most alternatives listed
const MAX_ALTERNATIVES: usize = 5;

/// A file and the SHA-256 of its bytes
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FileHash {
    /// Path relative to the run folder (or the build folder for the build tree entry)
    pub path: String,
    /// Lowercase hex SHA-256
    pub sha256: String,
}

/// Overall result
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    /// Every check passed
    Pass,
    /// At least one check failed
    Fail,
}

/// What was rebuilt
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TargetInfo {
    /// `repository` or `web app`
    pub kind: String,
    /// Clone URL, path, or entry URL
    pub location: String,
}

/// An alternative Scout showed
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct AlternativeInfo {
    /// Product name
    pub name: String,
    /// SPDX license ids
    pub licenses: Vec<String>,
    /// Match score from 0 to 1
    pub score: f64,
}

impl From<&Alternative> for AlternativeInfo {
    fn from(alternative: &Alternative) -> Self {
        Self {
            name: alternative.name.clone(),
            licenses: alternative.licenses.clone(),
            score: alternative.score,
        }
    }
}

/// An attestation as recorded
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AttestationInfo {
    /// Which attestation
    pub kind: AttestationKind,
    /// SHA-256 of the exact text confirmed
    pub text_sha256: String,
    /// When it was confirmed
    pub confirmed_at: String,
}

/// The model turns of one stage, from its transcript
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StageModels {
    /// Transcript name, for example `build`
    pub stage: String,
    /// Providers used, sorted
    pub providers: Vec<String>,
    /// Models used, sorted
    pub models: Vec<String>,
    /// Token totals over the turns
    pub usage: Usage,
    /// One entry per turn, in order
    pub turns: Vec<TurnHash>,
}

/// The hashes of one request to a model
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TurnHash {
    /// Turn number within the conversation
    pub turn: u64,
    /// SHA-256 of the system prompt
    pub system_sha256: String,
    /// SHA-256 of the tool definitions
    pub tools_sha256: String,
    /// SHA-256 of the messages sent
    pub messages_sha256: String,
}

/// What Filter's leak check said
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct FilterSummary {
    /// Whether the check ended with no findings
    pub passed: bool,
    /// Findings left, by kind, with no excerpts
    pub findings: String,
    /// Matches of generic names flagged for a person
    pub flags: usize,
    /// Fix rounds used
    pub rounds: usize,
}

/// What Build did
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildSummary {
    /// Whether the final test run passed
    pub tests_passed: bool,
    /// Features in the spec
    pub features: usize,
    /// Files in the build folder
    pub files: usize,
    /// Token usage of the Build stage
    pub usage: Usage,
}

/// The parity headline
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ParitySummary {
    /// `X of Y behaviors match`
    pub headline: String,
    /// Behaviors that match
    pub matched: usize,
    /// Behaviors checked
    pub total: usize,
    /// Behaviors that could not be checked
    pub unchecked: usize,
}

/// Shared-text results
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TextReport {
    /// Rebuild text files and string sets compared
    pub rebuild_texts: usize,
    /// Original texts compared against
    pub original_texts: usize,
    /// Runs of 12 or more shared tokens, with redacted excerpts
    pub findings: Vec<SharedText>,
}

/// Forbidden-name results
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NamesReport {
    /// Rebuild text files searched
    pub files_checked: usize,
    /// Names and markers found, with redacted excerpts
    pub findings: Vec<LeakFinding>,
}

/// Byte-identical file results
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct IdenticalReport {
    /// Rebuild files hashed and compared
    pub rebuild_files: usize,
    /// Original files hashed
    pub original_files: usize,
    /// Rebuild files that are exactly an original file, by rebuild path
    pub matches: Vec<String>,
    /// Original files that could not be read, so were not compared (a skip on the original's side)
    #[serde(default)]
    pub skipped_original: Vec<String>,
    /// Rebuild files that could not be read; each also fails the audit as uncheckable
    #[serde(default)]
    pub unreadable_rebuild: Vec<String>,
}

/// Small rebuild files that together match the original
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SplitSmallReport {
    /// Rebuild files under the identical-check size limit that were joined per family
    pub files: usize,
    /// Runs of shared text found in the joined files
    pub text_runs: usize,
    /// Joined files that are code clones of an original file
    pub clone_pairs: usize,
    /// The first few files of each joined set that matched
    pub examples: Vec<String>,
}

impl SplitSmallReport {
    /// Whether the joined small files match the original
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.text_runs == 0 && self.clone_pairs == 0
    }
}

/// Every check result
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Checks {
    /// Code clone detection
    pub clones: CloneReport,
    /// Text overlap
    pub text: TextReport,
    /// Image comparison
    pub assets: AssetReport,
    /// Forbidden names and markers
    pub names: NamesReport,
    /// Rebuild files that are byte for byte an original file
    #[serde(default)]
    pub identical: IdenticalReport,
    /// Dependency on the original's package
    pub dependencies: DependencyReport,
    /// Rebuild files too small to compare alone, joined and compared
    #[serde(default)]
    pub split_small: SplitSmallReport,
}

impl Checks {
    /// One line per failed check, with counts and no excerpts
    #[must_use]
    pub fn failures(&self) -> Vec<String> {
        let mut out = Vec::new();

        if !self.clones.passed() {
            out.push(format!(
                "code clones: {} file pair(s) above the limits",
                self.clones.failing
            ));
        }

        if !self.text.findings.is_empty() {
            out.push(format!(
                "shared text: {} run(s) of {} or more tokens",
                self.text.findings.len(),
                super::leak::MIN_RUN
            ));
        }

        if !self.assets.passed() {
            out.push(format!(
                "assets: {} image match(es)",
                self.assets.matches.len()
            ));
        }

        if !self.identical.matches.is_empty() {
            out.push(format!(
                "identical files: {} rebuild file(s) are byte for byte an original file",
                self.identical.matches.len()
            ));
        }

        if !self.split_small.passed() {
            out.push(format!(
                "split small files: {} text run(s) and {} code clone pair(s) across files under {} bytes, for example {}",
                self.split_small.text_runs,
                self.split_small.clone_pairs,
                super::identical::MIN_BYTES,
                self.split_small.examples.join(", ")
            ));
        }

        if !self.names.findings.is_empty() {
            out.push(format!(
                "names: {} forbidden name or marker hit(s)",
                self.names.findings.len()
            ));
        }

        if !self.dependencies.hits.is_empty() {
            out.push(format!(
                "dependencies: {} dependency on the original's package",
                self.dependencies.hits.len()
            ));
        }

        if !self.dependencies.unreadable.is_empty() {
            out.push(format!(
                "dependencies: {} rebuild manifest(s) could not be parsed",
                self.dependencies.unreadable.len()
            ));
        }

        out
    }
}

/// The provenance report
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Report {
    /// Layout version
    pub version: u32,
    /// When the checks ran (not part of the hash, so a rerun over the same material gives the
    /// same hash)
    pub generated_at: String,
    /// Pass or fail
    pub status: Status,
    /// The failed checks, empty on a pass
    pub failures: Vec<String>,
    /// What was rebuilt
    pub target: TargetInfo,
    /// The rebuild's new name
    pub new_name: String,
    /// License of the rebuild
    pub output_license: String,
    /// License Scout found on the original, if any
    pub original_license: Option<String>,
    /// Whether the original is already open source
    pub original_open_source: bool,
    /// Alternatives Scout showed
    pub alternatives: Vec<AlternativeInfo>,
    /// Terms version accepted
    pub terms_version: String,
    /// When the terms were accepted
    pub terms_accepted_at: String,
    /// Attestations confirmed
    pub attestations: Vec<AttestationInfo>,
    /// The spec section files that crossed the wall to Build and Verify
    pub wall: Vec<FileHash>,
    /// The stack summary Build and Verify also received
    pub stack_summary: String,
    /// Model turns per stage
    pub stages: Vec<StageModels>,
    /// Filter's leak check
    pub filter: FilterSummary,
    /// Build
    pub build: BuildSummary,
    /// Behavior parity
    pub parity: ParitySummary,
    /// Importer check
    pub importer: ImporterStatus,
    /// Toggles applied
    pub toggles: Vec<Toggle>,
    /// The audit's own checks
    pub checks: Checks,
    /// What each side's files the checks read and what they left unread
    #[serde(default)]
    pub coverage: Coverage,
    /// Hashes of every artifact the report covers, sorted by path
    pub artifacts: Vec<FileHash>,
    /// SHA-256 over the rebuild's files (path and content hash, sorted)
    pub build_tree_sha256: String,
    /// SHA-256 over the canonical JSON of the whole report with this field, the sign-off, and the
    /// time of generation left blank
    pub report_sha256: String,
    /// The sign-off, once given
    pub sign_off: Option<SignOff>,
}

impl Report {
    /// The hash that identifies this report's content
    ///
    /// The SHA-256 of the canonical JSON (sorted keys, no spaces) of the whole report with
    /// `report_sha256`, `sign_off`, and `generated_at` blanked. Every other field is covered, so
    /// editing any of them on disk changes the hash; a rerun over the same material gives the
    /// same hash, and a signature does not change what was signed
    #[must_use]
    pub fn compute_sha256(&self) -> String {
        let mut blank = self.clone();

        blank.report_sha256.clear();
        blank.sign_off = None;
        blank.generated_at.clear();

        let value = serde_json::to_value(&blank).unwrap_or(serde_json::Value::Null);
        let mut text = String::from("can-opener-provenance-v2\n");

        canonical_json(&value, &mut text);

        sha256_hex(text.as_bytes())
    }
}

/// Write `value` as compact JSON with object keys sorted
fn canonical_json(value: &serde_json::Value, out: &mut String) {
    match value {
        serde_json::Value::Array(items) => {
            out.push('[');

            for (at, item) in items.iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }

                canonical_json(item, out);
            }

            out.push(']');
        }
        serde_json::Value::Object(map) => {
            let mut keys: Vec<&String> = map.keys().collect();

            keys.sort();
            out.push('{');

            for (at, key) in keys.into_iter().enumerate() {
                if at > 0 {
                    out.push(',');
                }

                out.push_str(&serde_json::to_string(key).unwrap_or_default());
                out.push(':');
                canonical_json(&map[key], out);
            }

            out.push('}');
        }
        other => out.push_str(&other.to_string()),
    }
}

/// The hash of a file list: `path`, tab, hash, newline per entry, in the order given
#[must_use]
pub fn tree_sha256(files: &[FileHash]) -> String {
    let mut text = String::new();

    for file in files {
        let _ = writeln!(text, "{}\t{}", file.path, file.sha256);
    }

    sha256_hex(text.as_bytes())
}

/// A readable form of the report, with the original's names redacted
///
/// `names` and `canaries` are the run's forbidden names and markers; every string that comes
/// from the original or from the rebuild's files goes through the redaction
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn render(report: &Report, names: &ForbiddenNames, canaries: &[String]) -> String {
    let r = |text: &str| redact_names(text, names, canaries);
    let mut out = String::new();

    let _ = writeln!(out, "# Provenance report\n");
    let _ = writeln!(out, "> {REPORT_DISCLAIMER}\n");

    let verdict = match report.status {
        Status::Pass => "Passed",
        Status::Fail => "Failed",
    };

    let _ = writeln!(out, "Audit result: **{verdict}**\n");

    match &report.sign_off {
        Some(sign) => {
            let _ = writeln!(out, "Signed off by {} at {}.\n", sign.name, sign.signed_at);
        }
        None => {
            let _ = writeln!(out, "Not signed.\n");
        }
    }

    if !report.failures.is_empty() {
        let _ = writeln!(out, "## Failures\n");

        for failure in &report.failures {
            let _ = writeln!(out, "- {}", r(failure));
        }

        out.push('\n');
    }

    let _ = writeln!(out, "## Target\n");
    let _ = writeln!(out, "- Kind: {}", report.target.kind);
    let _ = writeln!(out, "- Location: {}", r(&report.target.location));
    let _ = writeln!(
        out,
        "- Original license: {}",
        report.original_license.as_deref().unwrap_or("none found")
    );
    let _ = writeln!(
        out,
        "- Already open source: {}",
        if report.original_open_source {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(
        out,
        "- Rebuild: {} ({})",
        r(&report.new_name),
        report.output_license
    );

    if report.alternatives.is_empty() {
        let _ = writeln!(out, "- Existing open alternatives shown: none");
    } else {
        let _ = writeln!(out, "- Existing open alternatives shown:");

        for alternative in report.alternatives.iter().take(MAX_ALTERNATIVES) {
            let licenses = if alternative.licenses.is_empty() {
                "license unknown".to_owned()
            } else {
                alternative.licenses.join(", ")
            };

            let _ = writeln!(out, "  - {} ({})", r(&alternative.name), r(&licenses));
        }
    }

    let _ = writeln!(out, "\n## Terms and attestations\n");
    let _ = writeln!(
        out,
        "- Terms version: {}, accepted {}",
        report.terms_version,
        if report.terms_accepted_at.is_empty() {
            "(time not recorded)"
        } else {
            &report.terms_accepted_at
        }
    );

    for attestation in &report.attestations {
        let _ = writeln!(
            out,
            "- Attestation {:?}: text sha256 `{}`, confirmed {}",
            attestation.kind, attestation.text_sha256, attestation.confirmed_at
        );
    }

    let _ = writeln!(out, "\n## What crossed the wall\n");
    let _ = writeln!(
        out,
        "The Build and Verify stages received only these clean spec files and the resolved stack (`{}`). They never saw the study material.\n",
        r(&report.stack_summary)
    );

    for file in &report.wall {
        let _ = writeln!(out, "- `{}` sha256 `{}`", file.path, file.sha256);
    }

    let _ = writeln!(out, "\n## Models and providers\n");

    if report.stages.is_empty() {
        let _ = writeln!(out, "No model transcripts were found.");
    }

    for stage in &report.stages {
        let _ = writeln!(
            out,
            "- {}: provider {}, model {}, {} turns, {} input and {} output tokens ({} cache read, {} cache write)",
            stage.stage,
            list(&stage.providers),
            list(&stage.models),
            stage.turns.len(),
            stage.usage.input_tokens,
            stage.usage.output_tokens,
            stage.usage.cache_read_input_tokens,
            stage.usage.cache_creation_input_tokens
        );
    }

    let _ = writeln!(
        out,
        "- Build stage total (build report): {} input and {} output tokens",
        report.build.usage.input_tokens, report.build.usage.output_tokens
    );

    let _ = writeln!(out, "\n## Checks\n");

    let filter = &report.filter;

    let _ = writeln!(
        out,
        "- Filter leak check: {} ({} fix round(s), {} flagged for review{})",
        if filter.passed {
            "passed"
        } else {
            "findings left"
        },
        filter.rounds,
        filter.flags,
        if filter.findings.is_empty() {
            String::new()
        } else {
            format!(", {}", filter.findings)
        }
    );

    let clones = &report.checks.clones;

    let _ = writeln!(
        out,
        "- Code clones: {}. {} rebuild file(s) against {} original file(s); highest similarity {:.2} (fails above {:.2}), longest shared run {} tokens (fails at {} or more); pairs above {:.2} are listed",
        verdict_of(clones.passed()),
        clones.rebuild_files,
        clones.original_files,
        clones.max_similarity,
        winnow::FAIL_ABOVE,
        clones.max_run,
        winnow::FAIL_RUN,
        winnow::REPORT_ABOVE
    );

    if clones.scaffold_exempt.count > 0 {
        let _ = writeln!(
            out,
            "  - {} stack scaffolding file(s) (tool configuration, short index files) were not compared for clones; they are still checked for text, names, and dependencies{}",
            clones.scaffold_exempt.count,
            examples(&clones.scaffold_exempt, &r)
        );
    }

    if clones.position_cap_hits > 0 {
        let _ = writeln!(
            out,
            "  - Note: {} fingerprint position(s) of a repetitive original were not indexed",
            clones.position_cap_hits
        );
    }

    for pair in &clones.pairs {
        let _ = writeln!(
            out,
            "  - `{}`: similarity {:.2}, longest run {} tokens{}",
            r(&pair.rebuild_file),
            pair.similarity,
            pair.longest_run,
            if pair.fails() { " (fails)" } else { "" }
        );
    }

    let text = &report.checks.text;

    let _ = writeln!(
        out,
        "- Text overlap: {}. {} rebuild text(s) against {} original text(s); any shared run of {} or more tokens fails",
        verdict_of(text.findings.is_empty()),
        text.rebuild_texts,
        text.original_texts,
        super::leak::MIN_RUN
    );

    for finding in &text.findings {
        let _ = writeln!(
            out,
            "  - `{}`: {} tokens shared, starting \"{}\"",
            r(&finding.file),
            finding.tokens,
            r(&finding.excerpt)
        );
    }

    let assets = &report.checks.assets;

    let _ = writeln!(
        out,
        "- Images: {}. {} rebuild image(s) against {} original image(s); a match is {} bits or fewer apart on a 64-bit perceptual hash; {} skipped (undecodable, tiny, or flat; listed under Coverage)",
        verdict_of(assets.passed()),
        assets.rebuild_images,
        assets.original_images,
        super::assets::MAX_DISTANCE,
        assets.skipped
    );

    for found in &assets.matches {
        let _ = writeln!(
            out,
            "  - `{}` matches an original image{}",
            r(&found.rebuild_file),
            found
                .distance
                .map_or(String::new(), |bits| format!(" ({bits} bits apart)"))
        );
    }

    for note in &assets.notes {
        let _ = writeln!(out, "  - Note: {note}");
    }

    let names_report = &report.checks.names;

    let _ = writeln!(
        out,
        "- Names and markers: {}. {} rebuild text file(s) searched",
        verdict_of(names_report.findings.is_empty()),
        names_report.files_checked
    );

    for finding in &names_report.findings {
        let _ = writeln!(out, "  - `{}`: {}", r(&finding.file), r(&finding.excerpt));
    }

    let identical = &report.checks.identical;

    let _ = writeln!(
        out,
        "- Identical files: {}. {} rebuild file(s) against {} original file(s) by SHA-256 (files under {} bytes and canonical license texts are left out)",
        verdict_of(identical.matches.is_empty()),
        identical.rebuild_files,
        identical.original_files,
        super::identical::MIN_BYTES
    );

    for path in &identical.matches {
        let _ = writeln!(out, "  - `{}` is [original file]", r(path));
    }

    let split = &report.checks.split_small;

    let _ = writeln!(
        out,
        "- Split small files: {}. {} file(s) under {} bytes joined per kind and compared",
        verdict_of(split.passed()),
        split.files,
        super::identical::MIN_BYTES
    );

    for path in &split.examples {
        let _ = writeln!(out, "  - `{}`", r(path));
    }

    let deps = &report.checks.dependencies;
    let scope = if deps.original_is_package {
        "the original is a package"
    } else {
        "the original is not a package"
    };

    let _ = writeln!(
        out,
        "- Dependencies: {}. {scope}; {} manifest(s) and {} dependencies read",
        verdict_of(deps.passed()),
        deps.manifests.len(),
        deps.dependencies_checked
    );

    for hit in &deps.hits {
        let _ = writeln!(out, "  - `{}` depends on [name]", r(&hit.manifest));
    }

    for manifest in &deps.unreadable {
        let _ = writeln!(out, "  - `{}` could not be parsed", r(manifest));
    }

    let _ = writeln!(out, "\n## Coverage\n");
    let _ = writeln!(
        out,
        "Files the checks did not read as text or images. A skip on the original's side is recorded here and does not fail the audit; any skip of a source, text, or image file on the rebuild's side does.\n"
    );

    coverage_lines(&mut out, "Original", &report.coverage.original, &r);
    coverage_lines(&mut out, "Rebuild", &report.coverage.rebuild, &r);

    let _ = writeln!(out, "\n## Behavior\n");
    let _ = writeln!(out, "- Parity: {}", report.parity.headline);

    if report.parity.unchecked > 0 {
        let _ = writeln!(out, "- Not checked: {}", report.parity.unchecked);
    }

    let _ = writeln!(out, "- Importer check: {:?}", report.importer);
    let _ = writeln!(
        out,
        "- Build tests: {} ({} features, {} files)",
        if report.build.tests_passed {
            "passed"
        } else {
            "did not pass"
        },
        report.build.features,
        report.build.files
    );

    let _ = writeln!(out, "\n## Options\n");
    let _ = writeln!(
        out,
        "- Toggles applied: {}",
        if report.toggles.is_empty() {
            "none".to_owned()
        } else {
            report
                .toggles
                .iter()
                .map(|t| format!("{t:?}"))
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
    let _ = writeln!(out, "- Output license: {}", report.output_license);
    let _ = writeln!(out, "- Stack: {}", r(&report.stack_summary));

    let _ = writeln!(out, "\n## Prompt hashes\n");
    let _ = writeln!(
        out,
        "Per turn, the first 16 characters of the SHA-256 of the system prompt, tool definitions, and messages. Full hashes are in `audit/report.json`.\n"
    );

    for stage in &report.stages {
        let _ = writeln!(out, "### {}\n", stage.stage);

        for turn in &stage.turns {
            let _ = writeln!(
                out,
                "- turn {}: system `{}`, tools `{}`, messages `{}`",
                turn.turn,
                short(&turn.system_sha256),
                short(&turn.tools_sha256),
                short(&turn.messages_sha256)
            );
        }

        out.push('\n');
    }

    let _ = writeln!(out, "## Artifacts\n");

    for artifact in &report.artifacts {
        let _ = writeln!(out, "- `{}` `{}`", artifact.path, artifact.sha256);
    }

    let _ = writeln!(out, "- rebuild files (tree) `{}`", report.build_tree_sha256);

    let _ = writeln!(out, "\n---\n");
    let _ = writeln!(out, "Report sha256: `{}`", report.report_sha256);

    out
}

fn examples(class: &SkipClass, r: &dyn Fn(&str) -> String) -> String {
    if class.examples.is_empty() {
        return String::new();
    }

    let shown: Vec<String> = class
        .examples
        .iter()
        .map(|path| format!("`{}`", r(path)))
        .collect();

    format!(" (for example {})", shown.join(", "))
}

fn coverage_lines(out: &mut String, label: &str, side: &SideCoverage, r: &dyn Fn(&str) -> String) {
    let _ = writeln!(
        out,
        "- {label}: {} file(s) listed, {} read as text",
        side.files_seen, side.files_read
    );

    let classes: [(&str, &SkipClass); 14] = [
        ("over the size limit", &side.too_large),
        ("binary content", &side.binary),
        ("not read, total size cap reached", &side.truncated_by_cap),
        ("symlinks or special files", &side.symlink),
        ("unreadable", &side.unreadable),
        ("images that could not be decoded", &side.unreadable_image),
        (
            "non-UTF-8, decoded lossily and checked",
            &side.non_utf8_decoded_lossily,
        ),
        (
            "images too small or flat to hash",
            &side.small_or_flat_image,
        ),
        (
            "images not read, image check ran out of time",
            &side.image_budget_exhausted,
        ),
        (
            "lockfiles, minified or generated files",
            &side.machine_written,
        ),
        (
            "folders left out or installed dependency folders",
            &side.excluded_dirs,
        ),
        (
            "known binary files (fonts, wasm, pdf, archives), compared by SHA-256 only",
            &side.known_binary,
        ),
        ("cannot be checked", &side.uncheckable),
        ("nested .git folders", &side.nested_git),
    ];

    for (what, class) in classes {
        if class.count > 0 {
            let _ = writeln!(out, "  - {what}: {}{}", class.count, examples(class, r));
        }
    }
}

const fn verdict_of(passed: bool) -> &'static str {
    if passed { "passed" } else { "FAILED" }
}

fn list(items: &[String]) -> String {
    if items.is_empty() {
        "unknown".to_owned()
    } else {
        items.join(", ")
    }
}

fn short(hash: &str) -> &str {
    hash.get(..16).unwrap_or(hash)
}
