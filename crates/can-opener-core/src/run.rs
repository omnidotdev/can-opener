//! Resumable run folder and state

use std::path::{Path, PathBuf};

const STATE_FILE: &str = "state.json";

/// A pipeline stage
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    /// Map the target's surface
    Scout,
    /// Study the target's behavior
    Study,
    /// Filter the study into a clean spec
    Filter,
    /// Build the rebuild from the spec
    Build,
    /// Verify the rebuild against the spec
    Verify,
    /// Audit the rebuild for copied material
    Audit,
}

impl Stage {
    /// Every stage in pipeline order
    pub const ALL: [Self; 6] = [
        Self::Scout,
        Self::Study,
        Self::Filter,
        Self::Build,
        Self::Verify,
        Self::Audit,
    ];

    /// Stage name, for example `scout`
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scout => "scout",
            Self::Study => "study",
            Self::Filter => "filter",
            Self::Build => "build",
            Self::Verify => "verify",
            Self::Audit => "audit",
        }
    }

    /// Folder holding the stage's output; the filter stage writes the clean spec
    const fn dir_name(self) -> &'static str {
        match self {
            Self::Filter => "spec",
            other => other.name(),
        }
    }
}

/// Everything persisted about a run in `state.json`
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RunState {
    /// Run id: UTC `yyyymmdd-HHMMSS` plus 4 lowercase hex characters
    pub id: String,
    /// What is being rebuilt
    pub target: crate::target::Target,
    /// User choices for the run
    pub options: RunOptions,
    /// Stages finished so far
    #[serde(default)]
    pub completed: Vec<Stage>,
    /// Terms version accepted for this run
    pub terms_version: String,
    /// When the terms were accepted (RFC 3339 UTC); empty in runs saved before it was recorded
    #[serde(default)]
    pub terms_accepted_at: String,
    /// Attestations confirmed for this run
    #[serde(default)]
    pub attestations: Vec<crate::terms::Attestation>,
    /// When the run was created (RFC 3339 UTC)
    pub created_at: String,
    /// The person who signed off the audit report, once they have
    #[serde(default)]
    pub sign_off: Option<SignOff>,
}

/// A person's sign-off on the audit report
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SignOff {
    /// Name the person typed
    pub name: String,
    /// When they signed (RFC 3339 UTC)
    pub signed_at: String,
    /// The report hash they signed
    pub report_sha256: String,
}

impl RunState {
    /// State for a fresh run: a new id and creation time from one clock read, nothing completed,
    /// and the terms version taken from `acceptance`
    #[must_use]
    pub fn new(
        target: crate::target::Target,
        options: RunOptions,
        attestations: Vec<crate::terms::Attestation>,
        acceptance: &crate::terms::Acceptance,
    ) -> Self {
        let now = time::OffsetDateTime::now_utc();

        Self {
            id: id_at(now),
            target,
            options,
            completed: Vec::new(),
            terms_version: acceptance.version.clone(),
            terms_accepted_at: acceptance.accepted_at.clone(),
            attestations,
            created_at: crate::util::format_rfc3339(now),
            sign_off: None,
        }
    }
}

/// User choices for a run
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RunOptions {
    /// Mandatory new name for the rebuild
    pub new_name: String,
    /// SPDX license id for the rebuild
    pub license: String,
    /// Stack the rebuild uses
    pub stack: crate::stages::stacks::StackChoice,
    /// Optional behavior changes
    #[serde(default)]
    pub toggles: Vec<Toggle>,
    /// Sample data export from the original, used to build an importer
    #[serde(default)]
    pub sample_export: Option<PathBuf>,
    /// Model settings
    pub model: crate::model::ModelConfig,
    /// Extra names the clean spec must never contain, on top of the ones derived from the target
    #[serde(default)]
    pub extra_forbidden_names: Vec<String>,
    /// Marker strings planted in the study material; finding one in the clean spec fails Filter
    #[serde(default)]
    pub canaries: Vec<String>,
    /// Names exempt from the leak checks, for example a generic word that is also the target's name
    #[serde(default)]
    pub allowed_names: Vec<String>,
    /// Let Filter pass when the size cap trimmed the study material it compares against
    #[serde(default)]
    pub allow_partial_leak_corpus: bool,
    /// Most input plus output tokens the Build stage may use across all its passes; a default
    /// applies when unset
    #[serde(default)]
    pub max_build_tokens: Option<u64>,
    /// Most requests and navigations Verify sends to the original site in one run; a default
    /// applies when unset
    #[serde(default)]
    pub max_original_requests: Option<u32>,
}

/// Optional behavior changes applied to the rebuild
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Toggle {
    /// Strip all telemetry and analytics
    NoTelemetry,
    /// Work without network access
    Offline,
    /// Make every hosted dependency self-hostable
    SelfHost,
}

/// An open run folder at `<out>/.can-opener/runs/<run-id>/`
#[derive(Debug)]
pub struct Run {
    /// The run folder
    pub root: PathBuf,
    /// The persisted state
    pub state: RunState,
}

impl Run {
    /// A fresh run id: UTC `yyyymmdd-HHMMSS` plus 4 random lowercase hex characters
    #[must_use]
    pub fn new_id() -> String {
        id_at(time::OffsetDateTime::now_utc())
    }

    /// Create the run folder for `state.id` under `out` and persist the state
    ///
    /// # Errors
    ///
    /// Returns an error when the id is invalid, the run folder already exists, or it cannot be written
    pub fn create(out: &Path, state: RunState) -> crate::Result<Self> {
        let root = run_root(out, &state.id)?;
        std::fs::create_dir_all(runs_dir(out))?;
        // `create_dir` fails if the folder exists, so two runs never share an id
        std::fs::create_dir(&root)?;

        let run = Self { root, state };
        run.save()?;
        Ok(run)
    }

    /// Create the run folder like [`Run::create`], moving to a fresh id while `state.id` is taken
    ///
    /// # Errors
    ///
    /// Returns an error when the id is invalid, no free id is found, or the folder cannot be written
    pub fn create_new(out: &Path, mut state: RunState) -> crate::Result<Self> {
        const ATTEMPTS: usize = 16;

        for _ in 1..ATTEMPTS {
            match Self::create(out, state.clone()) {
                Err(crate::Error::Io(err)) if err.kind() == std::io::ErrorKind::AlreadyExists => {
                    state.id = Self::new_id();
                }
                result => return result,
            }
        }

        Self::create(out, state)
    }

    /// Open an existing run by id
    ///
    /// # Errors
    ///
    /// Returns an error when the id is invalid or the state cannot be read
    pub fn open(out: &Path, id: &str) -> crate::Result<Self> {
        let root = run_root(out, id)?;
        let bytes = std::fs::read(root.join(STATE_FILE))?;
        let state: RunState = serde_json::from_slice(&bytes)?;
        if state.id != id {
            return Err(crate::Error::InvalidRunId(format!(
                "{id}: folder holds the state of run {}",
                state.id
            )));
        }

        Ok(Self { root, state })
    }

    /// The newest run under `out`, if any (ids sort by creation time)
    ///
    /// # Errors
    ///
    /// Returns an error when the runs folder or the newest state cannot be read
    pub fn latest(out: &Path) -> crate::Result<Option<Self>> {
        let entries = match std::fs::read_dir(runs_dir(out)) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };

        let mut newest: Option<String> = None;
        for entry in entries {
            let entry = entry?;
            let Ok(name) = entry.file_name().into_string() else {
                continue;
            };
            if !is_run_id(&name) || !entry.path().join(STATE_FILE).is_file() {
                continue;
            }
            if newest.as_ref().is_none_or(|current| name > *current) {
                newest = Some(name);
            }
        }

        newest.map(|id| Self::open(out, &id)).transpose()
    }

    /// Output folder for `stage`, created on demand
    ///
    /// # Errors
    ///
    /// Returns an error when the folder cannot be created
    pub fn dir(&self, stage: Stage) -> crate::Result<PathBuf> {
        self.ensure_dir(stage.dir_name())
    }

    /// Folder for model transcripts, created on demand
    ///
    /// # Errors
    ///
    /// Returns an error when the folder cannot be created
    pub fn transcripts_dir(&self) -> crate::Result<PathBuf> {
        self.ensure_dir("transcripts")
    }

    /// Record `stage` as finished and persist; marking it twice is a no-op
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn mark_done(&mut self, stage: Stage) -> crate::Result<()> {
        if self.state.completed.contains(&stage) {
            return Ok(());
        }

        self.state.completed.push(stage);
        let saved = self.save();
        if saved.is_err() {
            // Keep memory in step with disk so a retry persists the stage
            self.state.completed.pop();
        }
        saved
    }

    /// Record `stage` as not finished and persist; unmarking an unfinished stage is a no-op
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn unmark_done(&mut self, stage: Stage) -> crate::Result<()> {
        if !self.state.completed.contains(&stage) {
            return Ok(());
        }

        let before = self.state.completed.clone();

        self.state.completed.retain(|done| *done != stage);

        let saved = self.save();

        if saved.is_err() {
            self.state.completed = before;
        }

        saved
    }

    /// Record `stage` and every later stage as not finished and persist
    ///
    /// A rerun of an earlier stage makes the outputs of the later ones stale. Stages that are not
    /// finished are left alone, so calling it again is a no-op
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn invalidate_from(&mut self, stage: Stage) -> crate::Result<()> {
        if !self.state.completed.iter().any(|done| *done >= stage) {
            return Ok(());
        }

        let before = self.state.completed.clone();
        let signed = self.state.sign_off.take();

        self.state.completed.retain(|done| *done < stage);

        let saved = self.save();

        if saved.is_err() {
            self.state.completed = before;
            self.state.sign_off = signed;
        }

        saved
    }

    /// Record the sign-off on the audit report and persist
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn record_sign_off(&mut self, sign_off: SignOff) -> crate::Result<()> {
        let before = self.state.sign_off.replace(sign_off);
        let saved = self.save();

        if saved.is_err() {
            self.state.sign_off = before;
        }

        saved
    }

    /// Record a confirmed attestation and persist; an earlier one of the same kind is replaced
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn record_attestation(
        &mut self,
        attestation: crate::terms::Attestation,
    ) -> crate::Result<()> {
        let before = self.state.attestations.clone();
        self.state
            .attestations
            .retain(|existing| existing.kind != attestation.kind);
        self.state.attestations.push(attestation);
        let saved = self.save();
        if saved.is_err() {
            self.state.attestations = before;
        }
        saved
    }

    /// Check that every attestation this run needs is on record
    ///
    /// The standard attestation is always needed, and the open source one when the Scout report
    /// says the target is open source. A finished Scout stage with a missing or unreadable report
    /// is an error, so a damaged run cannot skip the open source attestation
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Blocked`] when an attestation is missing or the Scout report
    /// cannot be read
    pub fn require_attested(&self) -> crate::Result<()> {
        use crate::terms::AttestationKind;

        let has = |kind: AttestationKind| self.state.attestations.iter().any(|a| a.kind == kind);

        if !has(AttestationKind::Standard) {
            return Err(crate::Error::Blocked(
                "the standard attestation is missing; resume the run to confirm it".to_owned(),
            ));
        }

        if !self.state.completed.contains(&Stage::Scout) {
            return Ok(());
        }

        let report = self
            .dir(Stage::Scout)
            .ok()
            .and_then(|dir| std::fs::read(dir.join("report.json")).ok())
            .and_then(|bytes| {
                serde_json::from_slice::<crate::stages::scout::ScoutReport>(&bytes).ok()
            })
            .ok_or_else(|| {
                crate::Error::Blocked(
                    "the scout report is missing or unreadable; run scout again".to_owned(),
                )
            })?;

        if report.is_open_source && !has(AttestationKind::OpenSourceTarget) {
            return Err(crate::Error::Blocked(
                "the open source target attestation is missing; resume the run to confirm it"
                    .to_owned(),
            ));
        }

        Ok(())
    }

    /// Forget the sign-off (a new audit report needs a new one) and persist; a no-op when unsigned
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn clear_sign_off(&mut self) -> crate::Result<()> {
        let Some(before) = self.state.sign_off.take() else {
            return Ok(());
        };
        let saved = self.save();

        if saved.is_err() {
            self.state.sign_off = Some(before);
        }

        saved
    }

    /// Change the stack choice and persist; any resolved stack from the old choice is dropped
    ///
    /// # Errors
    ///
    /// Returns an error when the state cannot be written
    pub fn set_stack(&mut self, stack: crate::stages::stacks::StackChoice) -> crate::Result<()> {
        if self.state.options.stack == stack {
            return Ok(());
        }
        let before = std::mem::replace(&mut self.state.options.stack, stack);
        let saved = self.save();
        if saved.is_err() {
            self.state.options.stack = before;
            return saved;
        }
        match std::fs::remove_file(self.stack_dir()?.join("resolved.json")) {
            Err(err) if err.kind() != std::io::ErrorKind::NotFound => Err(err.into()),
            _ => Ok(()),
        }
    }

    /// Whether every stage is done, a person signed off the audit report, and nothing the
    /// report covers has changed since: the report, its artifacts, and the rebuild folder are
    /// hashed again (see [`crate::audit::verify_signed`])
    #[must_use]
    pub fn is_complete(&self) -> bool {
        self.next_stage().is_none()
            && self.state.sign_off.is_some()
            && crate::audit::verify_signed(self).is_ok()
    }

    /// Folder for the resolved build stack (`resolved.json`), created on demand
    ///
    /// # Errors
    ///
    /// Returns an error when the folder cannot be created
    pub fn stack_dir(&self) -> crate::Result<PathBuf> {
        self.ensure_dir("stack")
    }

    /// Folder for Filter's working files (leak check report, reviewer notes), created on demand
    ///
    /// Kept apart from the clean spec folder, which holds only the section files
    ///
    /// # Errors
    ///
    /// Returns an error when the folder cannot be created
    pub fn filter_dir(&self) -> crate::Result<PathBuf> {
        self.ensure_dir("filter")
    }

    /// The first stage in pipeline order not yet finished
    #[must_use]
    pub fn next_stage(&self) -> Option<Stage> {
        Stage::ALL
            .into_iter()
            .find(|stage| !self.state.completed.contains(stage))
    }

    fn save(&self) -> crate::Result<()> {
        crate::util::write_json_atomic(&self.root.join(STATE_FILE), &self.state)
    }

    fn ensure_dir(&self, name: &str) -> crate::Result<PathBuf> {
        let dir = self.root.join(name);
        std::fs::create_dir_all(&dir)?;
        Ok(dir)
    }
}

fn runs_dir(out: &Path) -> PathBuf {
    out.join(".can-opener").join("runs")
}

/// The run folder for `id`, rejecting ids that could escape the runs folder
fn run_root(out: &Path, id: &str) -> crate::Result<PathBuf> {
    if !is_valid_id(id) {
        return Err(crate::Error::InvalidRunId(format!("{id:?}")));
    }

    Ok(runs_dir(out).join(id))
}

/// A run id for `at`: UTC `yyyymmdd-HHMMSS` plus 4 random lowercase hex characters
fn id_at(at: time::OffsetDateTime) -> String {
    use std::hash::BuildHasher as _;

    // `RandomState` is seeded randomly per process and per instance, enough for a collision suffix
    let suffix = std::hash::RandomState::new().hash_one(at.unix_timestamp_nanos()) & 0xffff;

    format!("{}-{suffix:04x}", crate::util::format_run_stamp(at))
}

/// Whether `id` has exactly the shape [`Run::new_id`] produces: `\d{8}-\d{6}-[0-9a-f]{4}`
fn is_run_id(id: &str) -> bool {
    let bytes = id.as_bytes();
    let digits = |range: std::ops::Range<usize>| bytes[range].iter().all(u8::is_ascii_digit);

    bytes.len() == 20
        && digits(0..8)
        && bytes[8] == b'-'
        && digits(9..15)
        && bytes[15] == b'-'
        && bytes[16..]
            .iter()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// Loose guard for any id used as a folder name: lowercase ASCII letters, digits, and inner hyphens
fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::{Run, RunOptions, RunState, STATE_FILE, Stage, Toggle, is_run_id};
    use crate::Error;
    use crate::model::ModelConfig;
    use crate::stages::stacks::StackChoice;
    use crate::target::Target;
    use crate::terms::{Acceptance, Attestation, AttestationKind, TERMS_VERSION};

    fn sample_options() -> RunOptions {
        RunOptions {
            new_name: "gizmo".to_owned(),
            license: "Apache-2.0".to_owned(),
            stack: StackChoice::Profile {
                id: "rust".to_owned(),
            },
            toggles: vec![Toggle::NoTelemetry, Toggle::SelfHost],
            sample_export: Some("export.json".into()),
            model: ModelConfig::default(),
            extra_forbidden_names: Vec::new(),
            canaries: Vec::new(),
            allowed_names: Vec::new(),
            allow_partial_leak_corpus: false,
            max_build_tokens: None,
            max_original_requests: None,
        }
    }

    fn sample_state(id: &str) -> RunState {
        RunState {
            id: id.to_owned(),
            target: Target::Repo {
                location: "https://github.com/acme/widget".to_owned(),
            },
            options: sample_options(),
            completed: Vec::new(),
            terms_version: TERMS_VERSION.to_owned(),
            terms_accepted_at: String::new(),
            attestations: vec![Attestation::confirm(AttestationKind::Standard)],
            created_at: "2026-12-17T15:30:00Z".to_owned(),
            sign_off: None,
        }
    }

    fn sample_acceptance() -> Acceptance {
        Acceptance {
            version: "2026-12-acme".to_owned(),
            accepted_at: "2026-12-01T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn stage_names_are_snake_case() {
        let names: Vec<&str> = Stage::ALL.iter().map(|stage| stage.name()).collect();

        assert_eq!(
            names,
            ["scout", "study", "filter", "build", "verify", "audit"]
        );
        assert_eq!(
            serde_json::to_value(Stage::Filter).unwrap(),
            Stage::Filter.name()
        );
    }

    #[test]
    fn toggles_serialize_as_kebab_case() {
        assert_eq!(
            serde_json::to_value(Toggle::NoTelemetry).unwrap(),
            "no-telemetry"
        );
        assert_eq!(serde_json::to_value(Toggle::SelfHost).unwrap(), "self-host");
    }

    #[test]
    fn new_id_is_timestamp_plus_hex() {
        let id = Run::new_id();
        let parts: Vec<&str> = id.split('-').collect();

        assert_eq!(parts.len(), 3, "{id}");
        assert_eq!(parts[0].len(), 8, "{id}");
        assert_eq!(parts[1].len(), 6, "{id}");
        assert_eq!(parts[2].len(), 4, "{id}");
        assert!(parts[0].bytes().all(|b| b.is_ascii_digit()), "{id}");
        assert!(parts[1].bytes().all(|b| b.is_ascii_digit()), "{id}");
        assert!(
            parts[2]
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
            "{id}"
        );
    }

    #[test]
    fn create_then_open_round_trips_state() {
        let out = tempfile::tempdir().unwrap();
        let state = sample_state("20261217-153000-ab12");

        let created = Run::create(out.path(), state.clone()).unwrap();
        let opened = Run::open(out.path(), "20261217-153000-ab12").unwrap();

        assert_eq!(
            created.root,
            out.path()
                .join(".can-opener")
                .join("runs")
                .join("20261217-153000-ab12")
        );
        assert_eq!(opened.root, created.root);
        assert_eq!(opened.state, state);
    }

    #[test]
    fn create_fails_when_run_dir_exists() {
        let out = tempfile::tempdir().unwrap();
        Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        assert!(Run::create(out.path(), sample_state("20261217-153000-ab12")).is_err());
    }

    #[test]
    fn create_rejects_path_like_ids() {
        let out = tempfile::tempdir().unwrap();

        for id in ["../escape", "", "a/b", "-x"] {
            assert!(
                matches!(
                    Run::create(out.path(), sample_state(id)),
                    Err(Error::InvalidRunId(_))
                ),
                "{id:?}"
            );
        }
        assert!(matches!(
            Run::open(out.path(), "../escape"),
            Err(Error::InvalidRunId(_))
        ));
    }

    #[test]
    fn open_rejects_state_recorded_under_another_id() {
        let out = tempfile::tempdir().unwrap();
        let run = Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();
        let moved = run.root.with_file_name("20261217-153000-cd34");
        std::fs::rename(&run.root, &moved).unwrap();

        assert!(matches!(
            Run::open(out.path(), "20261217-153000-cd34"),
            Err(Error::InvalidRunId(_))
        ));
    }

    #[test]
    fn run_id_pattern_is_exact() {
        assert!(is_run_id("20261217-153000-ab12"));
        for id in [
            "zz-not-a-run",
            "20261217-153000-AB12",
            "20261217-153000-ab1",
            "20261217-153000-ab123",
            "20261217-153000-gh12",
            "2026121-153000-ab12",
            "20261217-153000-ab12-extra",
        ] {
            assert!(!is_run_id(id), "{id:?}");
        }
        assert!(is_run_id(&Run::new_id()));
    }

    #[test]
    fn run_state_new_stamps_id_and_time_from_one_clock_read() {
        let acceptance = sample_acceptance();
        let attestations = vec![Attestation::confirm(AttestationKind::Standard)];
        let target = Target::Web {
            url: "https://app.example.com".to_owned(),
        };

        let state = RunState::new(
            target.clone(),
            sample_options(),
            attestations.clone(),
            &acceptance,
        );

        assert!(is_run_id(&state.id), "{}", state.id);
        // `20261217-153000` and `2026-12-17T15:30:00Z` carry the same digits
        let id_digits: String = state.id[..15]
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        let created_digits: String = state
            .created_at
            .chars()
            .filter(char::is_ascii_digit)
            .collect();
        assert_eq!(id_digits, created_digits);
        assert_eq!(state.target, target);
        assert_eq!(state.options, sample_options());
        assert_eq!(state.attestations, attestations);
        assert_eq!(state.terms_version, "2026-12-acme");
        assert_eq!(state.completed, []);
    }

    #[test]
    fn create_new_retries_with_a_fresh_id_on_collision() {
        let out = tempfile::tempdir().unwrap();
        let first = Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        let second = Run::create_new(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        assert_ne!(second.state.id, first.state.id);
        assert!(is_run_id(&second.state.id));
        assert_eq!(second.root.file_name().unwrap(), second.state.id.as_str());
        let reopened = Run::open(out.path(), &second.state.id).unwrap();
        assert_eq!(reopened.state, second.state);
        assert_eq!(
            Run::open(out.path(), &first.state.id).unwrap().state,
            first.state
        );
    }

    #[test]
    fn create_new_keeps_a_free_id() {
        let out = tempfile::tempdir().unwrap();

        let run = Run::create_new(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        assert_eq!(run.state.id, "20261217-153000-ab12");
    }

    #[test]
    fn missing_optional_fields_use_defaults() {
        let state: RunState = serde_json::from_value(serde_json::json!({
            "id": "20261217-153000-ab12",
            "target": { "kind": "web", "url": "https://app.example.com" },
            "options": {
                "new_name": "gizmo",
                "license": "MIT",
                "stack": { "kind": "mirror" },
                "model": {}
            },
            "terms_version": "2026-12-acme",
            "created_at": "2026-12-17T15:30:00Z"
        }))
        .unwrap();

        assert_eq!(state.completed, []);
        assert_eq!(state.attestations, []);
        assert_eq!(state.options.toggles, []);
        assert_eq!(state.options.sample_export, None);
        assert_eq!(state.options.model, ModelConfig::default());
    }

    #[test]
    fn save_leaves_no_tmp_file() {
        let out = tempfile::tempdir().unwrap();
        let mut run = Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        run.mark_done(Stage::Scout).unwrap();

        let names: Vec<_> = std::fs::read_dir(&run.root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, [STATE_FILE]);
    }

    #[test]
    fn mark_done_persists_is_idempotent_and_advances() {
        let out = tempfile::tempdir().unwrap();
        let mut run = Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        for stage in Stage::ALL {
            assert_eq!(run.next_stage(), Some(stage));
            run.mark_done(stage).unwrap();
            run.mark_done(stage).unwrap();

            let reopened = Run::open(out.path(), &run.state.id).unwrap();
            assert_eq!(reopened.state.completed, run.state.completed);
            assert_eq!(reopened.state.completed.last(), Some(&stage));
        }

        assert_eq!(run.state.completed, Stage::ALL);
        assert_eq!(run.next_stage(), None);
    }

    #[test]
    fn latest_picks_newest_run() {
        let out = tempfile::tempdir().unwrap();
        assert!(Run::latest(out.path()).unwrap().is_none());

        for id in [
            "20261217-153000-ab12",
            "20261218-090000-0000",
            "20261101-000000-ffff",
        ] {
            Run::create(out.path(), sample_state(id)).unwrap();
        }
        let runs = out.path().join(".can-opener").join("runs");
        let valid_state =
            std::fs::read(runs.join("20261218-090000-0000").join(STATE_FILE)).unwrap();
        for impostor in [
            "zz-not-a-run",
            "99999999-999999-ffff-extra",
            "99999999-999999-FFFF",
        ] {
            std::fs::create_dir(runs.join(impostor)).unwrap();
            std::fs::write(runs.join(impostor).join(STATE_FILE), &valid_state).unwrap();
        }
        std::fs::write(runs.join("99999999-999999-ffff"), "stray file").unwrap();

        let latest = Run::latest(out.path()).unwrap().unwrap();

        assert_eq!(latest.state.id, "20261218-090000-0000");
        assert_eq!(latest.root, runs.join("20261218-090000-0000"));
    }

    #[test]
    fn stage_dirs_are_created_on_demand() {
        let out = tempfile::tempdir().unwrap();
        let run = Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        let spec = run.dir(Stage::Filter).unwrap();
        let scout = run.dir(Stage::Scout).unwrap();
        let transcripts = run.transcripts_dir().unwrap();

        assert!(spec.ends_with("spec"));
        assert!(spec.is_dir());
        assert_eq!(scout, run.root.join("scout"));
        assert_eq!(transcripts, run.root.join("transcripts"));
        assert!(transcripts.is_dir());
    }

    #[test]
    fn invalidate_from_unmarks_that_stage_and_later_ones() {
        let dir = tempfile::tempdir().unwrap();
        let state = sample_state("20260101-000000-abcd");
        let mut run = Run::create(dir.path(), state).unwrap();

        for stage in [Stage::Scout, Stage::Study, Stage::Filter, Stage::Build] {
            run.mark_done(stage).unwrap();
        }

        run.invalidate_from(Stage::Filter).unwrap();

        assert_eq!(run.state.completed, vec![Stage::Scout, Stage::Study]);

        let reopened = Run::open(dir.path(), &run.state.id).unwrap();

        assert_eq!(reopened.state.completed, vec![Stage::Scout, Stage::Study]);

        run.invalidate_from(Stage::Filter).unwrap();
        run.invalidate_from(Stage::Scout).unwrap();

        assert_eq!(run.state.completed, Vec::<Stage>::new());
    }

    #[test]
    fn attestations_and_stack_choice_persist() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = Run::create(dir.path(), sample_state("20261217-153000-ab12")).unwrap();

        run.record_attestation(Attestation::confirm(AttestationKind::OpenSourceTarget))
            .unwrap();
        run.record_attestation(Attestation::confirm(AttestationKind::Standard))
            .unwrap();
        run.set_stack(StackChoice::Mirror).unwrap();

        let reopened = Run::open(dir.path(), "20261217-153000-ab12").unwrap();

        assert_eq!(reopened.state.attestations.len(), 2);
        assert_eq!(reopened.state.options.stack, StackChoice::Mirror);
    }

    fn attested_run(root: &std::path::Path, kinds: &[AttestationKind], scout: Option<bool>) -> Run {
        let mut state = sample_state("20261217-153000-abcd");

        state.attestations = kinds
            .iter()
            .map(|kind| Attestation::confirm(*kind))
            .collect();

        if let Some(open) = scout {
            state.completed = vec![Stage::Scout];
            crate::stages::scout::write_test_report(root, open);
        }

        Run {
            root: root.to_path_buf(),
            state,
        }
    }

    #[test]
    fn require_attested_needs_the_standard_attestation() {
        let dir = tempfile::tempdir().unwrap();
        let run = attested_run(dir.path(), &[], None);

        assert!(matches!(run.require_attested(), Err(Error::Blocked(_))));
    }

    #[test]
    fn require_attested_passes_for_a_closed_target() {
        let dir = tempfile::tempdir().unwrap();
        let run = attested_run(dir.path(), &[AttestationKind::Standard], Some(false));

        run.require_attested().unwrap();
    }

    #[test]
    fn require_attested_needs_the_open_source_one_for_an_open_target() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = attested_run(dir.path(), &[AttestationKind::Standard], Some(true));

        assert!(matches!(run.require_attested(), Err(Error::Blocked(_))));

        run.state
            .attestations
            .push(Attestation::confirm(AttestationKind::OpenSourceTarget));
        run.require_attested().unwrap();
    }

    #[test]
    fn require_attested_fails_closed_without_a_scout_report() {
        let dir = tempfile::tempdir().unwrap();
        let run = attested_run(dir.path(), &[AttestationKind::Standard], Some(true));

        std::fs::remove_file(dir.path().join("scout/report.json")).unwrap();
        assert!(matches!(run.require_attested(), Err(Error::Blocked(_))));
    }
}
