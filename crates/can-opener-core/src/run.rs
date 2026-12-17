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
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RunState {
    /// Run id: UTC `yyyymmdd-HHMMSS` plus 4 lowercase hex characters
    pub id: String,
    /// What is being rebuilt
    pub target: crate::target::Target,
    /// User choices for the run
    pub options: RunOptions,
    /// Stages finished so far
    pub completed: Vec<Stage>,
    /// Terms version accepted for this run
    pub terms_version: String,
    /// Attestations confirmed for this run
    pub attestations: Vec<crate::terms::Attestation>,
    /// When the run was created (RFC 3339 UTC)
    pub created_at: String,
}

/// User choices for a run
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RunOptions {
    /// Mandatory new name for the rebuild
    pub new_name: String,
    /// SPDX license id for the rebuild
    pub license: String,
    /// Stack the rebuild uses
    pub stack: crate::stages::stacks::StackChoice,
    /// Optional behavior changes
    pub toggles: Vec<Toggle>,
    /// Sample data export from the original, used to build an importer
    pub sample_export: Option<PathBuf>,
    /// Model settings
    pub model: crate::model::ModelConfig,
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
        use std::hash::BuildHasher as _;

        let now = time::OffsetDateTime::now_utc();
        let stamp = format!(
            "{:04}{:02}{:02}-{:02}{:02}{:02}",
            now.year(),
            u8::from(now.month()),
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        // `RandomState` is seeded randomly per process and per instance, enough for a collision suffix
        let suffix = std::hash::RandomState::new().hash_one(now.unix_timestamp_nanos()) & 0xffff;

        format!("{stamp}-{suffix:04x}")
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

    /// Open an existing run by id
    ///
    /// # Errors
    ///
    /// Returns an error when the id is invalid or the state cannot be read
    pub fn open(out: &Path, id: &str) -> crate::Result<Self> {
        let root = run_root(out, id)?;
        let bytes = std::fs::read(root.join(STATE_FILE))?;
        let state = serde_json::from_slice(&bytes)?;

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
            if !is_valid_id(&name) || !entry.path().join(STATE_FILE).is_file() {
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
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("invalid run id {id:?}"),
        )
        .into());
    }

    Ok(runs_dir(out).join(id))
}

/// Run ids are lowercase ASCII letters, digits, and inner hyphens
fn is_valid_id(id: &str) -> bool {
    !id.is_empty()
        && !id.starts_with('-')
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-')
}

#[cfg(test)]
mod tests {
    use super::{Run, RunOptions, RunState, STATE_FILE, Stage, Toggle};
    use crate::model::ModelConfig;
    use crate::stages::stacks::StackChoice;
    use crate::target::Target;
    use crate::terms::{Attestation, AttestationKind, TERMS_VERSION};

    fn sample_state(id: &str) -> RunState {
        RunState {
            id: id.to_owned(),
            target: Target::Repo {
                location: "https://github.com/acme/widget".to_owned(),
            },
            options: RunOptions {
                new_name: "gizmo".to_owned(),
                license: "Apache-2.0".to_owned(),
                stack: StackChoice::Profile {
                    id: "rust".to_owned(),
                },
                toggles: vec![Toggle::NoTelemetry, Toggle::SelfHost],
                sample_export: Some("export.json".into()),
                model: ModelConfig::default(),
            },
            completed: Vec::new(),
            terms_version: TERMS_VERSION.to_owned(),
            attestations: vec![Attestation::confirm(AttestationKind::Standard)],
            created_at: "2026-12-17T15:30:00Z".to_owned(),
        }
    }

    fn json(state: &RunState) -> serde_json::Value {
        serde_json::to_value(state).unwrap()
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
        assert_eq!(json(&opened.state), json(&state));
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

        assert!(Run::create(out.path(), sample_state("../escape")).is_err());
        assert!(Run::create(out.path(), sample_state("")).is_err());
        assert!(Run::open(out.path(), "../escape").is_err());
    }

    #[test]
    fn save_leaves_no_tmp_file() {
        let out = tempfile::tempdir().unwrap();
        let mut run = Run::create(out.path(), sample_state("20261217-153000-ab12")).unwrap();

        run.mark_done(Stage::Scout).unwrap();

        assert!(run.root.join(STATE_FILE).exists());
        assert!(!run.root.join("state.json.tmp").exists());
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
        std::fs::create_dir(runs.join("zz-not-a-run")).unwrap();
        std::fs::write(runs.join("99999999-999999-ffff"), "stray file").unwrap();

        let latest = Run::latest(out.path()).unwrap().unwrap();

        assert_eq!(latest.state.id, "20261218-090000-0000");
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
}
