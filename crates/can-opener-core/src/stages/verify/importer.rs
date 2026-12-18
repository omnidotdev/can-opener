//! The importer check: load a sample export into the rebuild and count what arrived
//!
//! The sample is the user's own data from the original, so it stays out of reach of every model:
//! it is copied into a fresh folder, mounted read-only at `/sample` in a sandbox of its own that
//! no agent uses and that has no network at all (model-written code runs next to the sample, and
//! its dependencies must already be installed by the build step), and nothing the importer prints is ever sent to the Build agent. The report
//! holds only the outcome, exit code, and counts

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::Hosting;
use super::host::{HostState, ImporterPlan, ImporterRun};
use crate::run::Run;
use crate::stages::build::SandboxFactory;
use crate::stages::build::manifest::{AppManifest, MANIFEST_FILE};
use crate::stages::stacks::ResolvedStack;
use crate::{Error, Result};

/// Most files and bytes a sample may hold
const MAX_FILES: usize = 10_000;
const MAX_BYTES: u64 = 256 * 1024 * 1024;

/// How the importer check ended
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ImporterStatus {
    /// No sample export was given
    Skipped,
    /// The build has no importer to run
    ImporterMissing,
    /// The app did not start, or the importer exited with an error
    Failed,
    /// The importer ran, but the stored count could not be compared
    Unverified,
    /// The importer's count and the stored count agree
    Verified,
    /// The importer's count and the stored count differ
    CountMismatch,
}

/// `<run>/verify/importer.json`
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ImporterReport {
    /// How the check ended
    pub status: ImporterStatus,
    /// Why, when it did not verify
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// Records the importer said it loaded
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub imported: Option<u64>,
    /// Records the app reported storing afterwards
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stored: Option<u64>,
    /// Importer exit code
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importer_exit: Option<i32>,
}

impl ImporterReport {
    fn new(status: ImporterStatus, reason: impl Into<String>) -> Self {
        Self {
            status,
            reason: Some(reason.into()),
            imported: None,
            stored: None,
            importer_exit: None,
        }
    }
}

/// What the check needs from the stage
pub(super) struct Inputs<'a> {
    pub factory: &'a dyn SandboxFactory,
    pub hosting: &'a Hosting,
    pub stack: &'a ResolvedStack,
    pub spec_dir: &'a Path,
    pub build: &'a Path,
    /// Where the throwaway copy of the build is made, inside the run
    pub work: &'a Path,
}

/// Check that a sample export fails fast when it cannot be used
///
/// # Errors
///
/// Returns [`Error::Stage`] when the sample is missing, a link, or neither a file nor a folder
pub(super) fn check_sample(sample: &Path) -> Result<()> {
    let meta =
        std::fs::symlink_metadata(sample).map_err(|_| stage("the sample export does not exist"))?;

    let kind = meta.file_type();

    if kind.is_symlink() {
        return Err(stage("the sample export is a symlink, which is refused"));
    }

    if !kind.is_file() && !kind.is_dir() {
        return Err(stage(
            "the sample export must be a regular file or a folder, not a device or a pipe",
        ));
    }

    Ok(())
}

/// Run the importer check
pub(super) async fn check(run: &Run, inputs: &Inputs<'_>) -> Result<ImporterReport> {
    let Some(sample) = &run.state.options.sample_export else {
        return Ok(ImporterReport::new(
            ImporterStatus::Skipped,
            "no sample export was given",
        ));
    };

    let manifest = match AppManifest::load(inputs.build) {
        Ok(Some(manifest)) => manifest,
        Ok(None) => {
            return Ok(ImporterReport::new(
                ImporterStatus::ImporterMissing,
                format!("{MANIFEST_FILE} is missing"),
            ));
        }
        Err(message) => {
            return Ok(ImporterReport::new(
                ImporterStatus::ImporterMissing,
                format!("{MANIFEST_FILE} is invalid: {message}"),
            ));
        }
    };
    let Some(importer_cmd) = manifest.importer_cmd.clone() else {
        return Ok(ImporterReport::new(
            ImporterStatus::ImporterMissing,
            format!("{MANIFEST_FILE} has no importer_cmd"),
        ));
    };

    let copy = tempfile::Builder::new()
        .prefix("canopener-sample-")
        .tempdir()?;

    copy_sample(sample, copy.path())?;

    // The importer writes the user's data into /work, so it gets a throwaway copy of the build
    // and the real build folder never holds any of it
    let work = WorkCopy::make(inputs.build, inputs.work)?;

    let sandbox: std::sync::Arc<dyn crate::stages::build::BuildSandbox> = std::sync::Arc::from(
        inputs
            .factory
            .start_with_sample(
                &run.state.id,
                inputs.stack,
                inputs.spec_dir,
                work.path(),
                copy.path(),
            )
            .await?,
    );
    let host = (inputs.hosting)(std::sync::Arc::clone(&sandbox));
    let ran = host
        .run_importer(
            &manifest,
            &ImporterPlan {
                importer_cmd,
                count_cmd: manifest.count_cmd.clone(),
                count_path: manifest.count_path.clone(),
            },
        )
        .await;
    let torn = sandbox.teardown().await;
    let ran = ran?;

    torn?;

    Ok(judge(&ran, &manifest))
}

/// A copy of the build folder that is removed when it goes out of scope
pub(super) struct WorkCopy<'a>(&'a Path);

impl<'a> WorkCopy<'a> {
    /// Copy `build` to `dst`, skipping symlinks
    pub(super) fn make(build: &Path, dst: &'a Path) -> Result<Self> {
        let _ = std::fs::remove_dir_all(dst);

        std::fs::create_dir_all(dst)?;

        // Constructed first, so a failed copy is removed as well
        let guard = Self(dst);

        copy_build(build, dst)?;

        Ok(guard)
    }

    pub(super) const fn path(&self) -> &Path {
        self.0
    }
}

impl Drop for WorkCopy<'_> {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0);
    }
}

/// Copy a build folder, leaving out symlinks and anything that is not a file or a folder
fn copy_build(src: &Path, dst: &Path) -> Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let kind = std::fs::symlink_metadata(&path)?.file_type();

        if kind.is_dir() {
            std::fs::create_dir(&target)?;
            copy_build(&path, &target)?;
        } else if kind.is_file() {
            std::fs::copy(&path, &target)?;
        }
    }

    Ok(())
}

/// Read what an importer run says
pub(super) fn judge(ran: &ImporterRun, manifest: &AppManifest) -> ImporterReport {
    match ran.state {
        HostState::NoCurl => {
            return ImporterReport::new(
                ImporterStatus::Unverified,
                "the stack image has no HTTP client, so the app could not be started to import",
            );
        }
        HostState::Down => {
            return ImporterReport::new(
                ImporterStatus::Failed,
                "the app did not answer its health path in time, or it exited",
            );
        }
        HostState::PortBusy => {
            return ImporterReport::new(
                ImporterStatus::Failed,
                "something already answered on the app's port before the app started",
            );
        }
        HostState::Ran => {}
    }

    let mut report = ImporterReport {
        status: ImporterStatus::Unverified,
        reason: None,
        imported: imported(&ran.importer_out),
        stored: None,
        importer_exit: ran.importer_exit,
    };

    match ran.importer_exit {
        Some(0) => {}
        // The importer runs with no network, so a package the build step did not install cannot
        // be fetched, and the check is not possible rather than failed
        Some(code) if code != 124 && needs_network(&ran.importer_out) => {
            report.reason = Some(
                "the importer needs something that was not installed by the build step, and the \
                 import check has no network, so it could not be run"
                    .to_owned(),
            );

            return report;
        }
        Some(124) => {
            report.status = ImporterStatus::Failed;
            report.reason = Some("the importer timed out".to_owned());

            return report;
        }
        Some(code) => {
            report.status = ImporterStatus::Failed;
            report.reason = Some(format!("the importer exited with status {code}"));

            return report;
        }
        None => {
            report.status = ImporterStatus::Failed;
            report.reason = Some("the importer did not run to the end".to_owned());

            return report;
        }
    }

    report.stored = if manifest.count_cmd.is_some() && ran.count_exit == Some(0) {
        last_integer(&ran.count_out)
    } else if let Some((200..=299, body)) = &ran.count_http {
        count_field(body)
    } else {
        None
    };

    match (report.imported, report.stored) {
        (Some(a), Some(b)) if a == b => report.status = ImporterStatus::Verified,
        (Some(a), Some(b)) => {
            report.status = ImporterStatus::CountMismatch;
            report.reason = Some(format!(
                "the importer reported {a} records, the app stores {b}"
            ));
        }
        (None, _) => {
            report.reason =
                Some("the importer did not print a last line `imported: <n>`".to_owned());
        }
        (Some(_), None) => {
            report.reason = Some(
                "the app gave no stored count (count_cmd or count_path in can-opener.json)"
                    .to_owned(),
            );
        }
    }

    report
}

/// Whether importer output says a dependency or host could not be reached
fn needs_network(out: &str) -> bool {
    let out = out.to_ascii_lowercase();

    [
        "modulenotfounderror",
        "no module named",
        "cannot find module",
        "cannot find package",
        "could not resolve host",
        "temporary failure in name resolution",
        "network is unreachable",
        "getaddrinfo",
        "enotfound",
        "no matching package",
        "failed to fetch",
        "failed to download",
    ]
    .iter()
    .any(|marker| out.contains(marker))
}

static IMPORTED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?im)^\s*imported:\s*(\d+)\s*$").expect("imported pattern is valid")
});

static COUNT_FIELD: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""count"\s*:\s*(\d+)"#).expect("count pattern is valid"));

fn imported(out: &str) -> Option<u64> {
    IMPORTED
        .captures_iter(out)
        .last()
        .and_then(|c| c[1].parse().ok())
}

fn last_integer(out: &str) -> Option<u64> {
    out.lines()
        .rev()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .and_then(|line| line.parse().ok())
}

fn count_field(body: &str) -> Option<u64> {
    COUNT_FIELD.captures(body).and_then(|c| c[1].parse().ok())
}

/// Copy the sample (a file or a folder) into `dst`, refusing links and anything over the caps
fn copy_sample(src: &Path, dst: &Path) -> Result<()> {
    let mut files = 0;
    let mut bytes = 0;
    let meta = std::fs::symlink_metadata(src)?;

    if meta.is_file() {
        let name = src
            .file_name()
            .ok_or_else(|| stage("the sample has no name"))?;

        copy_file(src, &dst.join(name), &mut files, &mut bytes)?;
    } else {
        copy_dir(src, dst, &mut files, &mut bytes)?;
    }

    open_up(dst)?;

    Ok(())
}

fn copy_dir(src: &Path, dst: &Path, files: &mut usize, bytes: &mut u64) -> Result<()> {
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let path = entry.path();
        let target = dst.join(entry.file_name());
        let kind = std::fs::symlink_metadata(&path)?.file_type();

        if kind.is_symlink() {
            return Err(stage(format!(
                "the sample holds a symlink ({}), which is refused",
                path.display()
            )));
        }

        if kind.is_dir() {
            std::fs::create_dir(&target)?;
            copy_dir(&path, &target, files, bytes)?;
        } else if kind.is_file() {
            copy_file(&path, &target, files, bytes)?;
        }
    }

    Ok(())
}

fn copy_file(src: &Path, dst: &Path, files: &mut usize, bytes: &mut u64) -> Result<()> {
    *files += 1;
    *bytes += std::fs::metadata(src)?.len();

    if *files > MAX_FILES || *bytes > MAX_BYTES {
        return Err(stage(format!(
            "the sample is larger than {MAX_FILES} files or {} MB",
            MAX_BYTES / (1024 * 1024)
        )));
    }

    std::fs::copy(src, dst)?;

    Ok(())
}

/// Make the copy readable by the builder's user, whichever it is
#[cfg(unix)]
fn open_up(root: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    for entry in std::fs::read_dir(root)? {
        let path = entry?.path();
        let is_dir = std::fs::symlink_metadata(&path)?.is_dir();

        std::fs::set_permissions(
            &path,
            std::fs::Permissions::from_mode(if is_dir { 0o755 } else { 0o644 }),
        )?;

        if is_dir {
            open_up(&path)?;
        }
    }

    std::fs::set_permissions(root, std::fs::Permissions::from_mode(0o755))?;

    Ok(())
}

#[cfg(not(unix))]
fn open_up(_root: &Path) -> Result<()> {
    Ok(())
}

fn stage(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: "verify",
        reason: reason.into(),
    }
}
