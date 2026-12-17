//! Build stage: a fresh agent writes the app from the clean spec alone
//!
//! The Build agent gets the filtered spec, the resolved stack, and the run's options, never the
//! target, the study folder, the raw spec, or any name or location of the original. It writes
//! into `<run>/build/` and runs commands in the build sandbox. Afterwards the stage runs the
//! tests once more, checks which features have a test, writes the license and community files,
//! and checks the output for the original's names and planted canaries

pub mod post;
mod tools;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use regex::Regex;
use serde_json::json;

use crate::agent::Agent;
use crate::audit::leak::{self, LeakFinding};
use crate::model::{Effort, Provider, Usage};
use crate::run::{Run, Stage, Toggle};
use crate::sandbox::{ExecResult, Sandbox};
use crate::stages::filter;
use crate::stages::spec::Spec;
use crate::stages::stacks::{self, ResolvedStack};
use crate::util::{now_rfc3339, sha256_hex, write_json_atomic};
use crate::{Error, Result};

const SYSTEM_PROMPT: &str = include_str!("prompts/build.md");

/// Most fix rounds after the first pass
const MAX_FIX_ROUNDS: usize = 2;

/// Most requests the Build agent may send in one call
const MAX_TURNS: usize = 600;

/// Marker the reviewer's approval is saved in, relative to the filter working folder
const APPROVAL_FILE: &str = "REVIEW.approved";

/// Report written next to the build folder
const REPORT_FILE: &str = "build-report.json";

/// Leak check result written next to the build folder
const LEAK_FILE: &str = "build-leak-check.json";

/// Largest text file read for the checks, in bytes
const MAX_TEXT_BYTES: u64 = 1024 * 1024;

/// Most text read in total, in bytes
const MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;

/// Most findings shown to the agent in one fix task
const MAX_SHOWN_FINDINGS: usize = 50;

/// Folders left out of the checks at any depth
const SKIPPED_DIRS: [&str; 7] = [
    "node_modules",
    ".git",
    "target",
    "dist",
    "vendor",
    ".venv",
    "__pycache__",
];

/// A sandbox as the Build stage uses it
#[async_trait::async_trait]
pub trait BuildSandbox: Send + Sync {
    /// Run a shell command in the build folder
    ///
    /// # Errors
    ///
    /// Returns an error when the command could not run
    async fn exec(&self, command: &str, timeout: std::time::Duration) -> Result<ExecResult>;

    /// Remove everything the sandbox created
    ///
    /// # Errors
    ///
    /// Returns an error when cleanup failed
    async fn teardown(&self) -> Result<()>;
}

#[async_trait::async_trait]
impl BuildSandbox for Sandbox {
    async fn exec(&self, command: &str, timeout: std::time::Duration) -> Result<ExecResult> {
        Self::exec(self, command, timeout).await
    }

    async fn teardown(&self) -> Result<()> {
        Self::teardown(self).await
    }
}

/// Starts the sandbox of a run
#[async_trait::async_trait]
pub trait SandboxFactory: Send + Sync {
    /// Start a sandbox for `run_id` with the filtered spec and an empty build folder
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox cannot start
    async fn start(
        &self,
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
    ) -> Result<Box<dyn BuildSandbox>>;
}

/// The production factory: a Docker sandbox with registry-only egress
#[derive(Debug, Clone, Copy, Default)]
pub struct DockerSandboxFactory;

#[async_trait::async_trait]
impl SandboxFactory for DockerSandboxFactory {
    async fn start(
        &self,
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
    ) -> Result<Box<dyn BuildSandbox>> {
        Ok(Box::new(
            Sandbox::start(run_id, stack, spec_dir, build_dir).await?,
        ))
    }
}

/// What the Build stage produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuildOutcome {
    /// Whether the final test run passed
    pub tests_passed: bool,
    /// Features in the spec with no test that names them
    pub missing_feature_tests: Vec<String>,
    /// Files in the build folder
    pub files: usize,
    /// Fix rounds used after the first pass for names or markers in the output
    pub leak_rounds: usize,
    /// Model usage summed over the stage
    pub usage: Usage,
}

/// The test run recorded in `build-report.json`
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TestsReport {
    /// Command that ran
    pub command: String,
    /// Whether it exited with 0
    pub passed: bool,
    /// Exit code, -1 when the command timed out
    pub exit_code: i32,
    /// Whether it timed out
    pub timed_out: bool,
}

/// What `<run>/build-report.json` holds
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct BuildReport {
    /// The final test run
    pub tests: TestsReport,
    /// Feature ids with no test naming them
    pub missing_feature_tests: Vec<String>,
    /// Features in the spec
    pub features: usize,
    /// Files in the build folder
    pub files: usize,
    /// Symlinks and hard-linked files the sandbox saw in the build folder at the end
    pub unsafe_entries: usize,
    /// What the symlink scan of the finished build folder said, when it found something
    pub unsafe_scan: Option<String>,
    /// Toggles the run applied
    pub toggles: Vec<Toggle>,
    /// The resolved stack
    pub stack_summary: String,
    /// Fix rounds used for names or markers in the output
    pub leak_rounds: usize,
    /// Files the post-step wrote
    pub post_files: Vec<String>,
}

/// Record that a person reviewed the items the Filter stage left in `REVIEW.md`
///
/// The approval is tied to the notes as they are now: if Filter runs again or the notes change,
/// the approval no longer counts
///
/// # Errors
///
/// Returns [`Error::Stage`] when `name` is empty, and an I/O error when the approval cannot be
/// written
pub fn approve_review(run: &Run, name: &str) -> Result<()> {
    let name = name.trim();

    if name.is_empty() {
        return Err(stage_error("a name is needed to approve the review"));
    }

    let work = run.filter_dir()?;

    write_json_atomic(
        &work.join(APPROVAL_FILE),
        &json!({
            "name": name,
            "at": now_rfc3339(),
            "notes_sha256": notes_hash(&work),
        }),
    )
}

/// Whether the current review notes were approved
fn review_approved(work: &Path) -> bool {
    let Ok(bytes) = std::fs::read(work.join(APPROVAL_FILE)) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };

    value["notes_sha256"].as_str() == Some(notes_hash(work).as_str())
        && value["name"].as_str().is_some_and(|name| !name.is_empty())
}

fn notes_hash(work: &Path) -> String {
    let notes = std::fs::read(work.join(leak::REVIEW_FILE)).unwrap_or_default();

    sha256_hex(&notes)
}

/// Build the app from the clean spec
///
/// Needs Filter done, and its review notes approved (see [`approve_review`]) when it left any.
/// Clears `<run>/build/`, starts a sandbox, and runs the Build agent on the clean spec and the
/// resolved stack alone. Names and planted markers found in the output go back to the same
/// agent, up to twice. Then the test command runs once more, features with no test naming them
/// are recorded, the post-step writes the license and community files, and
/// `<run>/build-report.json` is written. Test failures do not block the stage (Verify judges
/// parity); the stage is done when the agent finished, the output is free of names and markers,
/// and the post-step succeeded. The sandbox is always torn down
///
/// # Errors
///
/// Returns [`Error::Stage`] when Filter is not done, the review is not approved, or names remain
/// in the output after the last fix round, and any sandbox, provider, or I/O error
pub async fn run(
    run: &mut Run,
    provider: &dyn Provider,
    sandbox_factory: &dyn SandboxFactory,
) -> Result<BuildOutcome> {
    if !run.state.completed.contains(&Stage::Filter) {
        return Err(stage_error("Filter is not done; run it first"));
    }

    let work = run.filter_dir()?;

    if filter::needs_review(run)? && !review_approved(&work) {
        return Err(stage_error(
            "the Filter stage left items for review; review them and approve the review first",
        ));
    }

    let stack_path = run.stack_dir()?.join("resolved.json");
    let stack = if stack_path.is_file() {
        ResolvedStack::load(&stack_path)?
    } else {
        stacks::resolve(run, Some(provider)).await?
    };

    stack.validate()?;
    run.invalidate_from(Stage::Build)?;

    let build = run.dir(Stage::Build)?;

    clear_build(run, &build)?;

    let spec_dir = run.dir(Stage::Filter)?;
    let sandbox: Arc<dyn BuildSandbox> = Arc::from(
        sandbox_factory
            .start(&run.state.id, &stack, &spec_dir, &build)
            .await?,
    );
    let result = build_inner(run, provider, &sandbox, &stack, &spec_dir, &build).await;
    let torn = sandbox.teardown().await;

    match (result, torn) {
        (Ok(outcome), Ok(())) => {
            run.mark_done(Stage::Build)?;

            Ok(outcome)
        }
        (Ok(_), Err(error)) | (Err(error), _) => Err(error),
    }
}

async fn build_inner(
    run: &Run,
    provider: &dyn Provider,
    sandbox: &Arc<dyn BuildSandbox>,
    stack: &ResolvedStack,
    spec_dir: &Path,
    build: &Path,
) -> Result<BuildOutcome> {
    let spec = Spec::read(spec_dir)?;
    let features = spec.features();
    let names = leak::forbidden_names(run)?;
    let canaries = run.state.options.canaries.clone();
    let unsafe_seen = Arc::new(AtomicUsize::new(0));

    let mut agent = Agent::new(
        Stage::Build,
        provider,
        system_prompt(run, stack),
        tools::tools(
            spec_dir.to_path_buf(),
            build.to_path_buf(),
            Arc::clone(sandbox),
            Arc::clone(&unsafe_seen),
        ),
        Effort::High,
        run.transcripts_dir()?,
    )?;

    agent.max_turns = MAX_TURNS;

    let name = one_line(&run.state.options.new_name);
    let mut conversation = agent.conversation();
    let mut usage = agent
        .continue_with(
            &mut conversation,
            &format!("Build {name} from the spec. Start by reading every section."),
        )
        .await?
        .usage;
    let leak_path = run.root.join(LEAK_FILE);
    let mut rounds = 0;

    loop {
        let findings = leak::check_texts(&text_files(build).texts, &names, &canaries);

        write_json_atomic(
            &leak_path,
            &json!({ "findings": findings, "rounds": rounds }),
        )?;

        if findings.is_empty() {
            break;
        }

        if rounds >= MAX_FIX_ROUNDS {
            return Err(stage_error(format!(
                "the build output still holds the original's names or planted markers after \
                 {MAX_FIX_ROUNDS} fix rounds ({}); details in {}",
                leak::count_kinds(&findings),
                leak_path.display()
            )));
        }

        rounds += 1;

        let outcome = agent
            .continue_with(&mut conversation, &fix_task(&findings))
            .await?;

        usage.input_tokens += outcome.usage.input_tokens;
        usage.output_tokens += outcome.usage.output_tokens;
        usage.cache_read_input_tokens += outcome.usage.cache_read_input_tokens;
        usage.cache_creation_input_tokens += outcome.usage.cache_creation_input_tokens;
    }

    let tested = sandbox.exec(&stack.test_cmd, tools::RUN_TIMEOUT).await?;
    let tests = TestsReport {
        command: stack.test_cmd.clone(),
        passed: tested.exit_code == 0 && !tested.timed_out,
        exit_code: tested.exit_code,
        timed_out: tested.timed_out,
    };
    let collected = text_files(build);
    let missing = missing_feature_tests(
        &features
            .iter()
            .map(|feature| feature.id.as_str())
            .collect::<Vec<_>>(),
        &collected.texts,
    );
    let post = post::write_post_files(run)?;
    let files = text_files(build).files;
    let scan = Sandbox::scan_build_dir(build).err().map(|e| e.to_string());

    unsafe_seen.fetch_max(tested.unsafe_entries, Ordering::SeqCst);

    write_json_atomic(
        &run.root.join(REPORT_FILE),
        &BuildReport {
            tests: tests.clone(),
            missing_feature_tests: missing.clone(),
            features: features.len(),
            files,
            unsafe_entries: unsafe_seen.load(Ordering::SeqCst),
            unsafe_scan: scan,
            toggles: run.state.options.toggles.clone(),
            stack_summary: stack.summary.clone(),
            leak_rounds: rounds,
            post_files: post.files_written,
        },
    )?;

    Ok(BuildOutcome {
        tests_passed: tests.passed,
        missing_feature_tests: missing,
        files,
        leak_rounds: rounds,
        usage,
    })
}

/// Feature ids that no text file names with an `F<n>` token
fn missing_feature_tests(ids: &[&str], texts: &[(String, String)]) -> Vec<String> {
    let token = Regex::new(r"(?:^|[^A-Z0-9])F(\d+)").expect("feature token pattern is valid");
    let mut found = std::collections::HashSet::new();

    for (_, text) in texts {
        for captures in token.captures_iter(text) {
            found.insert(format!("F{}", &captures[1]));
        }
    }

    ids.iter()
        .filter(|id| !found.contains(**id))
        .map(|id| (*id).to_owned())
        .collect()
}

fn fix_task(findings: &[LeakFinding]) -> String {
    let shown = &findings[..findings.len().min(MAX_SHOWN_FINDINGS)];
    let more = findings.len() - shown.len();
    let mut task = format!(
        "The automated checks found text in the files you wrote that must not be there: a \
         name belonging to another product, or a planted marker. A name or marker is shown as a \
         placeholder. Rewrite every affected file so it uses your own wording and your own \
         product name, and run the tests again.\n\n{}",
        leak::summarize(shown)
    );

    if more > 0 {
        let _ = write!(task, "\n\nand {more} more");
    }

    task
}

fn system_prompt(run: &Run, stack: &ResolvedStack) -> String {
    let options = &run.state.options;
    let mut prompt = SYSTEM_PROMPT.to_owned();

    prompt.push_str("\n# This build\n\n");
    let _ = write!(
        prompt,
        "Product name: {}\n\nStack: {}\n\nTest command: `{}`\n\nStack guidance:\n\n{}\n\n",
        one_line(&options.new_name),
        stack.summary,
        stack.test_cmd,
        stack.guidance
    );
    prompt.push_str("Toggles:\n\n");

    if options.toggles.is_empty() {
        prompt.push_str("- none\n");
    }

    for toggle in &options.toggles {
        prompt.push_str(match toggle {
            Toggle::NoTelemetry => {
                "- no-telemetry: no analytics, telemetry, error beacons, or third-party \
                 tracking of any kind\n"
            }
            Toggle::Offline => {
                "- offline: no runtime network calls except to the app's own backend; bundle \
                 every asset, font, and script\n"
            }
            Toggle::SelfHost => {
                "- self-host: `docker compose up` must work; ship a `docker-compose.yml` and \
                 an `.env.example`\n"
            }
        });
    }

    prompt
}

/// Text files of a build folder, for the checks
struct Collected {
    texts: Vec<(String, String)>,
    files: usize,
}

/// Read the regular text files under `build`, skipping dependency folders, symlinks, hard-linked
/// files, binaries, very large files, and the license files the post-step owns
fn text_files(build: &Path) -> Collected {
    let mut collected = Collected {
        texts: Vec::new(),
        files: 0,
    };
    let mut total = 0_usize;
    let mut pending = vec![build.to_path_buf()];

    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        let mut entries: Vec<_> = entries.flatten().collect();

        entries.sort_by_key(std::fs::DirEntry::file_name);

        for entry in entries {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                continue;
            };
            let kind = meta.file_type();

            if kind.is_dir() {
                let name = entry.file_name().to_string_lossy().to_lowercase();

                if !SKIPPED_DIRS.contains(&name.as_str()) {
                    pending.push(path);
                }

                continue;
            }

            if !kind.is_file() {
                continue;
            }

            collected.files += 1;

            let relative = path
                .strip_prefix(build)
                .unwrap_or(&path)
                .to_string_lossy()
                .replace('\\', "/");

            if tools::is_owned(&relative)
                || meta.len() > MAX_TEXT_BYTES
                || usize::try_from(meta.len()).is_ok_and(|len| total + len > MAX_TOTAL_BYTES)
                || hard_linked(&meta)
            {
                continue;
            }

            let Ok(bytes) = std::fs::read(&path) else {
                continue;
            };

            if bytes.iter().take(8192).any(|byte| *byte == 0) {
                continue;
            }

            total += bytes.len();
            collected
                .texts
                .push((relative, String::from_utf8_lossy(&bytes).into_owned()));
        }
    }

    collected
}

#[cfg(unix)]
fn hard_linked(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt as _;

    meta.nlink() > 1
}

#[cfg(not(unix))]
fn hard_linked(_meta: &std::fs::Metadata) -> bool {
    false
}

/// Empty `build` and remove the old report, after confirming the folder is inside the run
fn clear_build(run: &Run, build: &Path) -> Result<()> {
    let root: PathBuf = std::fs::canonicalize(&run.root)?;
    let target = std::fs::canonicalize(build)?;

    if target == root || !target.starts_with(&root) {
        return Err(stage_error(format!(
            "refusing to clear {}: it is not inside the run folder",
            build.display()
        )));
    }

    for entry in std::fs::read_dir(&target)? {
        let path = entry?.path();

        if std::fs::symlink_metadata(&path)?.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }

    for file in [REPORT_FILE, LEAK_FILE] {
        match std::fs::remove_file(run.root.join(file)) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
    }

    Ok(())
}

fn one_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: Stage::Build.name(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests;
