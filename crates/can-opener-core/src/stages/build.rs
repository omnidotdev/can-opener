//! Build stage: a fresh agent writes the app from the clean spec alone
//!
//! The Build agent gets the filtered spec, the resolved stack, and the run's options, never the
//! target, the study folder, the raw spec, or any name or location of the original. It writes
//! into `<run>/build/` and runs commands in the build sandbox. Afterwards the stage runs the
//! tests once more, checks which features have a test, writes the license and community files,
//! and checks the output for the original's names and planted canaries

pub mod manifest;
pub mod post;
pub(crate) mod tools;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use regex::Regex;
use serde_json::json;

use crate::agent::Agent;
use crate::audit::leak::{self, LeakFinding};
use crate::model::{Effort, Provider, Usage};
use crate::run::{Run, Stage, Toggle};
use crate::sandbox::{ExecResult, Sandbox, SandboxOptions};
use crate::stages::filter;
use crate::stages::spec::{SECTIONS, Spec};
use crate::stages::stacks::{self, ResolvedStack};
use crate::util::{now_rfc3339, sha256_hex, write_json_atomic};
use crate::{Error, Result};

const SYSTEM_PROMPT: &str = include_str!("prompts/build.md");

/// Most fix rounds after the first pass
const MAX_FIX_ROUNDS: usize = 2;

/// Most requests the Build agent may send in one call
pub(crate) const MAX_TURNS: usize = 300;

/// Input plus output tokens all passes together may use when the run sets no budget
pub const DEFAULT_MAX_BUILD_TOKENS: u64 = 20_000_000;

/// Marker the reviewer's approval is saved in, relative to the filter working folder
const APPROVAL_FILE: &str = "REVIEW.approved";

/// Report written next to the build folder
pub(crate) const REPORT_FILE: &str = "build-report.json";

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

    /// Like [`SandboxFactory::start`] with `sample_dir` mounted read-only at `/sample`, for the
    /// importer check of Verify
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] by default, for factories that cannot mount a sample, and any
    /// error [`SandboxFactory::start`] returns
    async fn start_with_sample(
        &self,
        _run_id: &str,
        _stack: &ResolvedStack,
        _spec_dir: &Path,
        _build_dir: &Path,
        _sample_dir: &Path,
    ) -> Result<Box<dyn BuildSandbox>> {
        Err(Error::Config(
            "this sandbox cannot mount a sample export".to_owned(),
        ))
    }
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

    async fn start_with_sample(
        &self,
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
        sample_dir: &Path,
    ) -> Result<Box<dyn BuildSandbox>> {
        Ok(Box::new(
            Sandbox::start_with(
                run_id,
                stack,
                spec_dir,
                build_dir,
                &SandboxOptions {
                    sample_dir: Some(std::fs::canonicalize(sample_dir)?),
                    ..SandboxOptions::default()
                },
            )
            .await?,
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
    /// Model usage summed over the stage
    #[serde(default)]
    pub usage: Usage,
    /// Commands that searched or looked up a package registry, for the reviewer
    #[serde(default)]
    pub flagged_commands: Vec<String>,
    /// Problems the post-checks found that do not block the stage, such as a missing
    /// `can-opener.json`
    #[serde(default)]
    pub warnings: Vec<String>,
}

/// Record that a person reviewed the items the Filter stage left in `REVIEW.md`
///
/// The approval is tied to the notes and every spec section as they are now: if Filter runs
/// again or any of them changes, the approval no longer counts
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
    let spec_dir = run.dir(Stage::Filter)?;

    write_json_atomic(
        &work.join(APPROVAL_FILE),
        &json!({
            "name": name,
            "at": now_rfc3339(),
            "review_sha256": review_hash(&work, &spec_dir),
        }),
    )
}

/// Whether a person approved the current review notes and spec
///
/// # Errors
///
/// Returns an error when the filter folder cannot be created
pub fn is_review_approved(run: &Run) -> Result<bool> {
    Ok(review_approved(
        &run.filter_dir()?,
        &run.dir(Stage::Filter)?,
    ))
}

/// Whether the current review notes and spec were approved
fn review_approved(work: &Path, spec_dir: &Path) -> bool {
    let Ok(bytes) = std::fs::read(work.join(APPROVAL_FILE)) else {
        return false;
    };
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return false;
    };

    value["review_sha256"].as_str() == Some(review_hash(work, spec_dir).as_str())
        && value["name"].as_str().is_some_and(|name| !name.is_empty())
}

/// Hash of `REVIEW.md` and every spec section, each framed by name and length
fn review_hash(work: &Path, spec_dir: &Path) -> String {
    let mut all = Vec::new();
    let files =
        std::iter::once((leak::REVIEW_FILE, work)).chain(SECTIONS.map(|name| (name, spec_dir)));

    for (name, dir) in files {
        let bytes = std::fs::read(dir.join(name)).unwrap_or_default();

        all.extend_from_slice(format!("{name}\0{}\0", bytes.len()).as_bytes());
        all.extend_from_slice(&bytes);
    }

    sha256_hex(&all)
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
/// and the post-step succeeded. The sandbox is always torn down (a panic is covered by the
/// sandbox's `Drop`, which this function relies on)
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
    run.require_attested()?;

    if !run.state.completed.contains(&Stage::Filter) {
        return Err(stage_error("Filter is not done; run it first"));
    }

    let work = run.filter_dir()?;

    let spec_dir = run.dir(Stage::Filter)?;

    if filter::needs_review(run)? && !review_approved(&work, &spec_dir) {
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
    check_agent_inputs(run, &stack, &spec_dir)?;
    run.invalidate_from(Stage::Build)?;

    let build = run.dir(Stage::Build)?;

    clear_build(run, &build)?;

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
        (Ok(_), Err(error)) | (Err(error), Ok(())) => Err(error),
        (Err(error), Err(teardown)) => Err(stage_error(format!(
            "{error}; the sandbox cleanup also failed: {teardown}"
        ))),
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
    let unsafe_seen = Arc::new(AtomicUsize::new(0));
    let flagged = Arc::new(Mutex::new(Vec::new()));
    let mut agent = new_agent(
        run,
        provider,
        sandbox,
        stack,
        &AgentPaths { spec_dir, build },
        &unsafe_seen,
        &flagged,
    )?
    .with_token_budget(
        run.state
            .options
            .max_build_tokens
            .unwrap_or(DEFAULT_MAX_BUILD_TOKENS),
    );

    agent.max_turns = MAX_TURNS;

    let name = one_line(&run.state.options.new_name);
    let mut conversation = agent.conversation();
    let usage = agent
        .continue_with(
            &mut conversation,
            &format!("Build {name} from the spec. Start by reading every section."),
        )
        .await?
        .usage;

    settle(
        run,
        sandbox.as_ref(),
        stack,
        &Settle {
            agent: &agent,
            paths: AgentPaths { spec_dir, build },
            unsafe_seen: &unsafe_seen,
            flagged: &flagged,
            prior_leak_rounds: 0,
        },
        &mut conversation,
        usage,
    )
    .await
}

/// Where the agent reads the spec and writes the app
pub(crate) struct AgentPaths<'a> {
    pub(crate) spec_dir: &'a Path,
    pub(crate) build: &'a Path,
}

/// A Build agent with the stage's system prompt and tools
///
/// Verify starts a second one for its fix rounds, with the same prompt and tools
pub(crate) fn new_agent<'a>(
    run: &Run,
    provider: &'a dyn Provider,
    sandbox: &Arc<dyn BuildSandbox>,
    stack: &ResolvedStack,
    paths: &AgentPaths<'_>,
    unsafe_seen: &Arc<AtomicUsize>,
    flagged: &Arc<Mutex<Vec<String>>>,
) -> Result<Agent<'a>> {
    Agent::new(
        Stage::Build,
        provider,
        system_prompt(run, stack),
        tools::tools(
            paths.spec_dir.to_path_buf(),
            paths.build.to_path_buf(),
            Arc::clone(sandbox),
            Arc::clone(unsafe_seen),
            Arc::clone(flagged),
        ),
        Effort::High,
        run.transcripts_dir()?,
    )
}

/// What [`settle`] needs besides the run, the sandbox, and the stack
pub(crate) struct Settle<'a, 'b> {
    pub(crate) agent: &'a Agent<'b>,
    pub(crate) paths: AgentPaths<'a>,
    pub(crate) unsafe_seen: &'a Arc<AtomicUsize>,
    pub(crate) flagged: &'a Arc<Mutex<Vec<String>>>,
    /// Fix rounds for names or markers used by earlier passes
    pub(crate) prior_leak_rounds: usize,
}

/// The checks after the agent finished: names and markers (with fix rounds), one test run, the
/// feature-to-test trace, the post-step files, the app manifest, and `build-report.json`
///
/// `usage` is the model usage of the whole stage so far; it is reported as given plus the fix
/// rounds this call needed
pub(crate) async fn settle(
    run: &Run,
    sandbox: &dyn BuildSandbox,
    stack: &ResolvedStack,
    ctx: &Settle<'_, '_>,
    conversation: &mut crate::agent::Conversation,
    mut usage: Usage,
) -> Result<BuildOutcome> {
    let AgentPaths { spec_dir, build } = ctx.paths;
    let spec = Spec::read(spec_dir)?;
    let features = spec.features();
    let names = leak::forbidden_names(run)?;
    let canaries = run.state.options.canaries.clone();
    let leak_path = run.root.join(LEAK_FILE);
    let rounds = fix_leaks(
        ctx.agent,
        conversation,
        build,
        &Markers {
            names: &names,
            canaries: &canaries,
            leak_path: &leak_path,
        },
        &mut usage,
    )
    .await?;

    let (tests, tested_unsafe) = run_tests(sandbox, &stack.test_cmd).await?;

    // Installed dependencies and caches are not part of the rebuild; the audit refuses a build
    // folder that holds them
    let removed_dependencies = post::remove_installed_dependencies(build)?;
    let collected = text_files(build);

    // The test run may have written files after the last check
    check_after_tests(
        &collected.texts,
        &Markers {
            names: &names,
            canaries: &canaries,
            leak_path: &leak_path,
        },
    )?;

    let missing = missing_feature_tests(
        &features
            .iter()
            .map(|feature| feature.id.as_str())
            .collect::<Vec<_>>(),
        &collected.texts,
    );

    // The builder is paused between commands (the sandbox pauses it after every exec), so
    // nothing writes the folder while the post-step and the final scans run
    let post = post::write_post_files(run)?;

    check_post_output(build, &post.files_written, &names, &canaries, &leak_path)?;

    let files = text_files(build).files;
    let scan = Sandbox::scan_build_dir(build).err().map(|e| e.to_string());

    ctx.unsafe_seen.fetch_max(tested_unsafe, Ordering::SeqCst);

    let mut warnings = manifest::warnings(
        build,
        spec.sections
            .get("50-formats.md")
            .map_or("", String::as_str),
    );

    if !removed_dependencies.is_empty() {
        warnings.push(format!(
            "removed installed dependencies and caches from the build folder: {}",
            removed_dependencies.join(", ")
        ));
    }

    write_json_atomic(
        &run.root.join(REPORT_FILE),
        &BuildReport {
            tests: tests.clone(),
            missing_feature_tests: missing.clone(),
            features: features.len(),
            files,
            unsafe_entries: ctx.unsafe_seen.load(Ordering::SeqCst),
            unsafe_scan: scan,
            toggles: run.state.options.toggles.clone(),
            stack_summary: stack.summary.clone(),
            leak_rounds: ctx.prior_leak_rounds + rounds,
            post_files: post.files_written,
            usage,
            flagged_commands: ctx
                .flagged
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .clone(),
            warnings,
        },
    )?;

    Ok(BuildOutcome {
        tests_passed: tests.passed,
        missing_feature_tests: missing,
        files,
        leak_rounds: ctx.prior_leak_rounds + rounds,
        usage,
    })
}

/// What the output must be free of, and where the findings go
struct Markers<'a> {
    names: &'a leak::ForbiddenNames,
    canaries: &'a [String],
    leak_path: &'a Path,
}

/// Check the build output and send findings back to the agent, up to [`MAX_FIX_ROUNDS`] times
///
/// Returns the fix rounds used
async fn fix_leaks(
    agent: &Agent<'_>,
    conversation: &mut crate::agent::Conversation,
    build: &Path,
    markers: &Markers<'_>,
    usage: &mut Usage,
) -> Result<usize> {
    let mut rounds = 0;

    loop {
        let findings = leak::check_texts(&text_files(build).texts, markers.names, markers.canaries);

        write_json_atomic(
            markers.leak_path,
            &json!({ "findings": findings, "rounds": rounds }),
        )?;

        if findings.is_empty() {
            return Ok(rounds);
        }

        if rounds >= MAX_FIX_ROUNDS {
            return Err(stage_error(format!(
                "the build output still holds the original's names or planted markers after \
                 {MAX_FIX_ROUNDS} fix rounds ({}); details in {}",
                leak::count_kinds(&findings),
                markers.leak_path.display()
            )));
        }

        rounds += 1;

        let outcome = agent
            .continue_with(conversation, &fix_task(&findings))
            .await?;

        add_usage(usage, &outcome.usage);
    }
}

/// Run the stack's test command once and report it, with the entries the sandbox flagged
async fn run_tests(sandbox: &dyn BuildSandbox, command: &str) -> Result<(TestsReport, usize)> {
    let tested = sandbox.exec(command, tools::RUN_TIMEOUT).await?;

    Ok((
        TestsReport {
            command: command.to_owned(),
            passed: tested.exit_code == 0 && !tested.timed_out,
            exit_code: tested.exit_code,
            timed_out: tested.timed_out,
        },
        tested.unsafe_entries,
    ))
}

/// Fail when the test run left names or markers in the build output
fn check_after_tests(texts: &[(String, String)], markers: &Markers<'_>) -> Result<()> {
    let late = leak::check_texts(texts, markers.names, markers.canaries);

    if late.is_empty() {
        return Ok(());
    }

    write_json_atomic(
        markers.leak_path,
        &json!({ "findings": late, "after_tests": true }),
    )?;

    Err(stage_error(format!(
        "the test run left the original's names or planted markers in the build output ({}); \
         details in {}",
        leak::count_kinds(&late),
        markers.leak_path.display()
    )))
}

/// Whether `path` is a test file, by folder (`test`, `tests`, `spec`, `__tests__`) or by a file
/// name that holds `test` or `spec`
fn is_test_file(path: &str) -> bool {
    static FOLDER: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"(?i)(^|/)(tests?|spec|__tests__)/").expect("test folder pattern is valid")
    });

    let name = path.rsplit('/').next().unwrap_or(path).to_lowercase();

    FOLDER.is_match(path) || name.contains("test") || name.contains("spec")
}

/// Feature ids that no test file names with an `F<n>` token
///
/// Only files that look like tests count, so a README mention does not. A token is `F` and
/// digits as a whole word or followed by an underscore (`f3_rejects`), and not part of a hex
/// color such as `#F5F5F5`
fn missing_feature_tests(ids: &[&str], texts: &[(String, String)]) -> Vec<String> {
    let token =
        Regex::new(r"(?i)(?:^|[^\w#])f(\d+)(?:_|\b)").expect("feature token pattern is valid");
    let mut found = std::collections::HashSet::new();

    for (path, text) in texts {
        if !is_test_file(path) {
            continue;
        }

        for captures in token.captures_iter(text) {
            found.insert(format!("F{}", &captures[1]));
        }
    }

    ids.iter()
        .filter(|id| !found.contains(**id))
        .map(|id| (*id).to_owned())
        .collect()
}

/// Add `more` to `total`
const fn add_usage(total: &mut Usage, more: &Usage) {
    total.input_tokens += more.input_tokens;
    total.output_tokens += more.output_tokens;
    total.cache_read_input_tokens += more.cache_read_input_tokens;
    total.cache_creation_input_tokens += more.cache_creation_input_tokens;
}

/// Everything the Build agent will be told that does not come from the spec tools: the stack,
/// the new name, the toggles, and every spec section. A forbidden name or planted marker in any
/// of it fails the stage before the sandbox starts, with no fix round
fn check_agent_inputs(run: &Run, stack: &ResolvedStack, spec_dir: &Path) -> Result<()> {
    check_spec_files(spec_dir)?;

    let options = &run.state.options;
    let names = leak::forbidden_names(run)?;
    let mut texts: Vec<(String, String)> = vec![
        ("stack summary".to_owned(), stack.summary.clone()),
        ("stack guidance".to_owned(), stack.guidance.clone()),
        ("stack test command".to_owned(), stack.test_cmd.clone()),
        ("stack notes".to_owned(), stack.notes.join("\n")),
        ("new name".to_owned(), options.new_name.clone()),
        (
            "toggles".to_owned(),
            options
                .toggles
                .iter()
                .map(|toggle| toggle_text(*toggle))
                .collect::<Vec<_>>()
                .join("\n"),
        ),
    ];

    for (name, content) in Spec::read(spec_dir)?.sections {
        texts.push((name, content));
    }

    let findings = leak::check_texts(&texts, &names, &options.canaries);

    if findings.is_empty() {
        return Ok(());
    }

    let places: std::collections::BTreeSet<&str> =
        findings.iter().map(|f| f.file.as_str()).collect();

    Err(stage_error(format!(
        "the input to the Build agent holds the original's names or planted markers ({}) in: {}; \
         fix the stack, the name, or the spec and run Build again",
        leak::count_kinds(&findings),
        places.into_iter().collect::<Vec<_>>().join(", ")
    )))
}

/// Every section file in `spec_dir` that exists must be a plain file, never a symlink, a hard link
/// to something else, or a folder, because the folder is read and copied into the sandbox's
/// `/spec` mount
fn check_spec_files(spec_dir: &Path) -> Result<()> {
    for name in SECTIONS {
        let meta = match std::fs::symlink_metadata(spec_dir.join(name)) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(err.into()),
        };

        if !meta.file_type().is_file() || hard_linked(&meta) {
            return Err(stage_error(format!(
                "the spec section {name} is not a plain file (a symlink, a link to another file, \
                 or a folder), so Build will not start"
            )));
        }
    }

    Ok(())
}

/// Check what the post-step wrote for the original's names and planted markers
fn check_post_output(
    build: &Path,
    written: &[String],
    names: &leak::ForbiddenNames,
    canaries: &[String],
    leak_path: &Path,
) -> Result<()> {
    let mut texts = Vec::new();

    for file in written {
        let text = std::fs::read_to_string(build.join(file)).unwrap_or_default();

        texts.push((file.clone(), text));
    }

    let findings = leak::check_texts(&texts, names, canaries);

    if findings.is_empty() {
        return Ok(());
    }

    write_json_atomic(
        leak_path,
        &json!({ "findings": findings, "post_step": true }),
    )?;

    Err(stage_error(format!(
        "the files written after the build (license, readme, community files) hold the original's \
         names or planted markers ({}); details in {}",
        leak::count_kinds(&findings),
        leak_path.display()
    )))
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
        prompt.push_str(toggle_text(*toggle));
        prompt.push('\n');
    }

    prompt
}

const fn toggle_text(toggle: Toggle) -> &'static str {
    match toggle {
        Toggle::NoTelemetry => {
            "- no-telemetry: no analytics, telemetry, error beacons, or third-party tracking \
             of any kind"
        }
        Toggle::Offline => {
            "- offline: no runtime network calls except to the app's own backend; bundle every \
             asset, font, and script"
        }
        Toggle::SelfHost => {
            "- self-host: `docker compose up` must work; ship a `docker-compose.yml` and an \
             `.env.example`"
        }
    }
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

            // Open without following a link, then judge the opened handle itself, so a swap
            // between the listing and the read cannot point the read at another file
            let Ok(file) = tools::open_nofollow(&path) else {
                continue;
            };
            let Ok(opened) = file.metadata() else {
                continue;
            };

            if !opened.is_file() || hard_linked(&opened) || opened.len() > MAX_TEXT_BYTES {
                continue;
            }

            let mut bytes = Vec::new();

            if std::io::Read::read_to_end(
                &mut std::io::Read::take(file, MAX_TEXT_BYTES + 1),
                &mut bytes,
            )
            .is_err()
                || bytes.len() as u64 > MAX_TEXT_BYTES
            {
                continue;
            }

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

        let removed = if std::fs::symlink_metadata(&path)?.is_dir() {
            std::fs::remove_dir_all(&path)
        } else {
            std::fs::remove_file(&path)
        };

        if let Err(err) = removed {
            if err.kind() == std::io::ErrorKind::PermissionDenied {
                return Err(stage_error(format!(
                    "cannot remove {} from the old build: permission denied (files made by a \
                     container as another user, which should be rare now that the builder runs \
                     as the host user); remove the build folder {} with sufficient permissions \
                     and run Build again",
                    path.display(),
                    target.display()
                )));
            }

            return Err(err.into());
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
