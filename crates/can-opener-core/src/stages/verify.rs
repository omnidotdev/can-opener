//! Verify stage: does the rebuild behave like the original?
//!
//! A fresh agent reads only the clean spec and writes behavior scenarios (see
//! [`crate::stages::scenario`]). The runner plays them against the rebuild and, for web targets,
//! against the original, and `<run>/verify/parity.json` reports how many match. Failing rebuild
//! scenarios go back to a Build agent for up to three fix rounds, told only what the rebuild did.
//! A sample export, when the run has one, is loaded by the rebuild's importer in a sandbox of its
//! own (`<run>/verify/importer.json`)
//!
//! # Where the rebuild runs
//!
//! The rebuild runs inside the build sandbox, never on the host, and its HTTP scenarios run from
//! inside it too (see [`host`]). The alternatives were worse: the host must not run model-written
//! compose files; the sandbox's network is internal, so a port cannot be published from the
//! builder; and a second container with a host-only bridge would need a new network, image
//! handling, and a path for the app to get its dependencies, for little gain over `curl` from
//! inside. The cost is that page (browser) steps are not run against the rebuild: they are
//! recorded as skipped with that reason, and counted separately in the headline
//!
//! # Original and rebuild
//!
//! Web targets run each scenario against the original (logged out, under the guards of Study:
//! the target's domain only, robots.txt, one request or navigation per second, no login, payment,
//! or account paths) and against the rebuild. Scenarios marked `rebuild_only`, and any with a
//! non-GET request, are skipped on the original. Repo targets run the rebuild's tests, mapped to
//! features by `F<n>` in the test output, and any HTTP scenarios the rebuild can serve; the
//! original is not run in this version
//!
//! # Headline
//!
//! Every scenario ends in one of these, by its rebuild and original results:
//!
//! - `compared_match`: passes on the rebuild and on the original, so the two were compared
//! - `spec_only_pass`: passes on the rebuild, and the original was skipped (by policy: rebuild
//!   only, a non-GET request, a `fill`, a guard refusal, the request budget, or no original run)
//!   or not run at all, so it holds the spec and nothing was compared
//! - `unchecked`: could not run on the rebuild (page steps, no HTTP client, no service declared)
//! - the rest ran on the rebuild and failed, or passed there while failing on the original
//!
//! `total` counts the scenarios checked on the rebuild (rebuild `pass` or `fail`), and `matched`
//! is `compared_match + spec_only_pass`. The `text` reads "X of Y checked behaviors match the
//! original; Z follow the spec only; U not checkable", where X is `compared_match`, Y is `total`,
//! Z is `spec_only_pass`, and U is `unchecked`; the last two clauses are left out when zero
//!
//! # The original is never written to
//!
//! It is a live third-party site. Only GET requests are sent; a scenario with a `fill` step runs
//! on the rebuild only; a click on anything that could submit a form or run a script is refused;
//! redirects are not followed; and one run sends at most a fixed number of requests (150, or
//! `max_original_requests` in the run options)
//!
//! # What the original decides
//!
//! The original informs Verify in one bit per scenario: whether it passed there. A scenario that
//! fails on the original most likely encodes a wrong expectation (the spec or the scenario is
//! off), so it is not sent to the Build agent as a fix task, and its row says
//! `excluded_from_fix`. No response or page text from the original leaves this stage

pub mod host;
pub mod http;

mod fix;
mod importer;
mod original;
mod rebuild;

use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;

pub use importer::{ImporterReport, ImporterStatus};
pub use original::OriginalSide;

use crate::model::{Provider, Usage};
use crate::run::{Run, Stage};
use crate::stages::build::{
    AgentPaths, BuildReport, BuildSandbox, DEFAULT_MAX_BUILD_TOKENS, SandboxFactory,
};
use crate::stages::scenario::{self, Scenario};
use crate::stages::spec::Spec;
use crate::stages::stacks::ResolvedStack;
use crate::target::Target;
use crate::util::write_json_atomic;
use crate::{Error, Result};
use host::{RebuildHost, SandboxHost};

/// Parity report file name, inside `<run>/verify/`
pub const PARITY_FILE: &str = "parity.json";

/// Importer report file name, inside `<run>/verify/`
pub const IMPORTER_FILE: &str = "importer.json";

/// Folder of the throwaway build copy the importer runs in, inside `<run>/verify/`; removed when
/// the check ends
pub const IMPORTER_WORK: &str = "importer-work";

/// Scenario folder name, inside `<run>/verify/`
pub const SCENARIO_DIR: &str = "scenarios";

/// Most fix rounds
pub const MAX_FIX_ROUNDS: usize = 3;

/// How a scenario ended on one side
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Every step held
    Pass,
    /// A step did not hold
    Fail,
    /// Not run, with the reason in the report
    #[default]
    Skipped,
}

/// A scenario's result on one side
#[derive(Debug, Clone, Default)]
pub(crate) struct Side {
    pub outcome: Outcome,
    pub reason: Option<String>,
    pub failure: Option<Failure>,
}

/// Where and why a scenario failed
#[derive(Debug, Clone)]
pub(crate) struct Failure {
    /// 1-based step, 0 when the app could not be started at all
    pub step: usize,
    pub message: String,
    /// What the rebuild itself returned (a response snippet), empty for the original
    pub output: String,
}

/// One row of `parity.json`
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ScenarioResult {
    /// Scenario id, or `tests-F<n>` for a repo's tests of a feature
    pub id: String,
    /// Feature id
    pub feature: String,
    /// Result against the original
    pub original: Outcome,
    /// Result against the rebuild
    pub rebuild: Outcome,
    /// The scenario failed on both sides, and the original's failure kept it out of the fix tasks
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub excluded_from_fix: bool,
    /// Why, for anything that failed or was skipped
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// The headline of `parity.json`; see the module docs for how it is counted
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Headline {
    /// Scenarios that pass on the rebuild and pass or are skipped by policy on the original
    /// (`compared_match + spec_only_pass`)
    pub matched: usize,
    /// Scenarios checked on the rebuild
    pub total: usize,
    /// Scenarios that pass on the rebuild and on the original: actually compared
    #[serde(default)]
    pub compared_match: usize,
    /// Scenarios that pass on the rebuild while the original was skipped or not run: they hold the
    /// spec, and nothing was compared
    #[serde(default)]
    pub spec_only_pass: usize,
    /// Scenarios that could not be checked on the rebuild, page steps included
    pub unchecked: usize,
    /// `X of Y checked behaviors match the original; Z follow the spec only; U not checkable`
    pub text: String,
}

/// `<run>/verify/parity.json`
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Parity {
    /// Headline counts
    pub headline: Headline,
    /// Fix rounds used
    pub fix_rounds: usize,
    /// Things worth knowing, such as a spent token budget
    #[serde(default)]
    pub notes: Vec<String>,
    /// Every scenario
    pub scenarios: Vec<ScenarioResult>,
}

/// What the Verify stage produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyOutcome {
    /// See [`Headline`]
    pub headline: Headline,
    /// Fix rounds used
    pub fix_rounds: usize,
    /// How the importer check ended
    pub importer: ImporterStatus,
    /// Model usage of scenario generation (fix rounds count toward the Build report)
    pub usage: Usage,
}

/// How a sandbox becomes a [`RebuildHost`]
pub type Hosting = dyn Fn(Arc<dyn BuildSandbox>) -> Arc<dyn RebuildHost> + Send + Sync;

fn sandbox_hosting(sandbox: Arc<dyn BuildSandbox>) -> Arc<dyn RebuildHost> {
    Arc::new(SandboxHost::new(sandbox))
}

/// Verify the rebuild with the real sandbox, HTTP client, and browser
///
/// For a web target this opens the original's browser (when Chromium is available; without it,
/// page steps are skipped on the original) and always closes it
///
/// # Errors
///
/// See [`run_with`]
pub async fn run(
    run: &mut Run,
    provider: &dyn Provider,
    factory: &dyn SandboxFactory,
) -> Result<VerifyOutcome> {
    run.require_attested()?;

    let assets = tempfile::tempdir()?;
    let original = open_original(run, assets.path()).await?;
    let result = run_with(run, provider, factory, original.as_ref(), &sandbox_hosting).await;

    if let Some(original) = &original {
        original.close().await;
    }

    result
}

async fn open_original(run: &Run, assets: &Path) -> Result<Option<OriginalSide>> {
    use crate::stages::study::browser::{BrowserSession, ChromiumSession};
    use crate::stages::study::web_robots::{RobotsCache, http_client};
    use crate::stages::study::web_tools::NavGuard;

    let Target::Web { url } = &run.state.target else {
        return Ok(None);
    };
    let start = url::Url::parse(url).map_err(|_| stage_error("the web target URL is invalid"))?;
    let guard = NavGuard::new(&start)
        .ok_or_else(|| stage_error("the web target URL has no host or carries credentials"))?;

    guard.check_host(&start).await.map_err(stage_error)?;

    let robots = RobotsCache::new(http_client(&guard)?);
    let client = http::ReqwestHttp::new()?;
    let browser: Option<Arc<dyn BrowserSession>> = match ChromiumSession::launch(
        Arc::new(guard),
        robots.clone(),
        assets.to_path_buf(),
    )
    .await
    {
        Ok(session) => Some(Arc::new(session)),
        // No browser here: page steps are skipped on the original, with that reason
        Err(Error::Config(_)) => None,
        Err(err) => return Err(err),
    };

    let side = OriginalSide::new(start, Arc::new(client), browser, robots);

    Ok(side.map(|side| {
        side.with_max_requests(
            run.state
                .options
                .max_original_requests
                .unwrap_or(original::MAX_ORIGINAL_REQUESTS),
        )
    }))
}

/// Verify the rebuild
///
/// Needs Build done. Clears `<run>/verify/`, has a fresh agent write scenarios from the clean
/// spec, runs them on the original (when `original` is given) and the rebuild, fixes failures for
/// up to [`MAX_FIX_ROUNDS`] rounds, writes `parity.json`, runs the importer check, and marks the
/// stage done. Parity failures do not block the stage. `hosting` turns the sandbox into the host
/// the rebuild runs on
///
/// # Errors
///
/// Returns [`Error::Stage`] when Build is not done, its report or the resolved stack is missing,
/// the sample export is unusable, the scenarios do not cover the spec, or the post-checks after
/// the fixes find the original's names or planted markers; and any sandbox, provider, or I/O
/// error
pub async fn run_with(
    run: &mut Run,
    provider: &dyn Provider,
    factory: &dyn SandboxFactory,
    original: Option<&OriginalSide>,
    hosting: &Hosting,
) -> Result<VerifyOutcome> {
    run.require_attested()?;

    if !run.state.completed.contains(&Stage::Build) {
        return Err(stage_error("Build is not done; run it first"));
    }

    if let Some(sample) = &run.state.options.sample_export {
        importer::check_sample(sample)?;
    }

    let stack_path = run.stack_dir()?.join("resolved.json");

    if !stack_path.is_file() {
        return Err(stage_error(
            "the resolved stack is missing; run Build first",
        ));
    }

    let stack = ResolvedStack::load(&stack_path)?;

    stack.validate()?;

    let report = fix::read_report(&run.root)?;
    let spec_dir = run.dir(Stage::Filter)?;
    let build = run.dir(Stage::Build)?;

    run.invalidate_from(Stage::Verify)?;

    let verify = run.dir(Stage::Verify)?;

    clear(&verify)?;

    let generated = scenario::generate(
        provider,
        &spec_dir,
        &verify.join(SCENARIO_DIR),
        run.transcripts_dir()?,
    )
    .await?;
    let scenarios = generated.scenarios;
    let features: Vec<String> = Spec::read(&spec_dir)?
        .features()
        .into_iter()
        .map(|feature| feature.id)
        .collect();
    let web = matches!(run.state.target, Target::Web { .. });
    let originals = run_original(original, web, &scenarios).await;

    let sandbox: Arc<dyn BuildSandbox> = Arc::from(
        factory
            .start(&run.state.id, &stack, &spec_dir, &build)
            .await?,
    );
    let inputs = Phase {
        provider,
        stack: &stack,
        report: &report,
        features: &features,
        scenarios: &scenarios,
        originals: &originals,
        web,
        spec_dir: &spec_dir,
        build: &build,
    };
    let phase = rebuild_phase(run, &sandbox, hosting, &inputs).await;
    let torn = sandbox.teardown().await;
    let phase = match (phase, torn) {
        (Ok(phase), Ok(())) => phase,
        (Ok(_), Err(error)) | (Err(error), Ok(())) => return Err(error),
        (Err(error), Err(teardown)) => {
            return Err(stage_error(format!(
                "{error}; the sandbox cleanup also failed: {teardown}"
            )));
        }
    };

    let parity = parity(&scenarios, &originals, &phase, web);

    write_json_atomic(&verify.join(PARITY_FILE), &parity)?;

    let imported = importer::check(
        run,
        &importer::Inputs {
            factory,
            hosting,
            stack: &stack,
            spec_dir: &spec_dir,
            build: &build,
            work: &verify.join(IMPORTER_WORK),
        },
    )
    .await?;

    write_json_atomic(&verify.join(IMPORTER_FILE), &imported)?;
    run.mark_done(Stage::Verify)?;

    Ok(VerifyOutcome {
        headline: parity.headline,
        fix_rounds: parity.fix_rounds,
        importer: imported.status,
        usage: generated.usage,
    })
}

/// What the rebuild phase needs
struct Phase<'a> {
    provider: &'a dyn Provider,
    stack: &'a ResolvedStack,
    report: &'a BuildReport,
    features: &'a [String],
    scenarios: &'a [Scenario],
    originals: &'a [Side],
    web: bool,
    spec_dir: &'a Path,
    build: &'a Path,
}

/// The final state of the rebuild checks
struct Rebuilt {
    evaluated: rebuild::Evaluated,
    rounds: usize,
    notes: Vec<String>,
}

async fn rebuild_phase(
    run: &Run,
    sandbox: &Arc<dyn BuildSandbox>,
    hosting: &Hosting,
    inputs: &Phase<'_>,
) -> Result<Rebuilt> {
    let host = hosting(Arc::clone(sandbox));
    let check = rebuild::Check {
        host: host.as_ref(),
        web: inputs.web,
        build: inputs.build,
        test_cmd: &inputs.stack.test_cmd,
        features: inputs.features,
        missing_tests: &inputs.report.missing_feature_tests,
    };
    let mut evaluated = rebuild::evaluate(&check, inputs.scenarios).await?;
    let mut fixer: Option<fix::Fixer<'_>> = None;
    let mut rounds = 0;
    let mut notes = Vec::new();
    let budget = run
        .state
        .options
        .max_build_tokens
        .unwrap_or(DEFAULT_MAX_BUILD_TOKENS);
    let left = fix::remaining(budget, &inputs.report.usage);

    while rounds < MAX_FIX_ROUNDS {
        let failing = failing(inputs.scenarios, inputs.originals, &evaluated);

        if failing.is_empty() {
            break;
        }

        if left == 0 {
            notes.push("the Build token budget is spent, so failures were not fixed".to_owned());

            break;
        }

        let task = fix::task(&failing, &evaluated.log);

        if fixer.is_none() {
            fixer = Some(fix::Fixer::new(
                run,
                inputs.provider,
                sandbox,
                inputs.stack,
                &AgentPaths {
                    spec_dir: inputs.spec_dir,
                    build: inputs.build,
                },
                inputs.report,
                left,
            )?);
        }

        let Some(active) = fixer.as_mut() else { break };
        let round = active.round(&task).await?;

        // A round that stopped may still have changed the build before it did, so the results
        // are taken again either way
        rounds += 1;
        evaluated = rebuild::evaluate(&check, inputs.scenarios).await?;

        match round {
            fix::Round::Done => {}
            fix::Round::OutOfBudget => {
                notes.push("the Build token budget ran out during a fix round".to_owned());

                break;
            }
            fix::Round::Stopped(note) => {
                notes.push(note);

                break;
            }
        }
    }

    if let Some(fixer) = fixer {
        fixer
            .finish(
                run,
                sandbox.as_ref(),
                inputs.stack,
                AgentPaths {
                    spec_dir: inputs.spec_dir,
                    build: inputs.build,
                },
                inputs.report.leak_rounds,
            )
            .await?;
    }

    Ok(Rebuilt {
        evaluated,
        rounds,
        notes,
    })
}

/// The rebuild's failures, scenarios first and then a repo's feature tests
///
/// A scenario that also fails on the original is left out: it most likely encodes a wrong
/// expectation, and fixing the rebuild to meet it would be wrong. That is a deliberate one-bit use
/// of the original (pass or fail, never what it returned); see the module docs
fn failing<'a>(
    scenarios: &'a [Scenario],
    originals: &[Side],
    evaluated: &'a rebuild::Evaluated,
) -> Vec<fix::Failing<'a>> {
    let from_scenarios = scenarios
        .iter()
        .zip(originals)
        .zip(&evaluated.scenarios)
        .filter_map(|((scenario, original), side)| {
            (side.outcome == Outcome::Fail && original.outcome != Outcome::Fail).then_some(())?;

            Some(fix::Failing {
                id: &scenario.id,
                feature: &scenario.feature,
                failure: side.failure.as_ref()?,
            })
        });
    let from_tests = evaluated.tests.iter().filter_map(|(feature, side)| {
        (side.outcome == Outcome::Fail).then_some(())?;

        Some(fix::Failing {
            id: "the feature's tests",
            feature,
            failure: side.failure.as_ref()?,
        })
    });

    from_scenarios.chain(from_tests).collect()
}

async fn run_original(
    original: Option<&OriginalSide>,
    web: bool,
    scenarios: &[Scenario],
) -> Vec<Side> {
    let mut sides = Vec::with_capacity(scenarios.len());

    for scenario in scenarios {
        sides.push(match original {
            Some(original) => original.run(scenario).await,
            None => Side {
                outcome: Outcome::Skipped,
                reason: Some(
                    if web {
                        "the original was not checked in this run"
                    } else {
                        "running the original repository is not supported in this version"
                    }
                    .to_owned(),
                ),
                failure: None,
            },
        });
    }

    sides
}

fn parity(scenarios: &[Scenario], originals: &[Side], rebuilt: &Rebuilt, web: bool) -> Parity {
    let mut rows: Vec<ScenarioResult> = scenarios
        .iter()
        .zip(originals)
        .zip(&rebuilt.evaluated.scenarios)
        .map(|((scenario, original), rebuild)| {
            row(&scenario.id, &scenario.feature, original, rebuild)
        })
        .collect();
    let none = Side {
        outcome: Outcome::Skipped,
        reason: Some(
            if web {
                "the original was not checked in this run"
            } else {
                "running the original repository is not supported in this version"
            }
            .to_owned(),
        ),
        failure: None,
    };

    for (feature, side) in &rebuilt.evaluated.tests {
        rows.push(row(&format!("tests-{feature}"), feature, &none, side));
    }

    let total = rows
        .iter()
        .filter(|row| row.rebuild != Outcome::Skipped)
        .count();
    let compared_match = rows
        .iter()
        .filter(|row| row.rebuild == Outcome::Pass && row.original == Outcome::Pass)
        .count();
    let spec_only_pass = rows
        .iter()
        .filter(|row| row.rebuild == Outcome::Pass && row.original == Outcome::Skipped)
        .count();
    let unchecked = rows.len() - total;

    Parity {
        headline: Headline {
            matched: compared_match + spec_only_pass,
            total,
            compared_match,
            spec_only_pass,
            unchecked,
            text: headline_text(compared_match, total, spec_only_pass, unchecked),
        },
        fix_rounds: rebuilt.rounds,
        notes: rebuilt.notes.clone(),
        scenarios: rows,
    }
}

/// `X of Y checked behaviors match the original; Z follow the spec only; U not checkable`, with
/// the last two clauses left out when zero
fn headline_text(compared: usize, total: usize, spec_only: usize, unchecked: usize) -> String {
    let mut text = format!("{compared} of {total} checked behaviors match the original");

    if spec_only > 0 {
        let _ = write!(text, "; {spec_only} follow the spec only");
    }

    if unchecked > 0 {
        let _ = write!(text, "; {unchecked} not checkable");
    }

    text
}

fn row(id: &str, feature: &str, original: &Side, rebuild: &Side) -> ScenarioResult {
    let mut reasons = Vec::new();

    if let Some(reason) = &original.reason {
        reasons.push(format!("original: {reason}"));
    }

    if let Some(reason) = &rebuild.reason {
        reasons.push(format!("rebuild: {reason}"));
    }

    ScenarioResult {
        id: id.to_owned(),
        feature: feature.to_owned(),
        original: original.outcome,
        rebuild: rebuild.outcome,
        excluded_from_fix: original.outcome == Outcome::Fail && rebuild.outcome == Outcome::Fail,
        reason: (!reasons.is_empty()).then(|| reasons.join("; ")),
    }
}

/// Empty the verify folder, leaving the folder itself
fn clear(dir: &Path) -> Result<()> {
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();

        if std::fs::symlink_metadata(&path)?.is_dir() {
            std::fs::remove_dir_all(&path)?;
        } else {
            std::fs::remove_file(&path)?;
        }
    }

    Ok(())
}

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: Stage::Verify.name(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests;
