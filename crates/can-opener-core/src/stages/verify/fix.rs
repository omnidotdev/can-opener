//! The fix loop: failing rebuild scenarios go back to a Build agent
//!
//! The agent is a fresh one with the Build prompt and tools (the Build conversation is not kept
//! after the stage), so the task says what is being fixed. It is told only what the rebuild did:
//! the step that failed, what was expected (from the scenario, which comes from the clean spec),
//! and the rebuild's own response and log. The original's responses and page text never reach it

use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::AtomicUsize;
use std::sync::{Arc, Mutex};

use super::Failure;
use super::rebuild::tail_of;
use crate::Result;
use crate::agent::{Agent, Conversation};
use crate::model::{Provider, Usage};
use crate::run::Run;
use crate::stages::build::{
    AgentPaths, BuildOutcome, BuildReport, BuildSandbox, MAX_TURNS, REPORT_FILE, Settle, new_agent,
    settle,
};
use crate::stages::stacks::ResolvedStack;

/// Most failures listed in one task
const MAX_FAILURES: usize = 20;

/// Bytes of one response snippet shown
const SNIPPET_BYTES: usize = 400;

/// Bytes of the app log shown
const LOG_BYTES: usize = 2000;

/// Most characters in a task
const MAX_TASK: usize = 14_000;

/// One failing scenario or feature, as the fix task states it
pub(super) struct Failing<'a> {
    pub id: &'a str,
    pub feature: &'a str,
    pub failure: &'a Failure,
}

/// Why a round ended without running
pub(super) enum Round {
    /// The agent ran
    Done,
    /// The Build token budget ran out
    OutOfBudget,
    /// The agent stopped early (turn limit, refusal, an unexpected stop); the note says why
    Stopped(String),
}

/// A Build agent working on failures
pub(super) struct Fixer<'a> {
    agent: Agent<'a>,
    conversation: Conversation,
    unsafe_seen: Arc<AtomicUsize>,
    flagged: Arc<Mutex<Vec<String>>>,
    usage: Usage,
}

impl<'a> Fixer<'a> {
    /// Start an agent with the Build prompt and tools on the same sandbox, build folder, and spec
    ///
    /// `budget` is what the Build stage has left of its token budget
    pub(super) fn new(
        run: &Run,
        provider: &'a dyn Provider,
        sandbox: &Arc<dyn BuildSandbox>,
        stack: &ResolvedStack,
        paths: &AgentPaths<'_>,
        prior: &BuildReport,
        budget: u64,
    ) -> Result<Self> {
        let unsafe_seen = Arc::new(AtomicUsize::new(prior.unsafe_entries));
        let flagged = Arc::new(Mutex::new(prior.flagged_commands.clone()));
        let mut agent = new_agent(run, provider, sandbox, stack, paths, &unsafe_seen, &flagged)?
            .with_token_budget(budget);

        agent.max_turns = MAX_TURNS;

        let conversation = agent.conversation();

        Ok(Self {
            agent,
            conversation,
            unsafe_seen,
            flagged,
            usage: prior.usage,
        })
    }

    /// Give the agent one fix task
    ///
    /// # Errors
    ///
    /// Returns the agent's error, except a spent token budget ([`Round::OutOfBudget`]) and a
    /// stage-level stop such as the turn limit or a refusal ([`Round::Stopped`]), which Verify
    /// survives
    pub(super) async fn round(&mut self, task: &str) -> Result<Round> {
        match self.agent.continue_with(&mut self.conversation, task).await {
            Ok(outcome) => {
                add(&mut self.usage, &outcome.usage);

                Ok(Round::Done)
            }
            Err(crate::Error::BudgetExceeded { .. }) => Ok(Round::OutOfBudget),
            Err(err @ (crate::Error::Stage { .. } | crate::Error::Refusal { .. })) => {
                Ok(Round::Stopped(format!("a fix round ended early: {err}")))
            }
            Err(err) => Err(err),
        }
    }

    /// Run the Build post-checks again after the fixes: names and markers, the tests, the
    /// post-step files, and the report
    ///
    /// # Errors
    ///
    /// Returns the errors [`settle`] returns
    pub(super) async fn finish(
        mut self,
        run: &Run,
        sandbox: &dyn BuildSandbox,
        stack: &ResolvedStack,
        paths: AgentPaths<'_>,
        prior_leak_rounds: usize,
    ) -> Result<BuildOutcome> {
        let usage = self.usage;

        settle(
            run,
            sandbox,
            stack,
            &Settle {
                agent: &self.agent,
                paths,
                unsafe_seen: &self.unsafe_seen,
                flagged: &self.flagged,
                prior_leak_rounds,
            },
            &mut self.conversation,
            usage,
        )
        .await
    }
}

const fn add(total: &mut Usage, more: &Usage) {
    total.input_tokens += more.input_tokens;
    total.output_tokens += more.output_tokens;
    total.cache_read_input_tokens += more.cache_read_input_tokens;
    total.cache_creation_input_tokens += more.cache_creation_input_tokens;
}

/// The fix task for the failures of one round
pub(super) fn task(failing: &[Failing<'_>], log: &str) -> String {
    let mut text = String::from(
        "The app in the build folder was started and checked against behavior scenarios derived \
         from the spec. Some failed. Read the spec sections that matter, look at the code, fix \
         the app so each scenario below passes, keep its tests passing, keep `can-opener.json` \
         correct, and run the tests. Fix the cause, not the check.\n\n",
    );

    for item in failing.iter().take(MAX_FAILURES) {
        let Failing {
            id,
            feature,
            failure,
        } = item;

        if failure.step == 0 {
            let _ = writeln!(
                text,
                "- Scenario {id} (feature {feature}): {}",
                failure.message
            );
        } else {
            let _ = writeln!(
                text,
                "- Scenario {id} (feature {feature}) failed at step {}: {}",
                failure.step, failure.message
            );
        }

        if !failure.output.trim().is_empty() {
            let _ = writeln!(
                text,
                "  Output from your app (truncated): {}",
                tail_head(&failure.output, SNIPPET_BYTES)
            );
        }
    }

    if failing.len() > MAX_FAILURES {
        let _ = writeln!(text, "\nand {} more", failing.len() - MAX_FAILURES);
    }

    if !log.trim().is_empty() {
        let _ = write!(
            text,
            "\nEnd of your app's log:\n{}\n",
            tail_of(log, LOG_BYTES)
        );
    }

    if text.len() > MAX_TASK {
        let mut end = MAX_TASK;

        while !text.is_char_boundary(end) {
            end -= 1;
        }

        text.truncate(end);
    }

    text
}

fn tail_head(text: &str, max: usize) -> String {
    let single: String = text.split_whitespace().collect::<Vec<_>>().join(" ");

    if single.len() <= max {
        return single;
    }

    let mut end = max;

    while !single.is_char_boundary(end) {
        end -= 1;
    }

    format!("{}...", &single[..end])
}

/// Tokens the Build stage may still use, given its budget and what it spent
#[must_use]
pub(super) const fn remaining(budget: u64, spent: &Usage) -> u64 {
    budget.saturating_sub(spent.input_tokens + spent.output_tokens)
}

/// The build report of a run
pub(super) fn read_report(root: &Path) -> Result<BuildReport> {
    let bytes = std::fs::read(root.join(REPORT_FILE)).map_err(|_| crate::Error::Stage {
        stage: "verify",
        reason: "the build report is missing; run Build first".to_owned(),
    })?;

    Ok(serde_json::from_slice(&bytes)?)
}
