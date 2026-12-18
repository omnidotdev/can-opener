//! Checking the rebuild: HTTP scenarios against the app, and the per-feature tests of a repo

use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use super::host::{HostRequest, HostResponse, HostState, HttpRun, RebuildHost};
use super::{Failure, Outcome, Side};
use crate::Result;
use crate::sandbox::ExecResult;
use crate::stages::build::manifest::{AppManifest, MANIFEST_FILE};
use crate::stages::scenario::{Scenario, Step, is_bodyless};

/// Bytes of test output kept for a fix task
const TEST_OUTPUT_BYTES: usize = 3000;

/// What the rebuild did on every scenario, and on each feature's tests for a repo target
pub(super) struct Evaluated {
    /// One per scenario, in the order given
    pub scenarios: Vec<Side>,
    /// One per feature for a repo target
    pub tests: Vec<(String, Side)>,
    /// Tail of the app log, the rebuild's own output
    pub log: String,
}

/// What a check of the rebuild needs
pub(super) struct Check<'a> {
    pub host: &'a dyn RebuildHost,
    /// Whether the target is a web app, where an app that cannot start is a failure
    pub web: bool,
    pub build: &'a Path,
    pub test_cmd: &'a str,
    pub features: &'a [String],
    /// Features no test names, from the build report
    pub missing_tests: &'a [String],
}

/// Run every scenario that can run against the rebuild
pub(super) async fn evaluate(check: &Check<'_>, scenarios: &[Scenario]) -> Result<Evaluated> {
    let mut sides: Vec<Option<Side>> = vec![None; scenarios.len()];
    let mut eligible = Vec::new();

    for (index, scenario) in scenarios.iter().enumerate() {
        if scenario.needs_browser() {
            sides[index] = Some(skipped(
                "page steps are not run against the rebuild: it runs inside the sandbox, which \
                 publishes no port to the host"
                    .to_owned(),
            ));
        } else {
            eligible.push(index);
        }
    }

    let mut log = String::new();

    if !eligible.is_empty() {
        match AppManifest::load(check.build) {
            Ok(Some(manifest)) => {
                let groups: Vec<Vec<HostRequest>> = eligible
                    .iter()
                    .map(|index| requests(&scenarios[*index]))
                    .collect();
                let run = check.host.run_http(&manifest, &groups).await?;

                log.clone_from(&run.log);

                for (position, index) in eligible.iter().enumerate() {
                    sides[*index] = Some(judge(&scenarios[*index], &run, position, &manifest));
                }
            }
            Ok(None) => unstartable(check, &eligible, &mut sides, "is missing"),
            Err(message) => unstartable(
                check,
                &eligible,
                &mut sides,
                &format!("is invalid: {message}"),
            ),
        }
    }

    let tests = if check.web {
        Vec::new()
    } else {
        let ran = check.host.run_tests(check.test_cmd).await?;

        map_tests(&ran, check.features, check.missing_tests)
    };

    Ok(Evaluated {
        scenarios: sides.into_iter().map(Option::unwrap_or_default).collect(),
        tests,
        log,
    })
}

fn unstartable(check: &Check<'_>, eligible: &[usize], sides: &mut [Option<Side>], what: &str) {
    for index in eligible {
        sides[*index] = Some(if check.web {
            fail(
                0,
                format!(
                    "{MANIFEST_FILE} {what}, so the app cannot be started; write it with \
                     start_cmd, port, and health_path"
                ),
                String::new(),
            )
        } else {
            skipped(format!(
                "the rebuild does not declare an HTTP service ({MANIFEST_FILE} {what})"
            ))
        });
    }
}

fn requests(scenario: &Scenario) -> Vec<HostRequest> {
    scenario
        .steps
        .iter()
        .filter_map(|step| match step {
            Step::Http {
                method,
                path,
                body,
                expect_status,
                expect_keys,
            } => Some(HostRequest {
                method: method.clone(),
                path: path.clone(),
                body: body.clone().filter(|_| !is_bodyless(method)),
                expect_status: *expect_status,
                expect_keys: expect_keys.clone(),
            }),
            _ => None,
        })
        .collect()
}

fn judge(scenario: &Scenario, run: &HttpRun, position: usize, manifest: &AppManifest) -> Side {
    match run.state {
        HostState::NoCurl => {
            return skipped(
                "the stack image has no HTTP client (curl, bun, node, python3, or wget), so the \
                 rebuild was not checked"
                    .to_owned(),
            );
        }
        HostState::PortBusy => {
            return fail(
                0,
                format!(
                    "something already answers on port {} before the app starts, so the app \
                     cannot bind it; free the port or pick another one in can-opener.json",
                    manifest.port
                ),
                String::new(),
            );
        }
        HostState::Down => {
            return fail(
                0,
                format!(
                    "the app did not answer {} in time, or it exited; start_cmd is `{}`",
                    manifest.health_path, manifest.start_cmd
                ),
                String::new(),
            );
        }
        HostState::Ran => {}
    }

    let responses: &[Option<HostResponse>] = run.groups.get(position).map_or(&[], Vec::as_slice);

    for (index, step) in scenario.steps.iter().enumerate() {
        let Step::Http {
            expect_status,
            expect_keys,
            ..
        } = step
        else {
            continue;
        };
        let Some(Some(response)) = responses.get(index) else {
            return fail(
                index + 1,
                "the app did not answer".to_owned(),
                String::new(),
            );
        };

        if response.unsupported {
            return skipped(format!(
                "step {} was not checked: the stack image can only send GET requests (wget)",
                index + 1
            ));
        }

        let message = if response.status == 0 {
            Some("the app did not answer".to_owned())
        } else if response.status != *expect_status {
            Some(format!(
                "expected status {expect_status}, got {}",
                response.status
            ))
        } else if !response.missing_keys.is_empty() && !expect_keys.is_empty() {
            Some(format!(
                "the response lacks the key(s) {}",
                response.missing_keys.join(", ")
            ))
        } else {
            None
        };

        if let Some(message) = message {
            return fail(index + 1, message, response.snippet.clone());
        }
    }

    Side {
        outcome: Outcome::Pass,
        reason: scenario.dropped_body_note(),
        failure: None,
    }
}

const fn skipped(reason: String) -> Side {
    Side {
        outcome: Outcome::Skipped,
        reason: Some(reason),
        failure: None,
    }
}

fn fail(step: usize, message: String, output: String) -> Side {
    Side {
        outcome: Outcome::Fail,
        reason: Some(if step == 0 {
            message.clone()
        } else {
            format!("step {step}: {message}")
        }),
        failure: Some(Failure {
            step,
            message,
            output,
        }),
    }
}

static FEATURE_TOKEN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[^\w#])f(\d+)(?:_|\b)").expect("feature token pattern is valid")
});

static FAIL_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(fail(ed|ure|ures|s)?|error|not ok|panicked)\b|[\u{2717}\u{2718}\u{00d7}\u{274c}]",
    )
    .expect("failure pattern is valid")
});

static PASS_WORD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(pass(ed|es)?|ok)\b|[\u{2713}\u{2714}]").expect("pass pattern is valid")
});

/// Map a test run to the features whose tests it names
///
/// Best effort, from the output alone: a line with `F<n>` and a failure word fails that feature,
/// one with a pass word passes it. When the whole run passed, every feature a test names passes.
/// When it failed and the output says nothing about a feature that has tests, the feature counts
/// as failed, since it cannot be told apart from the failure
#[must_use]
pub(super) fn map_tests(
    ran: &ExecResult,
    features: &[String],
    missing_tests: &[String],
) -> Vec<(String, Side)> {
    let text = format!("{}\n{}", ran.stdout, ran.stderr);
    let all_passed = ran.exit_code == 0 && !ran.timed_out;
    let mut failed = std::collections::HashSet::new();
    let mut passed = std::collections::HashSet::new();

    for line in text.lines() {
        let ids: Vec<String> = FEATURE_TOKEN
            .captures_iter(line)
            .map(|c| format!("F{}", &c[1]))
            .collect();

        if ids.is_empty() {
            continue;
        }

        let bucket = if FAIL_WORD.is_match(line) {
            &mut failed
        } else if PASS_WORD.is_match(line) {
            &mut passed
        } else {
            continue;
        };

        bucket.extend(ids);
    }

    let tail = tail_of(&text, TEST_OUTPUT_BYTES);

    features
        .iter()
        .map(|id| {
            let side = if missing_tests.contains(id) {
                skipped("no test names this feature".to_owned())
            } else if all_passed || (passed.contains(id) && !failed.contains(id)) {
                Side {
                    outcome: Outcome::Pass,
                    reason: None,
                    failure: None,
                }
            } else {
                let why = if ran.timed_out {
                    "the test run timed out"
                } else if failed.contains(id) {
                    "a test for this feature failed"
                } else {
                    "the test run failed and its output does not show this feature's tests passing"
                };

                fail(0, why.to_owned(), tail.clone())
            };

            (id.clone(), side)
        })
        .collect()
}

/// The last `max` bytes of `text`, on a character boundary
pub(super) fn tail_of(text: &str, max: usize) -> String {
    if text.len() <= max {
        return text.trim().to_owned();
    }

    let mut start = text.len() - max;

    while !text.is_char_boundary(start) {
        start += 1;
    }

    text[start..].trim().to_owned()
}
