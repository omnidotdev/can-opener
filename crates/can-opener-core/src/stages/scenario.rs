//! Behavior scenarios: the format Verify runs against the original and the rebuild, and the
//! agent that writes them from the clean spec alone

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use regex::Regex;
use serde_json::{Value, json};

use crate::agent::{Agent, Tool, ToolOutput};
use crate::model::{Effort, Provider, ToolSpec, Usage};
use crate::run::Stage;
use crate::stages::build::manifest::url_path;
use crate::stages::build::tools::ReadSpecSection;
use crate::stages::spec::Spec;
use crate::stages::study::repo_tools::schema;
use crate::stages::study::web_tools::blocked_segment;
use crate::util::write_json_atomic;
use crate::{Error, Result};

const SYSTEM_PROMPT: &str = include_str!("prompts/verify_scenarios.md");

/// Most steps one scenario may have
const MAX_STEPS: usize = 20;

/// Largest request body, serialized, in bytes
const MAX_BODY_BYTES: usize = 2048;

/// Longest free text in a step, in characters
const MAX_TEXT_CHARS: usize = 500;

/// Most keys one step may expect
const MAX_KEYS: usize = 20;

/// Most follow-up rounds for features that still have no scenario
const MAX_COVERAGE_ROUNDS: usize = 2;

/// HTTP methods a step may use
const METHODS: [&str; 5] = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/// One behavior to check, tied to a feature of the spec
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Scenario {
    /// Unique id prefixed by the feature, such as `F3-create-item`
    pub id: String,
    /// Feature id, such as `F3`
    pub feature: String,
    /// Steps change data (or need an account), so the scenario never runs against the original
    #[serde(default)]
    pub rebuild_only: bool,
    /// Steps, in order; the scenario stops at the first one that fails
    pub steps: Vec<Step>,
}

/// One step of a scenario
///
/// Key checks (`expect_keys`) are textual: a key counts as present when the body holds `"key":`
/// (the key in double quotes, optional whitespace, a colon), at any depth. This is a grep, not a
/// JSON parse, so a key that only appears inside a string value, such as `"a \"id\": 1"`, also
/// counts, and a key written another way (escaped, or in a non-JSON body) does not. Both sides
/// use the same check so they agree
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "do", rename_all = "snake_case", deny_unknown_fields)]
pub enum Step {
    /// An HTTP request against the app's origin
    Http {
        /// Method, for example `GET`
        method: String,
        /// Path and query, starting with `/`
        path: String,
        /// JSON request body
        #[serde(default)]
        body: Option<Value>,
        /// Status the response must have
        expect_status: u16,
        /// Keys the JSON response must hold, at any depth
        #[serde(default)]
        expect_keys: Vec<String>,
    },
    /// Open a page
    Visit {
        /// Path and query, starting with `/`
        path: String,
    },
    /// Click the control whose text matches
    Click {
        /// Visible text of the control
        text: String,
    },
    /// Type a value into the field with the label
    Fill {
        /// Label, placeholder, or name of the field
        label: String,
        /// Value to type
        value: String,
    },
    /// The page text must contain a string
    ExpectText {
        /// Text that must appear, ignoring case
        contains: String,
    },
}

impl Step {
    /// Whether the step needs a browser
    #[must_use]
    pub const fn is_browser(&self) -> bool {
        !matches!(self, Self::Http { .. })
    }

    /// A short description for reports and fix tasks
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Http { method, path, .. } => format!("{method} {path}"),
            Self::Visit { path } => format!("visit {path}"),
            Self::Click { text } => format!("click \"{text}\""),
            Self::Fill { label, .. } => format!("fill \"{label}\""),
            Self::ExpectText { contains } => format!("expect text \"{contains}\""),
        }
    }
}

impl Scenario {
    /// Whether any step needs a browser
    #[must_use]
    pub fn needs_browser(&self) -> bool {
        self.steps.iter().any(Step::is_browser)
    }

    /// Why the scenario must not run against the original, if so: it is marked rebuild-only, a
    /// step is not a GET request, or a step fills in a field (which writes to the original)
    #[must_use]
    pub fn original_skip_reason(&self) -> Option<String> {
        if self.rebuild_only {
            return Some("marked rebuild-only".to_owned());
        }

        self.steps
            .iter()
            .enumerate()
            .find_map(|(index, step)| match step {
                Step::Http { method, .. } if !method.eq_ignore_ascii_case("GET") => Some(format!(
                    "step {} is a {method} request, which could change data on the original",
                    index + 1
                )),
                Step::Fill { .. } => Some(format!(
                    "step {} fills in a field, which could write to the original",
                    index + 1
                )),
                _ => None,
            })
    }

    /// A note when a GET or HEAD step carries a body, which both sides drop
    #[must_use]
    pub fn dropped_body_note(&self) -> Option<String> {
        self.steps
            .iter()
            .enumerate()
            .find_map(|(index, step)| match step {
                Step::Http {
                    method,
                    body: Some(_),
                    ..
                } if is_bodyless(method) => Some(format!(
                    "step {} is a {method} request with a body; the body was not sent",
                    index + 1
                )),
                _ => None,
            })
    }
}

/// Whether requests with `method` carry no body
#[must_use]
pub fn is_bodyless(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

fn id_pattern() -> &'static Regex {
    static ID: std::sync::LazyLock<Regex> = std::sync::LazyLock::new(|| {
        Regex::new(r"^F\d+-[a-z0-9][a-z0-9-]{0,60}$").expect("scenario id pattern is valid")
    });

    &ID
}

/// Check one scenario against the feature ids of the spec
///
/// # Errors
///
/// Returns a message for the agent describing the first problem
pub fn validate(scenario: &Scenario, features: &[String]) -> std::result::Result<(), String> {
    if !features.contains(&scenario.feature) {
        return Err(format!(
            "feature `{}` is not in the spec; use one of {features:?}",
            scenario.feature
        ));
    }

    if !id_pattern().is_match(&scenario.id)
        || !scenario.id.starts_with(&format!("{}-", scenario.feature))
    {
        return Err(format!(
            "id `{}` must be the feature id, a dash, and lowercase words joined by dashes, \
             for example `{}-create-item`",
            scenario.id, scenario.feature
        ));
    }

    if scenario.steps.is_empty() || scenario.steps.len() > MAX_STEPS {
        return Err(format!("a scenario needs 1 to {MAX_STEPS} steps"));
    }

    for (index, step) in scenario.steps.iter().enumerate() {
        validate_step(step).map_err(|message| format!("step {}: {message}", index + 1))?;
    }

    Ok(())
}

fn validate_step(step: &Step) -> std::result::Result<(), String> {
    match step {
        Step::Http {
            method,
            path,
            body,
            expect_status,
            expect_keys,
        } => {
            if !METHODS.contains(&method.as_str()) {
                return Err(format!("method must be one of {METHODS:?}, in capitals"));
            }

            step_path(path)?;

            if body
                .as_ref()
                .is_some_and(|body| body.to_string().len() > MAX_BODY_BYTES)
            {
                return Err(format!("body is larger than {MAX_BODY_BYTES} bytes"));
            }

            if !(100..=599).contains(expect_status) {
                return Err("expect_status must be an HTTP status from 100 to 599".to_owned());
            }

            if expect_keys.len() > MAX_KEYS || expect_keys.iter().any(|key| !valid_key(key)) {
                return Err(format!(
                    "expect_keys holds at most {MAX_KEYS} keys of 1 to 64 letters, digits, \
                     underscores, dashes, or at signs"
                ));
            }

            Ok(())
        }
        Step::Visit { path } => step_path(path),
        Step::Click { text: value }
        | Step::Fill { label: value, .. }
        | Step::ExpectText { contains: value } => {
            text_ok(value)?;

            if let Step::Fill { value, .. } = step
                && value.chars().count() > MAX_TEXT_CHARS
            {
                return Err(format!("value is longer than {MAX_TEXT_CHARS} characters"));
            }

            Ok(())
        }
    }
}

/// Whether `key` can be checked as `"key":` in a response body, in the sandbox and on the host
#[must_use]
pub fn valid_key(key: &str) -> bool {
    (1..=64).contains(&key.len())
        && key
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '-' | '@'))
}

fn text_ok(text: &str) -> std::result::Result<(), String> {
    if text.trim().is_empty() || text.chars().count() > MAX_TEXT_CHARS {
        return Err(format!("text must be 1 to {MAX_TEXT_CHARS} characters"));
    }

    Ok(())
}

/// A path must stay on the app's own origin and must not lead to a login, payment, or account
/// page
fn step_path(path: &str) -> std::result::Result<(), String> {
    url_path("path", path)?;

    let base = url::Url::parse("http://scenario.invalid").expect("base URL is valid");
    let url = base
        .join(path)
        .map_err(|_| "path is not a valid URL path".to_owned())?;

    if let Some(segment) = blocked_segment(&url) {
        return Err(format!(
            "the path contains `{segment}`; login, sign-up, payment, and account pages are not \
             part of a scenario"
        ));
    }

    Ok(())
}

/// Problems with the set as a whole: ids repeat, an id lacks its feature prefix, or a feature has
/// no scenario
#[must_use]
pub fn coverage_problems(features: &[String], scenarios: &[Scenario]) -> Vec<String> {
    let mut problems = Vec::new();
    let mut seen = std::collections::HashSet::new();

    for scenario in scenarios {
        if !seen.insert(scenario.id.as_str()) {
            problems.push(format!("scenario id `{}` is used twice", scenario.id));
        }

        if !scenario.id.starts_with(&format!("{}-", scenario.feature)) {
            problems.push(format!(
                "scenario `{}` is not prefixed by its feature `{}`",
                scenario.id, scenario.feature
            ));
        }
    }

    for feature in features {
        if !scenarios
            .iter()
            .any(|scenario| &scenario.feature == feature)
        {
            problems.push(format!("feature {feature} has no scenario"));
        }
    }

    problems
}

/// Read every scenario file of a folder, sorted by id
///
/// # Errors
///
/// Returns an error when a file cannot be read or does not parse as a scenario
pub fn load_all(dir: &Path) -> Result<Vec<Scenario>> {
    let mut scenarios = Vec::new();
    let entries = match std::fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(scenarios),
        Err(err) => return Err(err.into()),
    };

    for entry in entries {
        let path = entry?.path();

        if path.extension().is_some_and(|ext| ext == "json") && path.is_file() {
            scenarios.push(serde_json::from_slice(&std::fs::read(&path)?)?);
        }
    }

    scenarios.sort_by(|a: &Scenario, b| a.id.cmp(&b.id));

    Ok(scenarios)
}

/// What generation produced
#[derive(Debug)]
pub struct Generated {
    /// Scenarios on disk, sorted by id
    pub scenarios: Vec<Scenario>,
    /// Model usage
    pub usage: Usage,
}

/// Run the scenario agent on the clean spec and check that every feature has a scenario
///
/// The agent sees only the clean spec: no study material, no target, no build output
///
/// # Errors
///
/// Returns [`Error::Stage`] when the spec has no features or a feature still has no scenario
/// after the follow-up rounds, and any provider or I/O error
pub async fn generate(
    provider: &dyn Provider,
    spec_dir: &Path,
    scenario_dir: &Path,
    transcripts: PathBuf,
) -> Result<Generated> {
    let spec = Spec::read(spec_dir)?;
    let features: Vec<String> = spec.features().into_iter().map(|f| f.id).collect();

    if features.is_empty() {
        return Err(stage_error(
            "the spec has no features to write scenarios for",
        ));
    }

    std::fs::create_dir_all(scenario_dir)?;

    let agent = Agent::new(
        Stage::Verify,
        provider,
        SYSTEM_PROMPT.to_owned(),
        tools(
            spec_dir.to_path_buf(),
            scenario_dir.to_path_buf(),
            features.clone(),
        ),
        Effort::Medium,
        transcripts,
    )?;
    let mut conversation = agent.conversation();
    let mut usage = agent
        .continue_with(
            &mut conversation,
            &format!(
                "Write scenarios for the features {}. Read the spec first, then call \
                 write_scenario once per scenario.",
                features.join(", ")
            ),
        )
        .await?
        .usage;
    let mut rounds = 0;

    loop {
        let scenarios = load_all(scenario_dir)?;
        let problems = coverage_problems(&features, &scenarios);

        if problems.is_empty() {
            return Ok(Generated { scenarios, usage });
        }

        if rounds >= MAX_COVERAGE_ROUNDS {
            return Err(stage_error(format!(
                "the scenarios do not cover the spec after {MAX_COVERAGE_ROUNDS} follow-ups: {}",
                problems.join("; ")
            )));
        }

        rounds += 1;

        let more = agent
            .continue_with(
                &mut conversation,
                &format!(
                    "The scenarios are not complete yet: {}. Write what is missing with \
                     write_scenario.",
                    problems.join("; ")
                ),
            )
            .await?;

        usage.input_tokens += more.usage.input_tokens;
        usage.output_tokens += more.usage.output_tokens;
        usage.cache_read_input_tokens += more.usage.cache_read_input_tokens;
        usage.cache_creation_input_tokens += more.usage.cache_creation_input_tokens;
    }
}

/// The tools of the scenario agent: the spec, a writer, and a lister
fn tools(spec_dir: PathBuf, scenario_dir: PathBuf, features: Vec<String>) -> Vec<Box<dyn Tool>> {
    let state = Arc::new(Writer {
        dir: scenario_dir,
        features,
        lock: Mutex::new(()),
    });

    vec![
        Box::new(ReadSpecSection { dir: spec_dir }),
        Box::new(WriteScenario(Arc::clone(&state))),
        Box::new(ListScenarios(state)),
    ]
}

struct Writer {
    dir: PathBuf,
    features: Vec<String>,
    lock: Mutex<()>,
}

struct WriteScenario(Arc<Writer>);

#[async_trait::async_trait]
impl Tool for WriteScenario {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "write_scenario".to_owned(),
            description: "Save one scenario. Each step has a `do` of http, visit, click, fill, \
                          or expect_text, plus that kind's fields: http needs method, path, \
                          expect_status and may have body and expect_keys; visit needs path; \
                          click needs text; fill needs label and value; expect_text needs \
                          contains. Unknown fields are refused"
                .to_owned(),
            schema: schema(
                &json!({
                    "id": { "type": "string", "description": "Feature id, a dash, and a short name, such as F3-create-item" },
                    "feature": { "type": "string", "description": "Feature id such as F3" },
                    "rebuild_only": { "type": "boolean", "description": "Set when a step changes data or needs an account" },
                    "steps": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "properties": {
                                "do": { "type": "string", "enum": ["http", "visit", "click", "fill", "expect_text"] },
                                "method": { "type": "string" },
                                "path": { "type": "string" },
                                "body": {},
                                "expect_status": { "type": "integer" },
                                "expect_keys": { "type": "array", "items": { "type": "string" } },
                                "text": { "type": "string" },
                                "label": { "type": "string" },
                                "value": { "type": "string" },
                                "contains": { "type": "string" },
                            },
                            "required": ["do"],
                        },
                    },
                }),
                &["id", "feature", "steps"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let scenario: Scenario = match serde_json::from_value(input) {
            Ok(scenario) => scenario,
            Err(err) => return ToolOutput::Error(format!("the scenario is not valid: {err}")),
        };

        if let Err(message) = validate(&scenario, &self.0.features) {
            return ToolOutput::Error(message);
        }

        let _guard = self
            .0
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = self.0.dir.join(format!("{}.json", scenario.id));

        if path.exists() {
            return ToolOutput::Error(format!(
                "a scenario with id `{}` exists already; pick another id",
                scenario.id
            ));
        }

        match write_json_atomic(&path, &scenario) {
            Ok(()) => ToolOutput::Text(format!("Saved {}", scenario.id)),
            Err(err) => ToolOutput::Error(format!("could not save the scenario: {err}")),
        }
    }
}

struct ListScenarios(Arc<Writer>);

#[async_trait::async_trait]
impl Tool for ListScenarios {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "list_scenarios".to_owned(),
            description: "List the scenarios saved so far, with their feature and step count"
                .to_owned(),
            schema: schema(&json!({}), &[]),
        }
    }

    async fn call(&self, _input: Value) -> ToolOutput {
        match load_all(&self.0.dir) {
            Ok(scenarios) if scenarios.is_empty() => ToolOutput::Text("(none yet)".to_owned()),
            Ok(scenarios) => ToolOutput::Text(
                scenarios
                    .iter()
                    .map(|s| format!("{} ({}, {} steps)", s.id, s.feature, s.steps.len()))
                    .collect::<Vec<_>>()
                    .join("\n"),
            ),
            Err(err) => ToolOutput::Error(format!("could not list the scenarios: {err}")),
        }
    }
}

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: Stage::Verify.name(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests;
