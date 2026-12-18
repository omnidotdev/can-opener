//! Tool-use agent loop

use std::io::Write as _;
use std::panic::AssertUnwindSafe;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use futures_util::FutureExt as _;
use futures_util::future::join_all;
use serde_json::{Map, Value, json};

use crate::model::{Effort, Provider, Reply, Stop, ToolSpec, Turn, Usage};
use crate::run::Stage;
use crate::util::{now_rfc3339, sha256_hex};
use crate::{Error, Result};

const DEFAULT_MAX_TURNS: usize = 200;
const DEFAULT_TOOL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// Waits before each retry of a request that failed in a transient way
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(2),
    Duration::from_secs(8),
    Duration::from_secs(30),
];

/// Tool results older than this many messages may be trimmed from the history
const KEEP_RECENT_MESSAGES: usize = 12;

/// Bytes of older tool results that trigger a trim; trimming in batches keeps the prompt cache
/// valid between trims
const TRIM_THRESHOLD_BYTES: usize = 400_000;

/// Results shorter than this are not worth trimming
const MIN_TRIM_BYTES: usize = 200;

const TRIMMED: &str = "[earlier tool output trimmed]";
const INVALID_JSON: &str = "INVALID_JSON: tool input was not valid JSON; send the call again";
const TRUNCATED: &str =
    "Truncated by max_tokens before this call finished; send it again, smaller if needed";

static RUN_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Result of running a tool
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolOutput {
    /// Plain text result
    Text(String),
    /// Content blocks, for example text and images
    Blocks(Vec<Value>),
    /// The call failed; the message is sent back to the model as an error result
    Error(String),
}

/// A client tool the model may call
///
/// When the model emits several tool calls in one turn, the agent runs them concurrently, so
/// `call` may be entered many times at once and must not assume exclusive access
#[async_trait::async_trait]
pub trait Tool: Send + Sync {
    /// Name, description, and input schema
    fn spec(&self) -> ToolSpec;

    /// Run the tool on schema-valid input
    async fn call(&self, input: Value) -> ToolOutput;
}

/// What an agent run produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outcome {
    /// Text of the final assistant reply
    pub text: String,
    /// Usage summed over every request
    pub usage: Usage,
    /// Number of requests sent
    pub turns: usize,
}

/// The growing message history of one agent conversation
#[derive(Debug)]
pub struct Conversation {
    run_id: String,
    turn: Turn,
    recorded: usize,
    sent: usize,
    // Input, output, and cache tokens used so far, across every call on this conversation
    spent: u64,
}

/// One stage's agent: a system prompt, a tool set, and a provider
pub struct Agent<'a> {
    /// Stage the agent runs for
    pub stage: Stage,
    /// Model API
    pub provider: &'a dyn Provider,
    /// System prompt
    pub system: String,
    /// Tools sorted by name for prompt-cache stability
    pub tools: Vec<Box<dyn Tool>>,
    /// Reasoning effort
    pub effort: Effort,
    /// Most requests one run may send (default 200)
    pub max_turns: usize,
    /// Longest one tool call may run before it becomes a `TIMEOUT` error (default 15 minutes)
    pub tool_timeout: Duration,
    /// Most tokens (input, output, cache writes, and a tenth of cache reads) one conversation may use across
    /// all its calls, when set
    pub token_budget: Option<u64>,
    /// Waits before each retry of a request that failed in a transient way; one entry per retry
    pub retry_delays: Vec<Duration>,
    /// Folder for the stage transcripts
    pub transcript_dir: PathBuf,
    // Specs read once at construction; `tools` must not be changed afterwards
    specs: Vec<ToolSpec>,
}

impl<'a> Agent<'a> {
    /// Build an agent, sorting the tools by name
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when two tools share a name
    pub fn new(
        stage: Stage,
        provider: &'a dyn Provider,
        system: String,
        tools: Vec<Box<dyn Tool>>,
        effort: Effort,
        transcript_dir: PathBuf,
    ) -> Result<Self> {
        let mut pairs: Vec<(ToolSpec, Box<dyn Tool>)> =
            tools.into_iter().map(|tool| (tool.spec(), tool)).collect();

        pairs.sort_by(|a, b| a.0.name.cmp(&b.0.name));

        if let Some([(first, _), _]) = pairs
            .windows(2)
            .find(|pair| pair[0].0.name == pair[1].0.name)
        {
            return Err(Error::Config(format!(
                "duplicate tool name `{}`",
                first.name
            )));
        }

        let (specs, tools) = pairs.into_iter().unzip();

        Ok(Self {
            stage,
            provider,
            system,
            tools,
            effort,
            max_turns: DEFAULT_MAX_TURNS,
            tool_timeout: DEFAULT_TOOL_TIMEOUT,
            token_budget: None,
            retry_delays: RETRY_DELAYS.to_vec(),
            transcript_dir,
            specs,
        })
    }

    /// Run until the model ends its turn and return the final assistant text
    ///
    /// # Errors
    ///
    /// Returns [`Error::Refusal`] when the model refuses, [`Error::Stage`] on an unexpected stop
    /// reason or when `max_turns` requests were sent, and any provider or I/O error
    pub async fn run(&self, task: &str) -> Result<Outcome> {
        let mut conversation = self.conversation();

        self.continue_with(&mut conversation, task).await
    }

    /// Cap the tokens a conversation may use across all its calls
    ///
    /// Input, output, and cache writes count in full, cache reads at a tenth
    ///
    /// The request that crosses the cap still completes; the call then fails with a stage error
    #[must_use]
    pub const fn with_token_budget(mut self, budget: u64) -> Self {
        self.token_budget = Some(budget);

        self
    }

    /// Start an empty conversation, to be driven with [`Agent::continue_with`]
    #[must_use]
    pub fn conversation(&self) -> Conversation {
        Conversation {
            run_id: format!(
                "{}-{}",
                now_rfc3339(),
                RUN_COUNTER.fetch_add(1, Ordering::Relaxed)
            ),
            turn: Turn {
                system: self.system.clone(),
                tools: self.specs.clone(),
                messages: Vec::new(),
                effort: self.effort,
            },
            recorded: 0,
            spent: 0,
            sent: 0,
        }
    }

    /// Add `task` as a new user message to `conversation` and run until the model ends its turn
    ///
    /// The history is append-only, so a follow-up task sees everything the agent already did.
    /// `max_turns` applies per call; the returned [`Outcome`] counts only this call's requests
    ///
    /// # Errors
    ///
    /// Same as [`Agent::run`]
    pub async fn continue_with(
        &self,
        conversation: &mut Conversation,
        task: &str,
    ) -> Result<Outcome> {
        std::fs::create_dir_all(&self.transcript_dir)?;

        let Conversation {
            run_id,
            turn,
            recorded,
            sent,
            spent,
        } = conversation;

        turn.messages.push(json!({
            "role": "user",
            "content": [{ "type": "text", "text": task }],
        }));

        let mut usage = Usage::default();
        let mut turns = 0;

        loop {
            if turns >= self.max_turns {
                return Err(self.stage_error("turn limit reached"));
            }

            trim_old_tool_results(&mut turn.messages);

            let reply = self.send_with_retry(turn, &mut usage, spent).await?;

            turns += 1;
            *sent += 1;
            self.record(run_id, *sent, *recorded, turn, &reply)?;
            *recorded = turn.messages.len();
            add_usage(&mut usage, &reply.usage);
            *spent += total_tokens(&reply.usage);

            if let Some(budget) = self.token_budget
                && *spent > budget
            {
                return Err(Error::BudgetExceeded {
                    budget,
                    spent: *spent,
                });
            }

            let Reply {
                content,
                stop,
                invalid_tool_inputs,
                ..
            } = reply;
            let text = final_text(&content);
            let calls: Vec<Value> = content
                .iter()
                .filter(|block| block["type"] == "tool_use")
                .cloned()
                .collect();

            // History is append-only: the assistant content goes back exactly as received
            turn.messages
                .push(json!({ "role": "assistant", "content": content }));

            match stop {
                Stop::EndTurn => return Ok(Outcome { text, usage, turns }),
                Stop::ToolUse => {
                    if calls.is_empty() {
                        return Err(self.stage_error("tool_use stop without any tool call"));
                    }

                    let results = join_all(
                        calls
                            .iter()
                            .map(|call| self.run_call(call, &invalid_tool_inputs)),
                    )
                    .await;

                    turn.messages
                        .push(json!({ "role": "user", "content": results }));
                }
                // The assistant content is already appended; send the same conversation again
                Stop::PauseTurn => {}
                Stop::MaxTokens => {
                    // A call cut off mid-input is never run, but each still needs a result
                    let mut content: Vec<Value> = calls
                        .iter()
                        .map(|call| {
                            tool_result(call["id"].as_str().unwrap_or_default(), TRUNCATED, true)
                        })
                        .collect();

                    content.push(json!({ "type": "text", "text": "Continue." }));
                    turn.messages
                        .push(json!({ "role": "user", "content": content }));
                }
                Stop::Refusal {
                    category,
                    explanation,
                } => {
                    return Err(Error::Refusal {
                        category,
                        explanation,
                    });
                }
                Stop::Other(reason) => {
                    return Err(self.stage_error(format!("unexpected stop reason `{reason}`")));
                }
            }
        }
    }

    /// Send the turn, repeating it after a transient failure
    ///
    /// Nothing has run on a reply that never completed, so a repeat changes no state. Tokens a
    /// failed attempt used are added to `usage` and `spent`
    async fn send_with_retry(
        &self,
        turn: &Turn,
        usage: &mut Usage,
        spent: &mut u64,
    ) -> Result<Reply> {
        let mut attempt = 0;

        loop {
            let error = match self.provider.send(turn).await {
                Ok(reply) => return Ok(reply),
                Err(error) => error,
            };
            let partial = error.partial_usage();

            add_usage(usage, &partial);
            *spent += total_tokens(&partial);

            let Some(delay) = self
                .retry_delays
                .get(attempt)
                .filter(|_| error.is_transient())
            else {
                return Err(error.into_cause());
            };

            eprintln!(
                "note: the model request failed ({}); retrying in {}s",
                error,
                delay.as_secs()
            );
            tokio::time::sleep(*delay).await;
            attempt += 1;
        }
    }

    fn stage_error(&self, reason: impl Into<String>) -> Error {
        Error::Stage {
            stage: self.stage.name(),
            reason: reason.into(),
        }
    }

    /// Run one tool call; a panic or a timeout becomes an error result
    async fn run_call(&self, block: &Value, invalid: &[(String, String)]) -> Value {
        let id = block["id"].as_str().unwrap_or_default();
        let name = block["name"].as_str().unwrap_or_default();

        if invalid.iter().any(|(bad, _)| bad == id) {
            return tool_result(id, INVALID_JSON, true);
        }

        let Some(index) = self.specs.iter().position(|spec| spec.name == name) else {
            return tool_result(id, &format!("UNKNOWN_TOOL: no tool named `{name}`"), true);
        };

        if let Err(reason) = validate(&self.specs[index].schema, &block["input"], "input") {
            return tool_result(id, &format!("INVALID_INPUT: {reason}"), true);
        }

        let call = AssertUnwindSafe(self.tools[index].call(block["input"].clone())).catch_unwind();

        match tokio::time::timeout(self.tool_timeout, call).await {
            Err(_) => tool_result(
                id,
                &format!(
                    "TIMEOUT: tool `{name}` ran longer than {:?}",
                    self.tool_timeout
                ),
                true,
            ),
            Ok(Err(_)) => tool_result(id, &format!("PANIC: tool `{name}` crashed"), true),
            Ok(Ok(ToolOutput::Text(text))) => tool_result(id, &text, false),
            Ok(Ok(ToolOutput::Blocks(blocks))) => tool_result_with(id, Value::Array(blocks), false),
            Ok(Ok(ToolOutput::Error(message))) => tool_result(id, &message, true),
        }
    }

    /// Append the metadata line, and the full request delta and reply, for one send
    ///
    /// `since` is how many messages earlier sends already recorded
    fn record(
        &self,
        run_id: &str,
        turn_number: usize,
        since: usize,
        turn: &Turn,
        reply: &Reply,
    ) -> Result<()> {
        let stage = self.stage.name();
        let usage = serde_json::to_value(reply.usage)?;
        let at = now_rfc3339();
        let tools = tools_json(&turn.tools);

        append_line(
            &self.transcript_dir,
            &format!("{stage}.jsonl"),
            &json!({
                "run_id": run_id,
                "turn": turn_number,
                "system_sha256": sha256_hex(turn.system.as_bytes()),
                "tools_sha256": sha256_hex(&serde_json::to_vec(&tools)?),
                "messages_sha256": sha256_hex(&serde_json::to_vec(&turn.messages)?),
                "provider": self.provider.id(),
                "model": reply.model,
                "usage": usage,
                "stop": stop_name(&reply.stop),
                "at": at,
            }),
        )?;

        let mut request = Map::new();

        // System and tools never change within a run, so only the first line carries them
        if turn_number == 1 {
            request.insert("system".to_owned(), json!(turn.system));
            request.insert("tools".to_owned(), tools);
        }

        request.insert("new_messages".to_owned(), json!(&turn.messages[since..]));

        append_line(
            &self.transcript_dir,
            &format!("{stage}.full.jsonl"),
            &json!({
                "run_id": run_id,
                "turn": turn_number,
                "at": at,
                "request": request,
                "reply": {
                    "content": reply.content,
                    "stop": stop_name(&reply.stop),
                    "usage": usage,
                    "model": reply.model,
                    "invalid_tool_inputs": reply.invalid_tool_inputs,
                },
            }),
        )
    }
}

fn tool_result(id: &str, text: &str, is_error: bool) -> Value {
    tool_result_with(id, json!(text), is_error)
}

fn tool_result_with(id: &str, content: Value, is_error: bool) -> Value {
    let mut block = Map::new();

    block.insert("type".to_owned(), json!("tool_result"));
    block.insert("tool_use_id".to_owned(), json!(id));
    block.insert("content".to_owned(), content);

    if is_error {
        block.insert("is_error".to_owned(), json!(true));
    }

    Value::Object(block)
}

fn final_text(content: &[Value]) -> String {
    content
        .iter()
        .filter(|block| block["type"] == "text")
        .filter_map(|block| block["text"].as_str())
        .collect()
}

/// Tokens a request counts against the budget: cache reads are a tenth of a token each, the
/// price ratio, so a long conversation that re-reads its cached history each turn is not
/// charged the full history every time
const fn total_tokens(usage: &Usage) -> u64 {
    usage.input_tokens
        + usage.output_tokens
        + usage.cache_creation_input_tokens
        + usage.cache_read_input_tokens / 10
}

/// Replace the content of older tool results with a short placeholder once they add up to
/// [`TRIM_THRESHOLD_BYTES`]
///
/// Only the content changes, so every `tool_use` keeps its `tool_result`. The last
/// [`KEEP_RECENT_MESSAGES`] messages stay whole
fn trim_old_tool_results(messages: &mut [Value]) {
    let end = messages.len().saturating_sub(KEEP_RECENT_MESSAGES);
    let mut targets: Vec<(usize, usize)> = Vec::new();
    let mut bytes = 0;

    for (m, message) in messages[..end].iter().enumerate() {
        let Some(blocks) = message["content"].as_array() else {
            continue;
        };

        for (b, block) in blocks.iter().enumerate() {
            if block["type"] != "tool_result" || block["content"] == json!(TRIMMED) {
                continue;
            }

            let size = block["content"].to_string().len();

            if size >= MIN_TRIM_BYTES {
                bytes += size;
                targets.push((m, b));
            }
        }
    }

    if bytes < TRIM_THRESHOLD_BYTES {
        return;
    }

    for (m, b) in targets {
        messages[m]["content"][b]["content"] = json!(TRIMMED);
    }
}

const fn add_usage(total: &mut Usage, more: &Usage) {
    total.input_tokens += more.input_tokens;
    total.output_tokens += more.output_tokens;
    total.cache_read_input_tokens += more.cache_read_input_tokens;
    total.cache_creation_input_tokens += more.cache_creation_input_tokens;
}

fn tools_json(tools: &[ToolSpec]) -> Value {
    Value::Array(
        tools
            .iter()
            .map(|tool| {
                json!({
                    "name": tool.name,
                    "description": tool.description,
                    "schema": tool.schema,
                })
            })
            .collect(),
    )
}

const fn stop_name(stop: &Stop) -> &'static str {
    match stop {
        Stop::EndTurn => "end_turn",
        Stop::ToolUse => "tool_use",
        Stop::MaxTokens => "max_tokens",
        Stop::PauseTurn => "pause_turn",
        Stop::Refusal { .. } => "refusal",
        Stop::Other(_) => "other",
    }
}

fn append_line(dir: &Path, file: &str, line: &Value) -> Result<()> {
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join(file))?;
    let mut text = serde_json::to_string(line)?;

    text.push('\n');
    out.write_all(text.as_bytes())?;

    Ok(())
}

/// Whether `value` has JSON type `kind`; an unknown type name is an error
fn type_matches(kind: &str, value: &Value) -> std::result::Result<bool, String> {
    Ok(match kind {
        "object" => value.is_object(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "array" => value.is_array(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => {
            value.is_i64()
                || value.is_u64()
                || value
                    .as_f64()
                    .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
        }
        other => return Err(format!("unsupported schema type `{other}`")),
    })
}

/// Check `value` against the supported JSON Schema subset: `type` (a name or an array of names),
/// `enum`, `anyOf`, `required`, `properties`, `additionalProperties` (`false` or a schema), and
/// `items`
fn validate(schema: &Value, value: &Value, path: &str) -> std::result::Result<(), String> {
    let kinds: Vec<&str> = match &schema["type"] {
        Value::String(kind) => vec![kind.as_str()],
        Value::Array(kinds) => kinds.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };

    if !kinds.is_empty() {
        let mut matched = false;

        for kind in &kinds {
            matched |= type_matches(kind, value)?;
        }

        if !matched {
            return Err(format!("`{path}` must be of type {}", kinds.join(" or ")));
        }
    }

    if let Some(branches) = schema["anyOf"].as_array()
        && !branches
            .iter()
            .any(|branch| validate(branch, value, path).is_ok())
    {
        return Err(format!("`{path}` does not match any allowed schema"));
    }

    if let Some(options) = schema["enum"].as_array()
        && !options.contains(value)
    {
        return Err(format!(
            "`{path}` must be one of {}",
            Value::Array(options.clone())
        ));
    }

    if let Some(object) = value.as_object() {
        for name in schema["required"].as_array().into_iter().flatten() {
            if let Some(name) = name.as_str()
                && !object.contains_key(name)
            {
                return Err(format!("`{path}` is missing required property `{name}`"));
            }
        }

        let properties = schema["properties"].as_object();
        let extra = &schema["additionalProperties"];

        for (key, item) in object {
            let child = format!("{path}.{key}");

            match properties.and_then(|props| props.get(key)) {
                Some(property) => validate(property, item, &child)?,
                None if *extra == false => {
                    return Err(format!("`{path}` has unexpected property `{key}`"));
                }
                None if extra.is_object() => validate(extra, item, &child)?,
                None => {}
            }
        }
    }

    if let (Some(items), Some(array)) = (schema.get("items"), value.as_array()) {
        for (index, item) in array.iter().enumerate() {
            validate(items, item, &format!("{path}[{index}]"))?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use serde_json::{Value, json};

    use super::{Agent, Tool, ToolOutput, tools_json, validate};
    use crate::model::mock::ScriptedProvider;
    use crate::model::{Effort, Reply, Stop, ToolSpec, Usage};
    use crate::run::Stage;
    use crate::util::sha256_hex;
    use crate::{Error, Result};

    struct Recorder {
        name: &'static str,
        schema: Value,
        output: ToolOutput,
        calls: Arc<Mutex<Vec<Value>>>,
    }

    impl Recorder {
        fn tool(name: &'static str, schema: Value) -> (Box<dyn Tool>, Arc<Mutex<Vec<Value>>>) {
            let calls = Arc::new(Mutex::new(Vec::new()));
            let tool = Self {
                name,
                schema,
                output: ToolOutput::Text(format!("{name} done")),
                calls: Arc::clone(&calls),
            };

            (Box::new(tool), calls)
        }
    }

    #[async_trait::async_trait]
    impl Tool for Recorder {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: self.name.to_owned(),
                description: format!("the {} tool", self.name),
                schema: self.schema.clone(),
            }
        }

        async fn call(&self, input: Value) -> ToolOutput {
            self.calls.lock().unwrap().push(input);
            self.output.clone()
        }
    }

    struct Fixed(&'static str, ToolOutput);

    #[async_trait::async_trait]
    impl Tool for Fixed {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: self.0.to_owned(),
                description: String::new(),
                schema: json!({ "type": "object" }),
            }
        }

        async fn call(&self, _input: Value) -> ToolOutput {
            self.1.clone()
        }
    }

    fn loose() -> Value {
        json!({ "type": "object" })
    }

    fn agent<'a>(
        provider: &'a ScriptedProvider,
        tools: Vec<Box<dyn Tool>>,
        dir: &std::path::Path,
    ) -> Result<Agent<'a>> {
        Agent::new(
            Stage::Scout,
            provider,
            "sys".to_owned(),
            tools,
            Effort::High,
            dir.to_path_buf(),
        )
    }

    fn results(turn: &crate::model::Turn) -> Vec<Value> {
        turn.messages.last().unwrap()["content"]
            .as_array()
            .unwrap()
            .clone()
    }

    fn quick(agent: Agent<'_>) -> Agent<'_> {
        Agent {
            retry_delays: vec![std::time::Duration::ZERO; 3],
            ..agent
        }
    }

    fn transient(input_tokens: u64) -> Error {
        Error::Partial {
            cause: Box::new(Error::Api {
                status: 529,
                message: "overloaded".to_owned(),
            }),
            usage: Usage {
                input_tokens,
                ..Usage::default()
            },
        }
    }

    #[tokio::test]
    async fn transient_failure_is_retried_and_its_usage_counted() {
        let dir = tempfile::tempdir().unwrap();
        let provider =
            ScriptedProvider::from_results(vec![Err(transient(7)), Ok(Reply::text("ok"))]);
        let agent = quick(agent(&provider, Vec::new(), dir.path()).unwrap());

        let outcome = agent.run("go").await.unwrap();

        assert_eq!(outcome.text, "ok");
        assert_eq!(outcome.usage.input_tokens, 7);
        assert_eq!(provider.turns().len(), 2);
    }

    #[tokio::test]
    async fn retries_stop_after_three_and_return_the_cause() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::from_results(vec![
            Err(transient(0)),
            Err(transient(0)),
            Err(transient(0)),
            Err(transient(0)),
            Ok(Reply::text("never")),
        ]);
        let agent = quick(agent(&provider, Vec::new(), dir.path()).unwrap());

        let err = agent.run("go").await.unwrap_err();

        assert!(matches!(err, Error::Api { status: 529, .. }));
        assert_eq!(provider.turns().len(), 4);
    }

    #[tokio::test]
    async fn client_errors_are_not_retried() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::from_results(vec![
            Err(Error::Api {
                status: 400,
                message: "bad".to_owned(),
            }),
            Ok(Reply::text("never")),
        ]);
        let agent = quick(agent(&provider, Vec::new(), dir.path()).unwrap());

        let err = agent.run("go").await.unwrap_err();

        assert!(matches!(err, Error::Api { status: 400, .. }));
        assert_eq!(provider.turns().len(), 1);
    }

    #[tokio::test]
    async fn budget_counts_cache_tokens() {
        let dir = tempfile::tempdir().unwrap();
        let mut reply = Reply::text("x");

        reply.usage = Usage {
            input_tokens: 1,
            output_tokens: 1,
            cache_read_input_tokens: 50,
            cache_creation_input_tokens: 50,
        };
        let provider = ScriptedProvider::new(vec![reply]);
        let agent = agent(&provider, Vec::new(), dir.path())
            .unwrap()
            .with_token_budget(50);

        let err = agent.run("go").await.unwrap_err();

        assert!(matches!(err, Error::BudgetExceeded { spent: 57, .. }));
    }

    #[test]
    fn old_tool_results_are_trimmed_but_stay_paired() {
        let big = "x".repeat(120_000);
        let mut messages = Vec::new();

        for i in 0..10 {
            messages.push(json!({ "role": "assistant", "content": [
                { "type": "tool_use", "id": format!("t{i}"), "name": "read", "input": {} }
            ]}));
            messages.push(json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": format!("t{i}"), "content": big }
            ]}));
        }

        super::trim_old_tool_results(&mut messages);

        assert_eq!(
            messages[1]["content"][0]["content"],
            "[earlier tool output trimmed]"
        );
        assert_eq!(messages[1]["content"][0]["tool_use_id"], "t0");
        assert_eq!(messages[19]["content"][0]["content"], big);

        // Small histories are left alone
        let mut small = vec![
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "s", "content": "y".repeat(1000) }
            ]});
            30
        ];

        super::trim_old_tool_results(&mut small);

        assert_eq!(small[0]["content"][0]["content"], "y".repeat(1000).as_str());
    }

    #[tokio::test]
    async fn single_text_reply_writes_a_transcript_line() {
        let dir = tempfile::tempdir().unwrap();
        let mut reply = Reply::text("all done");

        reply.usage = Usage {
            input_tokens: 5,
            output_tokens: 2,
            ..Usage::default()
        };
        let provider = ScriptedProvider::new(vec![reply]);
        let (tool, _) = Recorder::tool("read", loose());
        let agent = agent(&provider, vec![tool], dir.path()).unwrap();

        let outcome = agent.run("do it").await.unwrap();

        assert_eq!(outcome.text, "all done");
        assert_eq!(outcome.turns, 1);
        assert_eq!(outcome.usage.input_tokens, 5);

        let text = std::fs::read_to_string(dir.path().join("scout.jsonl")).unwrap();
        let lines: Vec<Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();

        assert_eq!(lines.len(), 1);

        let sent = provider.turns().remove(0);
        let line = &lines[0];

        assert_eq!(line["turn"], 1);
        assert!(line["run_id"].as_str().unwrap().contains('T'));
        assert_eq!(line["system_sha256"], sha256_hex(b"sys"));
        assert_eq!(
            line["tools_sha256"],
            sha256_hex(&serde_json::to_vec(&tools_json(&sent.tools)).unwrap())
        );
        assert_eq!(
            line["messages_sha256"],
            sha256_hex(
                &serde_json::to_vec(&json!([
                    { "role": "user", "content": [{ "type": "text", "text": "do it" }] },
                ]))
                .unwrap()
            )
        );
        assert_eq!(line["provider"], "mock:scripted");
        assert_eq!(line["model"], "mock");
        assert_eq!(line["stop"], "end_turn");
        assert_eq!(line["usage"]["input_tokens"], 5);
        assert!(line["at"].as_str().unwrap().ends_with('Z'));

        let full = std::fs::read_to_string(dir.path().join("scout.full.jsonl")).unwrap();
        let full: Value = serde_json::from_str(full.lines().next().unwrap()).unwrap();

        assert_eq!(
            full["request"]["new_messages"][0]["content"][0]["text"],
            "do it"
        );
        assert_eq!(full["reply"]["content"][0]["text"], "all done");
    }

    #[tokio::test]
    async fn parallel_tool_calls_yield_one_user_message_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let thinking = json!({ "type": "thinking", "thinking": "hmm", "signature": "sig==" });
        let mut first = Reply::tool_uses(vec![
            ("a".to_owned(), "beta".to_owned(), json!({ "x": 1 })),
            ("b".to_owned(), "alpha".to_owned(), json!({})),
        ]);

        first.content.insert(0, thinking.clone());

        let provider = ScriptedProvider::new(vec![first.clone(), Reply::text("fin")]);
        let (alpha, alpha_calls) = Recorder::tool("alpha", loose());
        let (beta, beta_calls) = Recorder::tool("beta", loose());
        let agent = agent(&provider, vec![beta, alpha], dir.path()).unwrap();

        let outcome = agent.run("go").await.unwrap();

        assert_eq!(outcome.text, "fin");
        assert_eq!(outcome.turns, 2);
        assert_eq!(alpha_calls.lock().unwrap().len(), 1);
        assert_eq!(beta_calls.lock().unwrap()[0], json!({ "x": 1 }));

        let second = &provider.turns()[1];

        assert_eq!(second.messages.len(), 3);
        assert_eq!(second.messages[1]["role"], "assistant");
        assert_eq!(second.messages[1]["content"], json!(first.content));
        assert_eq!(second.messages[1]["content"][0], thinking);
        assert_eq!(second.messages[2]["role"], "user");
        assert_eq!(
            results(second),
            [
                json!({ "type": "tool_result", "tool_use_id": "a", "content": "beta done" }),
                json!({ "type": "tool_result", "tool_use_id": "b", "content": "alpha done" }),
            ]
        );
    }

    #[tokio::test]
    async fn blocks_and_tool_errors_are_returned_to_the_model() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::new(vec![
            Reply::tool_uses(vec![
                ("a".to_owned(), "img".to_owned(), json!({})),
                ("b".to_owned(), "bad".to_owned(), json!({})),
            ]),
            Reply::text("ok"),
        ]);
        let img: Box<dyn Tool> = Box::new(Fixed(
            "img",
            ToolOutput::Blocks(vec![json!({ "type": "text", "text": "pic" })]),
        ));
        let bad: Box<dyn Tool> = Box::new(Fixed("bad", ToolOutput::Error("nope".to_owned())));

        agent(&provider, vec![img, bad], dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        assert_eq!(
            results(&provider.turns()[1]),
            [
                json!({ "type": "tool_result", "tool_use_id": "a",
                        "content": [{ "type": "text", "text": "pic" }] }),
                json!({ "type": "tool_result", "tool_use_id": "b",
                        "content": "nope", "is_error": true }),
            ]
        );
    }

    #[tokio::test]
    async fn invalid_json_input_is_an_error_and_skips_the_tool() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = Reply::tool_use("a", "read", json!({}));

        first.invalid_tool_inputs = vec![("a".to_owned(), "{\"p".to_owned())];

        let provider = ScriptedProvider::new(vec![first, Reply::text("ok")]);
        let (tool, calls) = Recorder::tool("read", loose());

        agent(&provider, vec![tool], dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        assert!(calls.lock().unwrap().is_empty());

        let result = &results(&provider.turns()[1])[0];

        assert_eq!(result["is_error"], true);
        assert_eq!(
            result["content"],
            "INVALID_JSON: tool input was not valid JSON; send the call again"
        );
    }

    #[tokio::test]
    async fn schema_violations_are_invalid_input_errors() {
        let dir = tempfile::tempdir().unwrap();
        let schema = json!({
            "type": "object",
            "required": ["path"],
            "properties": { "path": { "type": "string" } },
            "additionalProperties": false,
        });
        let provider = ScriptedProvider::new(vec![
            Reply::tool_uses(vec![
                ("m".to_owned(), "read".to_owned(), json!({})),
                ("t".to_owned(), "read".to_owned(), json!({ "path": 3 })),
                (
                    "x".to_owned(),
                    "read".to_owned(),
                    json!({ "path": "a", "extra": 1 }),
                ),
                ("ok".to_owned(), "read".to_owned(), json!({ "path": "a" })),
            ]),
            Reply::text("done"),
        ]);
        let (tool, calls) = Recorder::tool("read", schema);

        agent(&provider, vec![tool], dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        let out = results(&provider.turns()[1]);

        for result in &out[..3] {
            assert_eq!(result["is_error"], true);
            assert!(
                result["content"]
                    .as_str()
                    .unwrap()
                    .starts_with("INVALID_INPUT: ")
            );
        }

        assert!(
            out[0]["content"]
                .as_str()
                .unwrap()
                .contains("missing required")
        );
        assert!(out[1]["content"].as_str().unwrap().contains("type string"));
        assert!(
            out[2]["content"]
                .as_str()
                .unwrap()
                .contains("unexpected property")
        );
        assert!(out[3].get("is_error").is_none());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn unknown_tool_is_an_error_result() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::new(vec![
            Reply::tool_use("a", "ghost", json!({})),
            Reply::text("ok"),
        ]);

        agent(&provider, Vec::new(), dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        let result = &results(&provider.turns()[1])[0];

        assert_eq!(result["is_error"], true);
        assert!(result["content"].as_str().unwrap().contains("ghost"));
    }

    #[tokio::test]
    async fn refusal_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::new(vec![Reply::refusal("cyber", "declined")]);

        let err = agent(&provider, Vec::new(), dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            Error::Refusal { ref category, ref explanation }
                if category == "cyber" && explanation == "declined"
        ));
    }

    #[tokio::test]
    async fn max_tokens_appends_continue_then_completes() {
        let dir = tempfile::tempdir().unwrap();
        let mut cut = Reply::text("part one ");

        cut.stop = Stop::MaxTokens;

        let provider = ScriptedProvider::new(vec![cut, Reply::text("part two")]);

        let outcome = agent(&provider, Vec::new(), dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        assert_eq!(outcome.text, "part two");

        let second = &provider.turns()[1];

        assert_eq!(second.messages.len(), 3);
        assert_eq!(second.messages[1]["content"][0]["text"], "part one ");
        assert_eq!(
            second.messages[2],
            json!({ "role": "user", "content": [{ "type": "text", "text": "Continue." }] })
        );
    }

    #[tokio::test]
    async fn pause_turn_resends_without_a_user_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut paused = Reply::text("working");

        paused.stop = Stop::PauseTurn;

        let provider = ScriptedProvider::new(vec![paused, Reply::text("done")]);

        agent(&provider, Vec::new(), dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        let second = &provider.turns()[1];

        assert_eq!(second.messages.len(), 2);
        assert_eq!(second.messages[1]["role"], "assistant");
    }

    #[tokio::test]
    async fn other_stop_reason_is_a_stage_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut odd = Reply::text("x");

        odd.stop = Stop::Other("weird".to_owned());

        let provider = ScriptedProvider::new(vec![odd]);
        let err = agent(&provider, Vec::new(), dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap_err();

        assert!(
            matches!(err, Error::Stage { stage: "scout", ref reason } if reason.contains("weird"))
        );
    }

    #[tokio::test]
    async fn max_turns_stops_the_loop() {
        let dir = tempfile::tempdir().unwrap();
        let replies = (0..5)
            .map(|i| Reply::tool_use(format!("t{i}"), "read", json!({})))
            .collect();
        let provider = ScriptedProvider::new(replies);
        let (tool, _) = Recorder::tool("read", loose());
        let mut agent = agent(&provider, vec![tool], dir.path()).unwrap();

        agent.max_turns = 3;

        let err = agent.run("go").await.unwrap_err();

        assert!(matches!(
            err,
            Error::Stage { stage: "scout", ref reason } if reason == "turn limit reached"
        ));
        assert_eq!(provider.turns().len(), 3);
    }

    #[tokio::test]
    async fn tools_are_sorted_and_duplicates_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::new(vec![Reply::text("x")]);
        let tools = ["zed", "alpha", "mid"]
            .map(|name| Recorder::tool(name, loose()).0)
            .into();
        let agent = agent(&provider, tools, dir.path()).unwrap();

        agent.run("go").await.unwrap();

        let names: Vec<String> = provider.turns()[0]
            .tools
            .iter()
            .map(|t| t.name.clone())
            .collect();

        assert_eq!(names, ["alpha", "mid", "zed"]);

        let dupes = vec![
            Recorder::tool("a", loose()).0,
            Recorder::tool("a", loose()).0,
        ];
        let err = self::agent(&provider, dupes, dir.path()).err().unwrap();

        assert!(matches!(err, Error::Config(ref m) if m.contains("duplicate tool name `a`")));
    }

    #[tokio::test]
    async fn history_is_append_only_across_turns() {
        let dir = tempfile::tempdir().unwrap();
        let mut first = Reply::tool_use("a", "read", json!({}));

        first.content.insert(
            0,
            json!({ "type": "thinking", "thinking": "t", "signature": "s" }),
        );

        let mut cut = Reply::text("mid");

        cut.stop = Stop::MaxTokens;

        let provider = ScriptedProvider::new(vec![first, cut, Reply::text("end")]);
        let (tool, _) = Recorder::tool("read", loose());

        agent(&provider, vec![tool], dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        let turns = provider.turns();

        assert_eq!(turns.len(), 3);

        for pair in turns.windows(2) {
            let (before, after) = (&pair[0].messages, &pair[1].messages);

            assert!(after.len() > before.len());
            assert_eq!(&after[..before.len()], &before[..]);
        }
    }

    #[test]
    fn validator_supports_enum_items_and_numbers() {
        let schema = json!({
            "type": "object",
            "properties": {
                "mode": { "enum": ["a", "b"] },
                "n": { "type": "integer" },
                "f": { "type": "number" },
                "ok": { "type": "boolean" },
                "list": { "type": "array", "items": { "type": "string" } },
            },
        });

        assert!(
            validate(
                &schema,
                &json!({ "mode": "a", "n": 2, "f": 1.5, "ok": true,
            "list": ["x"] }),
                "input"
            )
            .is_ok()
        );
        assert!(validate(&schema, &json!({ "mode": "c" }), "input").is_err());
        assert!(validate(&schema, &json!({ "n": 1.5 }), "input").is_err());
        assert!(validate(&schema, &json!({ "f": "1" }), "input").is_err());
        assert!(validate(&schema, &json!({ "ok": 1 }), "input").is_err());
        assert!(validate(&schema, &json!({ "list": ["x", 2] }), "input").is_err());
        assert!(validate(&schema, &json!([]), "input").is_err());
    }

    struct Slow;

    #[async_trait::async_trait]
    impl Tool for Slow {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: "slow".to_owned(),
                description: String::new(),
                schema: json!({ "type": "object" }),
            }
        }

        async fn call(&self, _input: Value) -> ToolOutput {
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
            ToolOutput::Text("late".to_owned())
        }
    }

    struct Boom;

    #[async_trait::async_trait]
    impl Tool for Boom {
        fn spec(&self) -> ToolSpec {
            ToolSpec {
                name: "boom".to_owned(),
                description: String::new(),
                schema: json!({ "type": "object" }),
            }
        }

        async fn call(&self, _input: Value) -> ToolOutput {
            panic!("tool bug");
        }
    }

    #[tokio::test]
    async fn truncated_tool_calls_get_error_results_and_continue_in_one_message() {
        let dir = tempfile::tempdir().unwrap();
        let mut cut = Reply::tool_uses(vec![
            ("a".to_owned(), "read".to_owned(), json!({ "p": 1 })),
            ("b".to_owned(), "read".to_owned(), json!({})),
        ]);

        cut.stop = Stop::MaxTokens;
        cut.content
            .insert(0, json!({ "type": "text", "text": "so far" }));

        let provider = ScriptedProvider::new(vec![cut, Reply::text("end")]);
        let (tool, calls) = Recorder::tool("read", loose());

        agent(&provider, vec![tool], dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        assert!(calls.lock().unwrap().is_empty());

        let second = &provider.turns()[1];
        let msg =
            "Truncated by max_tokens before this call finished; send it again, smaller if needed";

        assert_eq!(second.messages.len(), 3);
        assert_eq!(
            second.messages[2],
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "a", "content": msg, "is_error": true },
                { "type": "tool_result", "tool_use_id": "b", "content": msg, "is_error": true },
                { "type": "text", "text": "Continue." },
            ] })
        );
    }

    #[tokio::test(start_paused = true)]
    async fn slow_tool_times_out() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::new(vec![
            Reply::tool_use("a", "slow", json!({})),
            Reply::text("ok"),
        ]);
        let mut agent = agent(&provider, vec![Box::new(Slow)], dir.path()).unwrap();

        agent.tool_timeout = std::time::Duration::from_secs(5);
        agent.run("go").await.unwrap();

        let result = &results(&provider.turns()[1])[0];

        assert_eq!(result["is_error"], true);
        assert!(result["content"].as_str().unwrap().starts_with("TIMEOUT"));
    }

    #[tokio::test]
    async fn panicking_tool_becomes_an_error_result() {
        let dir = tempfile::tempdir().unwrap();
        let (ok, calls) = Recorder::tool("fine", loose());
        let provider = ScriptedProvider::new(vec![
            Reply::tool_uses(vec![
                ("a".to_owned(), "boom".to_owned(), json!({})),
                ("b".to_owned(), "fine".to_owned(), json!({})),
            ]),
            Reply::text("ok"),
        ]);

        agent(&provider, vec![Box::new(Boom), ok], dir.path())
            .unwrap()
            .run("go")
            .await
            .unwrap();

        let out = results(&provider.turns()[1]);

        assert_eq!(out[0]["is_error"], true);
        assert!(out[0]["content"].as_str().unwrap().starts_with("PANIC"));
        assert!(out[1].get("is_error").is_none());
        assert_eq!(calls.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn full_transcript_holds_only_new_messages_and_a_run_id() {
        let dir = tempfile::tempdir().unwrap();
        let provider = ScriptedProvider::new(vec![
            Reply::tool_use("a", "read", json!({})),
            Reply::text("end"),
        ]);
        let (tool, _) = Recorder::tool("read", loose());
        let agent = agent(&provider, vec![tool], dir.path()).unwrap();

        agent.run("one").await.unwrap();

        let provider2 = ScriptedProvider::new(vec![Reply::text("again")]);
        let agent2 = self::agent(&provider2, Vec::new(), dir.path()).unwrap();

        agent2.run("two").await.unwrap();

        let read = |name: &str| -> Vec<Value> {
            std::fs::read_to_string(dir.path().join(name))
                .unwrap()
                .lines()
                .map(|l| serde_json::from_str(l).unwrap())
                .collect()
        };
        let full = read("scout.full.jsonl");
        let meta = read("scout.jsonl");

        assert_eq!(full.len(), 3);
        assert!(full[0]["request"].get("system").is_some());
        assert_eq!(
            full[0]["request"]["new_messages"].as_array().unwrap().len(),
            1
        );
        assert!(full[1]["request"].get("system").is_none());
        // The assistant tool call and the user tool results since the first send
        assert_eq!(
            full[1]["request"]["new_messages"].as_array().unwrap().len(),
            2
        );
        assert_eq!(full[1]["request"]["new_messages"][0]["role"], "assistant");
        assert!(full[2]["request"].get("system").is_some());
        assert_eq!(full[0]["run_id"], full[1]["run_id"]);
        assert_ne!(full[1]["run_id"], full[2]["run_id"]);
        assert_eq!(meta[2]["run_id"], full[2]["run_id"]);

        let sent = provider.turns();

        assert_eq!(
            meta[1]["messages_sha256"],
            sha256_hex(&serde_json::to_vec(&sent[1].messages).unwrap())
        );
    }

    #[test]
    fn validator_handles_nullable_nested_anyof_and_extra_schema() {
        let nullable = json!({ "type": ["string", "null"] });

        assert!(validate(&nullable, &json!(null), "v").is_ok());
        assert!(validate(&nullable, &json!("x"), "v").is_ok());
        assert!(validate(&nullable, &json!(1), "v").is_err());
        assert!(validate(&json!({ "type": "null" }), &json!(null), "v").is_ok());

        let nested = json!({
            "type": "object",
            "required": ["a"],
            "properties": { "a": {
                "type": "object",
                "required": ["b"],
                "properties": { "b": { "type": "integer" } },
                "additionalProperties": false,
            } },
        });

        assert!(validate(&nested, &json!({ "a": { "b": 1 } }), "v").is_ok());
        assert!(validate(&nested, &json!({ "a": {} }), "v").is_err());
        assert!(validate(&nested, &json!({ "a": { "b": "x" } }), "v").is_err());
        assert!(validate(&nested, &json!({ "a": { "b": 1, "c": 2 } }), "v").is_err());

        let any = json!({ "anyOf": [{ "type": "string" }, { "type": "integer" }] });

        assert!(validate(&any, &json!("x"), "v").is_ok());
        assert!(validate(&any, &json!(2), "v").is_ok());
        assert!(validate(&any, &json!(true), "v").is_err());

        let extra = json!({ "type": "object", "additionalProperties": { "type": "string" } });

        assert!(validate(&extra, &json!({ "k": "v" }), "v").is_ok());
        assert!(validate(&extra, &json!({ "k": 1 }), "v").is_err());

        assert!(validate(&json!({ "type": "integer" }), &json!(1.5), "v").is_err());
        assert!(validate(&json!({ "type": "number" }), &json!(1), "v").is_ok());
        assert!(validate(&json!({ "type": "blob" }), &json!(1), "v").is_err());
    }
}
