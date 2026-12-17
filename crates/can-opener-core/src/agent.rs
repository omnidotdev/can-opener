//! Tool-use agent loop

use std::io::Write as _;
use std::path::{Path, PathBuf};

use futures_util::future::join_all;
use serde_json::{Map, Value, json};

use crate::model::{Effort, Provider, Reply, Stop, ToolSpec, Turn, Usage};
use crate::run::Stage;
use crate::util::{now_rfc3339, sha256_hex};
use crate::{Error, Result};

const DEFAULT_MAX_TURNS: usize = 200;
const INVALID_JSON: &str = "INVALID_JSON: tool input was not valid JSON; send the call again";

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
    /// Folder for the stage transcripts
    pub transcript_dir: PathBuf,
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
        mut tools: Vec<Box<dyn Tool>>,
        effort: Effort,
        transcript_dir: PathBuf,
    ) -> Result<Self> {
        tools.sort_by_cached_key(|tool| tool.spec().name);

        let names: Vec<String> = tools.iter().map(|tool| tool.spec().name).collect();

        if let Some([name, _]) = names.windows(2).find(|pair| pair[0] == pair[1]) {
            return Err(Error::Config(format!("duplicate tool name `{name}`")));
        }

        Ok(Self {
            stage,
            provider,
            system,
            tools,
            effort,
            max_turns: DEFAULT_MAX_TURNS,
            transcript_dir,
        })
    }

    /// Run until the model ends its turn and return the final assistant text
    ///
    /// # Errors
    ///
    /// Returns [`Error::Refusal`] when the model refuses, [`Error::Stage`] on an unexpected stop
    /// reason or when `max_turns` requests were sent, and any provider or I/O error
    pub async fn run(&self, task: &str) -> Result<Outcome> {
        std::fs::create_dir_all(&self.transcript_dir)?;

        let specs: Vec<ToolSpec> = self.tools.iter().map(|tool| tool.spec()).collect();
        let mut messages = vec![json!({
            "role": "user",
            "content": [{ "type": "text", "text": task }],
        })];
        let mut usage = Usage::default();
        let mut turns = 0;

        loop {
            if turns >= self.max_turns {
                return Err(self.stage_error("turn limit reached"));
            }

            let turn = Turn {
                system: self.system.clone(),
                tools: specs.clone(),
                messages: messages.clone(),
                effort: self.effort,
            };
            let reply = self.provider.send(&turn).await?;

            turns += 1;
            self.record(turns, &turn, &reply)?;
            add_usage(&mut usage, &reply.usage);
            messages.push(json!({ "role": "assistant", "content": reply.content }));

            match reply.stop {
                Stop::EndTurn => {
                    return Ok(Outcome {
                        text: final_text(&reply.content),
                        usage,
                        turns,
                    });
                }
                Stop::ToolUse => {
                    let results = self.run_tools(&reply).await;

                    if results.is_empty() {
                        return Err(self.stage_error("tool_use stop without any tool call"));
                    }

                    messages.push(json!({ "role": "user", "content": results }));
                }
                // The assistant content is already appended; send the same conversation again
                Stop::PauseTurn => {}
                Stop::MaxTokens => messages.push(json!({
                    "role": "user",
                    "content": [{ "type": "text", "text": "Continue." }],
                })),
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

    fn stage_error(&self, reason: impl Into<String>) -> Error {
        Error::Stage {
            stage: self.stage.name(),
            reason: reason.into(),
        }
    }

    /// Run every tool call in `reply` concurrently and return the result blocks in call order
    async fn run_tools(&self, reply: &Reply) -> Vec<Value> {
        let calls = reply
            .content
            .iter()
            .filter(|block| block["type"] == "tool_use")
            .map(|block| self.run_call(block, reply));

        join_all(calls).await
    }

    async fn run_call(&self, block: &Value, reply: &Reply) -> Value {
        let id = block["id"].as_str().unwrap_or_default();
        let name = block["name"].as_str().unwrap_or_default();
        let error = |message: String| tool_result(id, &json!(message), true);

        if reply.invalid_tool_inputs.iter().any(|(bad, _)| bad == id) {
            return error(INVALID_JSON.to_owned());
        }

        let Some(tool) = self.tools.iter().find(|tool| tool.spec().name == name) else {
            return error(format!("UNKNOWN_TOOL: no tool named `{name}`"));
        };

        if let Err(reason) = validate(&tool.spec().schema, &block["input"], "input") {
            return error(format!("INVALID_INPUT: {reason}"));
        }

        match tool.call(block["input"].clone()).await {
            ToolOutput::Text(text) => tool_result(id, &json!(text), false),
            ToolOutput::Blocks(blocks) => tool_result(id, &Value::Array(blocks), false),
            ToolOutput::Error(message) => tool_result(id, &json!(message), true),
        }
    }

    /// Append the metadata line and the full request and reply for one send
    fn record(&self, turn_number: usize, turn: &Turn, reply: &Reply) -> Result<()> {
        let stage = self.stage.name();
        let usage = serde_json::to_value(reply.usage)?;
        let messages = serde_json::to_vec(&turn.messages)?;
        let at = now_rfc3339();

        append_line(
            &self.transcript_dir,
            &format!("{stage}.jsonl"),
            &json!({
                "turn": turn_number,
                "system_sha256": sha256_hex(turn.system.as_bytes()),
                "tools_sha256": sha256_hex(&serde_json::to_vec(&tools_json(&turn.tools))?),
                "messages_sha256": sha256_hex(&messages),
                "provider": self.provider.id(),
                "model": reply.model,
                "usage": usage,
                "stop": stop_name(&reply.stop),
                "at": at,
            }),
        )?;

        append_line(
            &self.transcript_dir,
            &format!("{stage}.full.jsonl"),
            &json!({
                "turn": turn_number,
                "at": at,
                "request": {
                    "system": turn.system,
                    "tools": tools_json(&turn.tools),
                    "messages": turn.messages,
                },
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

fn tool_result(id: &str, content: &Value, is_error: bool) -> Value {
    let mut block = Map::new();

    block.insert("type".to_owned(), json!("tool_result"));
    block.insert("tool_use_id".to_owned(), json!(id));
    block.insert("content".to_owned(), content.clone());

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

/// Check `value` against the supported JSON Schema subset: `type`, `required`, `properties`,
/// `additionalProperties: false`, `enum`, and `items`
fn validate(schema: &Value, value: &Value, path: &str) -> std::result::Result<(), String> {
    if let Some(kind) = schema["type"].as_str() {
        let ok = match kind {
            "object" => value.is_object(),
            "string" => value.is_string(),
            "boolean" => value.is_boolean(),
            "array" => value.is_array(),
            "number" => value.is_number(),
            "integer" => {
                value.is_i64()
                    || value.is_u64()
                    || value
                        .as_f64()
                        .is_some_and(|f| f.is_finite() && f.fract() == 0.0)
            }
            _ => true,
        };

        if !ok {
            return Err(format!("`{path}` must be of type {kind}"));
        }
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

        for (key, item) in object {
            match properties.and_then(|props| props.get(key)) {
                Some(property) => validate(property, item, &format!("{path}.{key}"))?,
                None if schema["additionalProperties"] == false => {
                    return Err(format!("`{path}` has unexpected property `{key}`"));
                }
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
            full["request"]["messages"][0]["content"][0]["text"],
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
}
