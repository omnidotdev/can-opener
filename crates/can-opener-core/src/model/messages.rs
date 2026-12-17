//! Streaming client for the Anthropic Messages API, also served by Synapse

use std::collections::BTreeMap;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::header::{HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value, json};

use super::sse::{SseEvent, SseParser};
use super::{Credentials, ModelConfig, Provider, ProviderKind, Reply, Stop, Turn, Usage};
use crate::{Error, Result};

const API_VERSION: &str = "2023-06-01";
const FALLBACK_BETA: &str = "server-side-fallback-2026-07-01";
const MAX_TOKENS: u32 = 64_000;
const MAX_RETRIES: u32 = 3;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
const TOTAL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const OVERLOADED_STATUS: u16 = 529;

/// Messages API client; `Debug` never shows credentials
#[derive(Debug)]
pub struct MessagesClient {
    http: reqwest::Client,
    kind: ProviderKind,
    url: String,
    model: String,
    fallbacks: bool,
    headers: HeaderMap,
    backoff: Duration,
}

impl MessagesClient {
    /// Build a client for an Anthropic or Synapse config
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for a provider that does not speak the Messages API, missing
    /// Anthropic credentials, or credentials that cannot be sent as a header, and
    /// [`Error::Http`] when the HTTP client cannot be built
    pub fn new(config: &ModelConfig, credentials: Credentials) -> Result<Self> {
        if config.provider == ProviderKind::OpenaiCompatible {
            return Err(Error::Config(
                "the openai_compatible provider does not speak the Messages API".to_owned(),
            ));
        }

        if config.provider == ProviderKind::Anthropic && matches!(credentials, Credentials::None) {
            return Err(Error::Config(
                "no Anthropic credentials (set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)"
                    .to_owned(),
            ));
        }

        let fallbacks = config.fallbacks && config.provider == ProviderKind::Anthropic;
        let headers = headers(credentials, fallbacks)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
            .timeout(TOTAL_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            .build()?;

        Ok(Self {
            http,
            kind: config.provider,
            url: format!("{}/v1/messages", config.base_url.trim_end_matches('/')),
            model: config.model.clone(),
            fallbacks,
            headers,
            backoff: Duration::from_secs(1),
        })
    }

    /// Set the first retry delay, doubled on each retry, used when the API gives no
    /// `retry-after` (default one second)
    #[must_use]
    pub const fn with_backoff(mut self, backoff: Duration) -> Self {
        self.backoff = backoff;
        self
    }

    fn body(&self, turn: &Turn) -> Value {
        let mut body = Map::new();

        body.insert("model".to_owned(), json!(self.model));
        body.insert("max_tokens".to_owned(), json!(MAX_TOKENS));
        body.insert("stream".to_owned(), json!(true));

        // An empty text block is rejected, so an empty system prompt is omitted
        if !turn.system.is_empty() {
            body.insert(
                "system".to_owned(),
                json!([{ "type": "text", "text": turn.system }]),
            );
        }

        if !turn.tools.is_empty() {
            let tools: Vec<Value> = turn
                .tools
                .iter()
                .map(|tool| {
                    json!({
                        "name": tool.name,
                        "description": tool.description,
                        "input_schema": tool.schema,
                        "strict": true,
                        "eager_input_streaming": true,
                    })
                })
                .collect();

            body.insert("tools".to_owned(), Value::Array(tools));
        }

        body.insert("messages".to_owned(), json!(turn.messages));
        body.insert("output_config".to_owned(), json!({ "effort": turn.effort }));
        body.insert("cache_control".to_owned(), json!({ "type": "ephemeral" }));

        if self.fallbacks {
            body.insert("fallbacks".to_owned(), json!("default"));
        }

        Value::Object(body)
    }

    async fn post(&self, body: &Value) -> Result<reqwest::Response> {
        let mut attempt = 0;

        loop {
            let response = self
                .http
                .post(&self.url)
                .headers(self.headers.clone())
                .json(body)
                .send()
                .await?;
            let status = response.status();

            if status.is_success() {
                return Ok(response);
            }

            let retryable = status == reqwest::StatusCode::TOO_MANY_REQUESTS
                || status.as_u16() == OVERLOADED_STATUS
                || status.is_server_error();

            if retryable && attempt < MAX_RETRIES {
                let delay = retry_after(response.headers())
                    .unwrap_or_else(|| self.backoff.saturating_mul(1 << attempt));

                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }

            let text = response.text().await.unwrap_or_default();

            return Err(Error::Api {
                status: status.as_u16(),
                message: error_message(&text, status),
            });
        }
    }
}

#[async_trait::async_trait]
impl Provider for MessagesClient {
    async fn send(&self, turn: &Turn) -> Result<Reply> {
        let response = self.post(&self.body(turn)).await?;
        let mut stream = response.bytes_stream();
        let mut parser = SseParser::default();
        let mut state = StreamState::default();

        while let Some(chunk) = stream.next().await {
            for event in parser.feed(&chunk?) {
                state.handle(&event)?;
            }
        }

        if let Some(event) = parser.finish() {
            state.handle(&event)?;
        }

        state.finish(&self.model)
    }

    fn id(&self) -> String {
        let provider = match self.kind {
            ProviderKind::Synapse => "synapse",
            ProviderKind::Anthropic | ProviderKind::OpenaiCompatible => "anthropic",
        };

        format!("{provider}:{}", self.model)
    }
}

fn headers(credentials: Credentials, fallbacks: bool) -> Result<HeaderMap> {
    let mut headers = HeaderMap::new();

    headers.insert("anthropic-version", HeaderValue::from_static(API_VERSION));

    if fallbacks {
        headers.insert("anthropic-beta", HeaderValue::from_static(FALLBACK_BETA));
    }

    let auth = match credentials {
        Credentials::ApiKey(key) => Some((HeaderName::from_static("x-api-key"), key.0)),
        Credentials::Bearer(token) => Some((
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", token.expose()),
        )),
        Credentials::None => None,
    };

    if let Some((name, value)) = auth {
        // The parse error never carries the value, so the secret cannot leak through it
        let mut value = HeaderValue::from_str(&value).map_err(|_| {
            Error::Config("API credentials contain characters not allowed in a header".to_owned())
        })?;

        value.set_sensitive(true);
        headers.insert(name, value);
    }

    Ok(headers)
}

fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;

    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

fn error_message(body: &str, status: reqwest::StatusCode) -> String {
    let parsed = serde_json::from_str::<Value>(body).ok();

    if let Some(message) = parsed
        .as_ref()
        .and_then(|value| value.pointer("/error/message"))
        .and_then(Value::as_str)
    {
        return message.to_owned();
    }

    let body = body.trim();

    if body.is_empty() {
        status
            .canonical_reason()
            .unwrap_or("unknown error")
            .to_owned()
    } else {
        body.chars().take(512).collect()
    }
}

/// A content block being streamed
struct Block {
    value: Value,
    partial_json: Option<String>,
}

impl Block {
    fn apply(&mut self, delta: &Value) {
        let text = |key: &str| delta.get(key).and_then(Value::as_str).unwrap_or_default();

        match delta.get("type").and_then(Value::as_str) {
            Some("text_delta") => self.append("text", text("text")),
            Some("thinking_delta") => self.append("thinking", text("thinking")),
            Some("signature_delta") => self.append("signature", text("signature")),
            Some("input_json_delta") => self
                .partial_json
                .get_or_insert_default()
                .push_str(text("partial_json")),
            Some("citations_delta") => {
                if let (Some(block), Some(citation)) =
                    (self.value.as_object_mut(), delta.get("citation"))
                {
                    let citations = block.entry("citations").or_insert_with(|| json!([]));

                    if let Some(citations) = citations.as_array_mut() {
                        citations.push(citation.clone());
                    }
                }
            }
            // Unknown deltas leave the block as it started
            _ => {}
        }
    }

    fn append(&mut self, key: &str, text: &str) {
        let Some(block) = self.value.as_object_mut() else {
            return;
        };

        let field = block.entry(key).or_insert_with(|| json!(""));

        if let Value::String(existing) = field {
            existing.push_str(text);
        } else {
            *field = json!(text);
        }
    }

    /// Return the final block and, for a client tool call whose input is not a JSON object,
    /// its id and raw input
    fn finish(mut self) -> (Value, Option<(String, String)>) {
        let Some(raw) = self.partial_json.take() else {
            return (self.value, None);
        };

        if raw.trim().is_empty() {
            return (self.value, None);
        }

        let parsed = serde_json::from_str::<Value>(&raw)
            .ok()
            .filter(Value::is_object);
        let invalid = parsed.is_none();

        if let Some(block) = self.value.as_object_mut() {
            block.insert("input".to_owned(), parsed.unwrap_or_else(|| json!({})));
        }

        let tool_id = (invalid && self.value["type"] == "tool_use")
            .then(|| self.value["id"].as_str().map(str::to_owned))
            .flatten();

        (self.value, tool_id.map(|id| (id, raw)))
    }
}

/// Reply accumulated from stream events
#[derive(Default)]
struct StreamState {
    model: Option<String>,
    usage: Usage,
    blocks: BTreeMap<u64, Block>,
    stop: Option<Stop>,
    complete: bool,
}

impl StreamState {
    fn handle(&mut self, event: &SseEvent) -> Result<()> {
        let data: Value = serde_json::from_str(&event.data)?;
        let kind = data
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or(&event.event);

        match kind {
            "message_start" => {
                let message = &data["message"];

                self.model = message["model"].as_str().map(str::to_owned);
                merge_usage(&mut self.usage, &message["usage"]);
            }
            "content_block_start" => {
                if let Some(index) = data["index"].as_u64() {
                    self.blocks.insert(
                        index,
                        Block {
                            value: data["content_block"].clone(),
                            partial_json: None,
                        },
                    );
                }
            }
            "content_block_delta" => {
                if let Some(block) = data["index"]
                    .as_u64()
                    .and_then(|index| self.blocks.get_mut(&index))
                {
                    block.apply(&data["delta"]);
                }
            }
            "message_delta" => {
                if let Some(reason) = data.pointer("/delta/stop_reason").and_then(Value::as_str) {
                    self.stop = Some(stop(reason, &data["delta"]["stop_details"]));
                }

                merge_usage(&mut self.usage, &data["usage"]);
            }
            "message_stop" => self.complete = true,
            "error" => {
                let error = &data["error"];
                let status = if error["type"] == "overloaded_error" {
                    OVERLOADED_STATUS
                } else {
                    0
                };
                let message = error["message"]
                    .as_str()
                    .or_else(|| error["type"].as_str())
                    .unwrap_or("stream error")
                    .to_owned();

                return Err(Error::Api { status, message });
            }
            // Block stops are implied by the final assembly; ping and unknown events carry
            // nothing to keep
            _ => {}
        }

        Ok(())
    }

    fn finish(self, requested_model: &str) -> Result<Reply> {
        if !self.complete {
            return Err(Error::Api {
                status: 0,
                message: "stream ended before the reply was complete".to_owned(),
            });
        }

        let mut content = Vec::with_capacity(self.blocks.len());
        let mut invalid_tool_inputs = Vec::new();

        for block in self.blocks.into_values() {
            let (value, invalid) = block.finish();

            content.push(value);
            invalid_tool_inputs.extend(invalid);
        }

        Ok(Reply {
            content,
            stop: self.stop.unwrap_or_else(|| Stop::Other(String::new())),
            usage: self.usage,
            model: self.model.unwrap_or_else(|| requested_model.to_owned()),
            invalid_tool_inputs,
        })
    }
}

fn stop(reason: &str, details: &Value) -> Stop {
    let detail = |key: &str| details.get(key).and_then(Value::as_str);

    match reason {
        "end_turn" => Stop::EndTurn,
        "tool_use" => Stop::ToolUse,
        "max_tokens" => Stop::MaxTokens,
        "pause_turn" => Stop::PauseTurn,
        "refusal" => Stop::Refusal {
            category: detail("category").unwrap_or("unknown").to_owned(),
            explanation: detail("explanation").unwrap_or_default().to_owned(),
        },
        other => Stop::Other(other.to_owned()),
    }
}

/// Overwrite each usage counter the event reports; later events carry cumulative totals
fn merge_usage(usage: &mut Usage, value: &Value) {
    let fields = [
        ("input_tokens", &mut usage.input_tokens),
        ("output_tokens", &mut usage.output_tokens),
        (
            "cache_read_input_tokens",
            &mut usage.cache_read_input_tokens,
        ),
        (
            "cache_creation_input_tokens",
            &mut usage.cache_creation_input_tokens,
        ),
    ];

    for (key, slot) in fields {
        if let Some(count) = value.get(key).and_then(Value::as_u64) {
            *slot = count;
        }
    }
}
