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
pub(super) const MAX_RETRIES: u32 = 3;
const MAX_RETRY_AFTER: Duration = Duration::from_secs(300);
pub(super) const TOTAL_TIMEOUT: Duration = Duration::from_secs(30 * 60);
/// Longest the stream may stay silent before the attempt counts as dropped
pub(super) const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
pub(super) const CONNECT_TIMEOUT: Duration = Duration::from_secs(60);
const OVERLOADED_STATUS: u16 = 529;
// An error body is read only far enough to find its message
const MAX_ERROR_BODY_BYTES: usize = 64 * 1024;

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
    idle_timeout: Duration,
}

impl MessagesClient {
    /// Build a client for an Anthropic or Synapse config
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for a provider that does not speak the Messages API, missing
    /// credentials, or credentials that cannot be sent as a header, and
    /// [`Error::Http`] when the HTTP client cannot be built
    pub fn new(config: &ModelConfig, credentials: Credentials) -> Result<Self> {
        if config.provider == ProviderKind::OpenaiCompatible {
            return Err(Error::Config(
                "the openai_compatible provider does not speak the Messages API".to_owned(),
            ));
        }

        if matches!(credentials, Credentials::None) {
            return Err(Error::Config(
                match config.provider {
                    ProviderKind::Synapse => "no Synapse API key (set SYNAPSE_API_KEY)",
                    _ => "no Anthropic credentials (set ANTHROPIC_API_KEY or ANTHROPIC_AUTH_TOKEN)",
                }
                .to_owned(),
            ));
        }

        let fallbacks = config.fallbacks && config.provider == ProviderKind::Anthropic;
        let headers = headers(credentials, fallbacks)?;
        let http = reqwest::Client::builder()
            .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
            .timeout(TOTAL_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            // A redirect would forward the credential headers, so any redirect is an error
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            http,
            kind: config.provider,
            url: messages_url(&config.base_url),
            model: config.model.clone(),
            fallbacks,
            headers,
            backoff: Duration::from_secs(1),
            idle_timeout: IDLE_TIMEOUT,
        })
    }

    /// Set the first retry delay, doubled on each retry, used when the API gives no
    /// `retry-after` (default one second)
    #[must_use]
    pub const fn with_backoff(mut self, backoff: Duration) -> Self {
        self.backoff = backoff;
        self
    }

    /// Set how long the stream may go without a chunk before it counts as dropped (default 120 s)
    #[must_use]
    pub const fn with_idle_timeout(mut self, idle_timeout: Duration) -> Self {
        self.idle_timeout = idle_timeout;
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
            // Only the initial `send` is retried on a transport failure, because no response
            // bytes exist yet; once streaming has begun a retry could bill the same request twice
            let response = match self
                .http
                .post(&self.url)
                .headers(self.headers.clone())
                .json(body)
                .send()
                .await
            {
                Ok(response) => response,
                Err(err) => {
                    let outcome = if err.is_connect() {
                        Outcome::Connect
                    } else if err.is_timeout() {
                        Outcome::Timeout
                    } else {
                        Outcome::Other
                    };

                    if attempt < MAX_RETRIES && should_retry(outcome) {
                        tokio::time::sleep(backoff_delay(self.backoff, attempt, None)).await;
                        attempt += 1;
                        continue;
                    }

                    return Err(err.into());
                }
            };
            let status = response.status();

            if status.is_success() {
                return Ok(response);
            }

            if attempt < MAX_RETRIES && should_retry(Outcome::Status(status.as_u16())) {
                let delay = backoff_delay(self.backoff, attempt, retry_after(response.headers()));

                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }

            let text = read_capped(response).await;
            let mut message = error_message(&text, status);

            if let Some(hint) = provider_hint(self.kind, status.as_u16()) {
                message = format!("{message}. {hint}");
            }

            return Err(Error::Api {
                status: status.as_u16(),
                message,
            });
        }
    }
}

/// How a request attempt ended, for the retry decision
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Outcome {
    Status(u16),
    Connect,
    Timeout,
    Other,
}

/// Whether an attempt that ended this way is worth repeating
///
/// 429 and 529 are rate limits and overload; of the 5xx only the gateway and availability codes
/// are transient (501 and 505 will never succeed on a repeat)
pub(super) const fn should_retry(outcome: Outcome) -> bool {
    match outcome {
        Outcome::Status(status) => {
            matches!(status, 429 | 500 | 502 | 503 | 504 | OVERLOADED_STATUS)
        }
        Outcome::Connect | Outcome::Timeout => true,
        Outcome::Other => false,
    }
}

/// Delay before retry number `attempt` (from zero): the server's `retry-after` when given, else
/// `base` doubled per attempt, never past [`MAX_RETRY_AFTER`]
pub(super) fn backoff_delay(
    base: Duration,
    attempt: u32,
    retry_after: Option<Duration>,
) -> Duration {
    retry_after
        .unwrap_or_else(|| base.saturating_mul(1_u32.checked_shl(attempt).unwrap_or(u32::MAX)))
        .min(MAX_RETRY_AFTER)
}

/// Base URL joined to the messages endpoint, tolerating a trailing slash or a `/v1` suffix
fn messages_url(base: &str) -> String {
    let base = base.trim_end_matches('/');
    let base = base.strip_suffix("/v1").unwrap_or(base);

    format!("{}/v1/messages", base.trim_end_matches('/'))
}

/// Read at most [`MAX_ERROR_BODY_BYTES`] of an error response body as lossy text
pub(super) async fn read_capped(response: reqwest::Response) -> String {
    let mut stream = response.bytes_stream();
    let mut body = Vec::new();

    while let Some(Ok(chunk)) = stream.next().await {
        let room = MAX_ERROR_BODY_BYTES - body.len();

        body.extend_from_slice(&chunk[..chunk.len().min(room)]);

        if body.len() >= MAX_ERROR_BODY_BYTES {
            break;
        }
    }

    String::from_utf8_lossy(&body).into_owned()
}

#[async_trait::async_trait]
impl Provider for MessagesClient {
    async fn send(&self, turn: &Turn) -> Result<Reply> {
        let response = self.post(&self.body(turn)).await?;
        let mut state = StreamState::default();

        // A failure once the reply began carries the usage it reported, so the caller can count it
        self.stream(response, &mut state)
            .await
            .map_err(|cause| Error::Partial {
                cause: Box::new(cause),
                usage: state.usage,
            })?;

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

impl MessagesClient {
    async fn stream(&self, response: reqwest::Response, state: &mut StreamState) -> Result<()> {
        let mut stream = response.bytes_stream();
        let mut parser = SseParser::default();

        loop {
            let chunk = match tokio::time::timeout(self.idle_timeout, stream.next()).await {
                Ok(Some(chunk)) => chunk?,
                Ok(None) => break,
                Err(_) => {
                    return Err(Error::Api {
                        status: 0,
                        message: format!(
                            "no data from the model for {} seconds",
                            self.idle_timeout.as_secs()
                        ),
                    });
                }
            };

            for event in parser.feed(&chunk)? {
                state.handle(&event)?;
            }
        }

        // A final event cut off mid-JSON is a truncated stream, reported by `finish` like any
        // other stream that ends before `message_stop`
        if let Some(event) = parser.finish() {
            match state.handle(&event) {
                Ok(()) | Err(Error::Json(_)) => {}
                Err(err) => return Err(err),
            }
        }

        Ok(())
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

pub(super) fn retry_after(headers: &HeaderMap) -> Option<Duration> {
    let seconds: u64 = headers
        .get(reqwest::header::RETRY_AFTER)?
        .to_str()
        .ok()?
        .trim()
        .parse()
        .ok()?;

    Some(Duration::from_secs(seconds).min(MAX_RETRY_AFTER))
}

/// What to do next for a provider error the user can fix themselves
///
/// Synapse answers 402 when the workspace has no credits left or its plan has no managed
/// credits, and 401 for a key it does not know
pub(super) const fn provider_hint(kind: ProviderKind, status: u16) -> Option<&'static str> {
    match (kind, status) {
        (ProviderKind::Synapse, 402) => Some(
            "Add credits or check your plan at https://synapse.omni.dev/dashboard/billing, or use a key that routes your own provider keys",
        ),
        (ProviderKind::Synapse, 401) => Some(
            "Check SYNAPSE_API_KEY, or create a key at https://synapse.omni.dev/dashboard/keys",
        ),
        _ => None,
    }
}

pub(super) fn error_message(body: &str, status: reqwest::StatusCode) -> String {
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
    ///
    /// Streamed `input_json_delta` text replaces any `input` the block started with. A
    /// `server_tool_use` block with invalid JSON also becomes `{}` but gets no entry in
    /// `invalid_tool_inputs`, since only client tools need an error result sent back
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
            // The agent loop retries a reply that broke off, since nothing has run on it yet
            "error" => {
                let error = &data["error"];
                let status = match error["type"].as_str() {
                    Some("overloaded_error") => OVERLOADED_STATUS,
                    Some("api_error") => 500,
                    Some("rate_limit_error") => 429,
                    _ => 400,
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
                message: "stream ended before message_stop".to_owned(),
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

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Outcome, backoff_delay, messages_url, should_retry};

    #[test]
    fn retries_only_transient_statuses() {
        for status in [429, 500, 502, 503, 504, 529] {
            assert!(should_retry(Outcome::Status(status)), "{status}");
        }

        for status in [200, 400, 401, 403, 404, 501, 505, 511] {
            assert!(!should_retry(Outcome::Status(status)), "{status}");
        }
    }

    #[test]
    fn retries_connect_and_timeout_but_not_other_transport_errors() {
        assert!(should_retry(Outcome::Connect));
        assert!(should_retry(Outcome::Timeout));
        assert!(!should_retry(Outcome::Other));
    }

    #[test]
    fn default_backoff_doubles_from_one_second() {
        let delays: Vec<_> = (0..3)
            .map(|attempt| backoff_delay(Duration::from_secs(1), attempt, None))
            .collect();

        assert_eq!(
            delays,
            [
                Duration::from_secs(1),
                Duration::from_secs(2),
                Duration::from_secs(4)
            ]
        );
    }

    #[test]
    fn retry_after_wins_and_everything_is_capped_at_five_minutes() {
        let base = Duration::from_secs(1);

        assert_eq!(
            backoff_delay(base, 2, Some(Duration::from_secs(7))),
            Duration::from_secs(7)
        );
        assert_eq!(
            backoff_delay(base, 0, Some(Duration::from_secs(9999))),
            Duration::from_secs(300)
        );
        assert_eq!(
            backoff_delay(Duration::from_secs(200), 2, None),
            Duration::from_secs(300)
        );
    }

    #[test]
    fn base_urls_join_to_one_messages_endpoint() {
        for base in ["https://x", "https://x/", "https://x/v1", "https://x/v1/"] {
            assert_eq!(messages_url(base), "https://x/v1/messages", "{base}");
        }
    }
}
