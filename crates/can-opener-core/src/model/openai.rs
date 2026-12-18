//! Client for OpenAI-compatible chat completions APIs, for local models

use std::time::Duration;

use reqwest::header::{HeaderMap, HeaderValue};
use serde_json::{Map, Value, json};

use super::messages::{
    CONNECT_TIMEOUT, MAX_RETRIES, Outcome, TOTAL_TIMEOUT, backoff_delay, error_message,
    read_capped, retry_after, should_retry,
};
use super::{Credentials, ModelConfig, Provider, Reply, Stop, ToolSpec, Turn, Usage};
use crate::{Error, Result};

/// Chat completions client; `Debug` never shows credentials
#[derive(Debug)]
pub struct OpenaiClient {
    http: reqwest::Client,
    url: String,
    model: String,
    headers: HeaderMap,
    backoff: Duration,
}

impl OpenaiClient {
    /// Build a client for an `OpenaiCompatible` config; credentials are optional and any
    /// kind is sent as a bearer token
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for credentials that cannot be sent as a header and
    /// [`Error::Http`] when the HTTP client cannot be built
    pub fn new(config: &ModelConfig, credentials: &Credentials) -> Result<Self> {
        let mut headers = HeaderMap::new();

        if let Credentials::ApiKey(secret) | Credentials::Bearer(secret) = credentials {
            // The parse error never carries the value, so the secret cannot leak through it
            let mut value =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose())).map_err(|_| {
                    Error::Config(
                        "API credentials contain characters not allowed in a header".to_owned(),
                    )
                })?;

            value.set_sensitive(true);
            headers.insert(reqwest::header::AUTHORIZATION, value);
        }

        let http = reqwest::Client::builder()
            .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
            .timeout(TOTAL_TIMEOUT)
            .connect_timeout(CONNECT_TIMEOUT)
            // A redirect would forward the credential header, so any redirect is an error
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self {
            http,
            url: completions_url(&config.base_url),
            model: config.model.clone(),
            headers,
            backoff: Duration::from_secs(1),
        })
    }

    /// Set the first retry delay, doubled on each retry (default one second)
    #[must_use]
    pub const fn with_backoff(mut self, backoff: Duration) -> Self {
        self.backoff = backoff;
        self
    }

    fn body(&self, turn: &Turn) -> Value {
        let mut messages = Vec::new();

        if !turn.system.is_empty() {
            messages.push(json!({ "role": "system", "content": turn.system }));
        }

        for message in &turn.messages {
            convert_message(message, &mut messages);
        }

        let mut body = Map::new();

        body.insert("model".to_owned(), json!(self.model));
        body.insert("messages".to_owned(), Value::Array(messages));

        if !turn.tools.is_empty() {
            body.insert("tools".to_owned(), convert_tools(&turn.tools));
        }

        Value::Object(body)
    }

    async fn post(&self, body: &Value) -> Result<Value> {
        let mut attempt = 0;

        loop {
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
                return Ok(response.json().await?);
            }

            if attempt < MAX_RETRIES && should_retry(Outcome::Status(status.as_u16())) {
                let delay = backoff_delay(self.backoff, attempt, retry_after(response.headers()));

                tokio::time::sleep(delay).await;
                attempt += 1;
                continue;
            }

            let text = read_capped(response).await;

            return Err(Error::Api {
                status: status.as_u16(),
                message: error_message(&text, status),
            });
        }
    }
}

#[async_trait::async_trait]
impl Provider for OpenaiClient {
    async fn send(&self, turn: &Turn) -> Result<Reply> {
        let response = self.post(&self.body(turn)).await?;

        parse_reply(&response, &self.model)
    }

    fn id(&self) -> String {
        format!("openai-compatible:{}", self.model)
    }
}

/// Base URL joined to the chat completions endpoint, tolerating a trailing slash or a `/v1`
/// suffix
fn completions_url(base: &str) -> String {
    let base = base.trim_end_matches('/');
    let base = base.strip_suffix("/v1").unwrap_or(base);

    format!("{}/v1/chat/completions", base.trim_end_matches('/'))
}

fn convert_tools(tools: &[ToolSpec]) -> Value {
    Value::Array(
        tools
            .iter()
            .map(|tool| {
                json!({
                    "type": "function",
                    "function": {
                        "name": tool.name,
                        "description": tool.description,
                        "parameters": tool.schema,
                    },
                })
            })
            .collect(),
    )
}

/// Convert one Anthropic-style message into zero or more `OpenAI` messages
fn convert_message(message: &Value, out: &mut Vec<Value>) {
    let blocks: Vec<Value> = match &message["content"] {
        Value::String(text) => vec![json!({ "type": "text", "text": text })],
        Value::Array(blocks) => blocks.clone(),
        _ => Vec::new(),
    };

    if message["role"] == "assistant" {
        convert_assistant(&blocks, out);
    } else {
        convert_user(&blocks, out);
    }
}

fn convert_assistant(blocks: &[Value], out: &mut Vec<Value>) {
    let mut text = Vec::new();
    let mut calls = Vec::new();

    for block in blocks {
        match block["type"].as_str() {
            Some("text") => text.extend(block["text"].as_str()),
            Some("tool_use") => calls.push(json!({
                "id": block["id"],
                "type": "function",
                "function": {
                    "name": block["name"],
                    "arguments": block["input"].to_string(),
                },
            })),
            // Thinking and unknown blocks have no OpenAI equivalent
            _ => {}
        }
    }

    if text.is_empty() && calls.is_empty() {
        return;
    }

    let mut message = Map::new();

    message.insert("role".to_owned(), json!("assistant"));
    message.insert(
        "content".to_owned(),
        if text.is_empty() {
            Value::Null
        } else {
            json!(text.join("\n\n"))
        },
    );

    if !calls.is_empty() {
        message.insert("tool_calls".to_owned(), Value::Array(calls));
    }

    out.push(Value::Object(message));
}

fn image_part(block: &Value) -> Value {
    let source = &block["source"];
    let media_type = source["media_type"].as_str().unwrap_or_default();
    let data = source["data"].as_str().unwrap_or_default();

    json!({
        "type": "image_url",
        "image_url": { "url": format!("data:{media_type};base64,{data}") },
    })
}

fn convert_user(blocks: &[Value], out: &mut Vec<Value>) {
    // Tool messages carry text only, so tool result images ride along in the user message
    let mut parts = Vec::new();

    // Tool messages must directly follow the assistant tool calls, so they go first
    for block in blocks {
        if block["type"] == "tool_result" {
            let mut content = tool_result_text(&block["content"], &mut parts);

            if block["is_error"] == true {
                content = format!("ERROR: {content}");
            }

            out.push(json!({
                "role": "tool",
                "tool_call_id": block["tool_use_id"],
                "content": content,
            }));
        }
    }

    for block in blocks {
        match block["type"].as_str() {
            Some("text") => {
                parts.push(json!({ "type": "text", "text": block["text"] }));
            }
            Some("image") => parts.push(image_part(block)),
            _ => {}
        }
    }

    if parts.is_empty() {
        return;
    }

    let has_image = parts.iter().any(|part| part["type"] == "image_url");
    let content = if has_image {
        Value::Array(parts)
    } else {
        let texts: Vec<&str> = parts.iter().filter_map(|p| p["text"].as_str()).collect();

        json!(texts.join("\n\n"))
    };

    out.push(json!({ "role": "user", "content": content }));
}

/// Flatten tool result content to text, moving images into `images` and leaving a placeholder
fn tool_result_text(content: &Value, images: &mut Vec<Value>) -> String {
    match content {
        Value::String(text) => text.clone(),
        Value::Array(blocks) => blocks
            .iter()
            .map(
                |block| match (block["type"].as_str(), block["text"].as_str()) {
                    (Some("text"), Some(text)) => text.to_owned(),
                    (Some("image"), _) => {
                        images.push(image_part(block));
                        "[image attached below]".to_owned()
                    }
                    _ => block.to_string(),
                },
            )
            .collect::<Vec<_>>()
            .join("\n\n"),
        Value::Null => String::new(),
        other => other.to_string(),
    }
}

/// A tool call id unused so far in the reply: missing ids become `call_<n>` and repeats get
/// `-2`, `-3`, and so on
fn unique_id(
    id: Option<&str>,
    index: usize,
    seen: &mut std::collections::HashSet<String>,
) -> String {
    let base = id
        .filter(|id| !id.is_empty())
        .map_or_else(|| format!("call_{index}"), str::to_owned);
    let mut candidate = base.clone();
    let mut n = 2;

    while !seen.insert(candidate.clone()) {
        candidate = format!("{base}-{n}");
        n += 1;
    }

    candidate
}

fn parse_reply(response: &Value, model: &str) -> Result<Reply> {
    let choice = response.pointer("/choices/0").ok_or_else(|| Error::Api {
        status: 200,
        message: "response has no choices".to_owned(),
    })?;
    let message = &choice["message"];
    let mut content = Vec::new();
    let mut invalid = Vec::new();

    if let Some(text) = message["content"].as_str().filter(|t| !t.is_empty()) {
        content.push(json!({ "type": "text", "text": text }));
    }

    let calls = message["tool_calls"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    let mut seen = std::collections::HashSet::new();

    for (index, call) in calls.iter().enumerate() {
        let id = unique_id(call["id"].as_str(), index, &mut seen);
        let raw = call.pointer("/function/arguments").and_then(Value::as_str);
        // An empty argument string is a call with no arguments
        let input = match raw.map(str::trim) {
            None | Some("") => Some(json!({})),
            Some(raw) => serde_json::from_str::<Value>(raw)
                .ok()
                .filter(Value::is_object),
        };

        if input.is_none() {
            invalid.push((id.clone(), raw.unwrap_or_default().to_owned()));
        }

        content.push(json!({
            "type": "tool_use",
            "id": id,
            "name": call.pointer("/function/name").and_then(Value::as_str).unwrap_or_default(),
            "input": input.unwrap_or_else(|| json!({})),
        }));
    }

    let stop = match choice["finish_reason"].as_str() {
        Some("tool_calls") => Stop::ToolUse,
        // Some local servers report `stop` even when they emit tool calls
        Some("stop") if !calls.is_empty() => Stop::ToolUse,
        Some("stop") => Stop::EndTurn,
        Some("length") => Stop::MaxTokens,
        Some("content_filter") => Stop::Refusal {
            category: "content_filter".to_owned(),
            explanation: String::new(),
        },
        Some(other) => Stop::Other(other.to_owned()),
        None => Stop::Other("missing finish_reason".to_owned()),
    };
    let tokens = |key: &str| response["usage"][key].as_u64().unwrap_or_default();

    Ok(Reply {
        content,
        stop,
        usage: Usage {
            input_tokens: tokens("prompt_tokens"),
            output_tokens: tokens("completion_tokens"),
            ..Usage::default()
        },
        model: response["model"].as_str().unwrap_or(model).to_owned(),
        invalid_tool_inputs: invalid,
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};
    use wiremock::matchers::{header, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{OpenaiClient, completions_url};
    use crate::Error;
    use crate::model::{
        Credentials, Effort, ModelConfig, Provider, ProviderKind, Secret, Stop, ToolSpec, Turn,
    };

    fn client(server: &MockServer, credentials: &Credentials) -> OpenaiClient {
        let config = ModelConfig {
            provider: ProviderKind::OpenaiCompatible,
            base_url: server.uri(),
            model: "local".to_owned(),
            fallbacks: false,
        };

        OpenaiClient::new(&config, credentials)
            .unwrap()
            .with_backoff(std::time::Duration::from_millis(1))
    }

    fn turn(messages: Vec<Value>) -> Turn {
        Turn {
            system: "be brief".to_owned(),
            tools: Vec::new(),
            messages,
            effort: Effort::High,
        }
    }

    fn user(text: &str) -> Value {
        json!({ "role": "user", "content": [{ "type": "text", "text": text }] })
    }

    fn completion(message: &Value, finish: &str) -> Value {
        json!({
            "model": "local-7b",
            "choices": [{ "message": message, "finish_reason": finish }],
            "usage": { "prompt_tokens": 11, "completion_tokens": 7 },
        })
    }

    async fn serve(server: &MockServer, body: Value) {
        Mock::given(method("POST"))
            .and(path("/v1/chat/completions"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    async fn sent_body(server: &MockServer) -> Value {
        let requests = server.received_requests().await.unwrap();

        serde_json::from_slice(&requests[0].body).unwrap()
    }

    #[test]
    fn url_joins_with_v1_dedup() {
        for base in [
            "http://h:1",
            "http://h:1/",
            "http://h:1/v1",
            "http://h:1/v1/",
        ] {
            assert_eq!(completions_url(base), "http://h:1/v1/chat/completions");
        }
    }

    #[tokio::test]
    async fn text_reply() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(&json!({ "role": "assistant", "content": "hello" }), "stop"),
        )
        .await;

        let provider = client(&server, &Credentials::None);
        let reply = provider.send(&turn(vec![user("hi")])).await.unwrap();

        assert_eq!(reply.content, [json!({ "type": "text", "text": "hello" })]);
        assert_eq!(reply.stop, Stop::EndTurn);
        assert_eq!(reply.usage.input_tokens, 11);
        assert_eq!(reply.usage.output_tokens, 7);
        assert_eq!(reply.model, "local-7b");
        assert_eq!(provider.id(), "openai-compatible:local");

        let body = sent_body(&server).await;

        assert_eq!(body["model"], "local");
        assert_eq!(
            body["messages"][0],
            json!({ "role": "system", "content": "be brief" })
        );
        assert_eq!(
            body["messages"][1],
            json!({ "role": "user", "content": "hi" })
        );
        assert!(body.get("tools").is_none());
        assert!(body.get("effort").is_none());
    }

    #[tokio::test]
    async fn tool_call_reply_round_trip() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(
                &json!({
                    "role": "assistant",
                    "content": null,
                    "tool_calls": [{
                        "id": "call_1",
                        "type": "function",
                        "function": { "name": "read", "arguments": "{\"path\":\"a.txt\"}" },
                    }],
                }),
                "tool_calls",
            ),
        )
        .await;

        let mut request = turn(vec![user("go")]);
        request.tools = vec![ToolSpec {
            name: "read".to_owned(),
            description: "Read a file".to_owned(),
            schema: json!({ "type": "object" }),
        }];
        let reply = client(&server, &Credentials::None)
            .send(&request)
            .await
            .unwrap();

        assert_eq!(reply.stop, Stop::ToolUse);
        assert_eq!(
            reply.content,
            [json!({
                "type": "tool_use",
                "id": "call_1",
                "name": "read",
                "input": { "path": "a.txt" },
            })]
        );

        let body = sent_body(&server).await;

        assert_eq!(
            body["tools"],
            json!([{
                "type": "function",
                "function": {
                    "name": "read",
                    "description": "Read a file",
                    "parameters": { "type": "object" },
                },
            }])
        );
    }

    #[tokio::test]
    async fn converts_history_with_tool_use_tool_result_and_image() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(&json!({ "role": "assistant", "content": "ok" }), "stop"),
        )
        .await;

        let history = vec![
            user("look"),
            json!({ "role": "assistant", "content": [
                { "type": "thinking", "thinking": "hm", "signature": "sig" },
                { "type": "text", "text": "checking" },
                { "type": "tool_use", "id": "t1", "name": "read", "input": { "p": 1 } },
                { "type": "tool_use", "id": "t2", "name": "list", "input": {} },
            ] }),
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "t1", "content": "fine" },
                { "type": "tool_result", "tool_use_id": "t2", "content": [
                    { "type": "text", "text": "boom" },
                ], "is_error": true },
                { "type": "text", "text": "here" },
                { "type": "image", "source": {
                    "type": "base64", "media_type": "image/png", "data": "QUJD",
                } },
            ] }),
        ];

        client(&server, &Credentials::None)
            .send(&turn(history))
            .await
            .unwrap();

        let messages = sent_body(&server).await["messages"].clone();

        assert_eq!(
            messages,
            json!([
                { "role": "system", "content": "be brief" },
                { "role": "user", "content": "look" },
                { "role": "assistant", "content": "checking", "tool_calls": [
                    { "id": "t1", "type": "function",
                      "function": { "name": "read", "arguments": "{\"p\":1}" } },
                    { "id": "t2", "type": "function",
                      "function": { "name": "list", "arguments": "{}" } },
                ] },
                { "role": "tool", "tool_call_id": "t1", "content": "fine" },
                { "role": "tool", "tool_call_id": "t2", "content": "ERROR: boom" },
                { "role": "user", "content": [
                    { "type": "text", "text": "here" },
                    { "type": "image_url",
                      "image_url": { "url": "data:image/png;base64,QUJD" } },
                ] },
            ])
        );
    }

    #[tokio::test]
    async fn joins_text_blocks_and_nulls_empty_assistant_text() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(&json!({ "role": "assistant", "content": "ok" }), "stop"),
        )
        .await;

        let history = vec![
            json!({ "role": "user", "content": [
                { "type": "text", "text": "a" }, { "type": "text", "text": "b" },
            ] }),
            json!({ "role": "assistant", "content": [
                { "type": "tool_use", "id": "t", "name": "n", "input": {} },
            ] }),
        ];

        client(&server, &Credentials::None)
            .send(&turn(history))
            .await
            .unwrap();

        let messages = sent_body(&server).await["messages"].clone();

        assert_eq!(messages[1], json!({ "role": "user", "content": "a\n\nb" }));
        assert_eq!(messages[2]["content"], Value::Null);
    }

    #[tokio::test]
    async fn invalid_arguments_json_is_reported() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(
                &json!({
                    "role": "assistant",
                    "tool_calls": [{
                        "id": "c9",
                        "type": "function",
                        "function": { "name": "read", "arguments": "{\"path\": " },
                    }],
                }),
                "tool_calls",
            ),
        )
        .await;

        let reply = client(&server, &Credentials::None)
            .send(&turn(vec![user("go")]))
            .await
            .unwrap();

        assert_eq!(reply.content[0]["input"], json!({}));
        assert_eq!(
            reply.invalid_tool_inputs,
            [("c9".to_owned(), "{\"path\": ".to_owned())]
        );
    }

    #[tokio::test]
    async fn finish_reasons_map_to_stops() {
        let cases = [
            ("stop", Stop::EndTurn),
            ("length", Stop::MaxTokens),
            (
                "content_filter",
                Stop::Refusal {
                    category: "content_filter".to_owned(),
                    explanation: String::new(),
                },
            ),
            ("weird", Stop::Other("weird".to_owned())),
        ];

        for (finish, expected) in cases {
            let server = MockServer::start().await;
            serve(
                &server,
                completion(&json!({ "role": "assistant", "content": "x" }), finish),
            )
            .await;

            let reply = client(&server, &Credentials::None)
                .send(&turn(vec![user("go")]))
                .await
                .unwrap();

            assert_eq!(reply.stop, expected, "{finish}");
        }
    }

    #[tokio::test]
    async fn sends_bearer_for_either_credential_kind() {
        for credentials in [
            Credentials::ApiKey(Secret::new("k1")),
            Credentials::Bearer(Secret::new("k1")),
        ] {
            let server = MockServer::start().await;
            Mock::given(method("POST"))
                .and(header("authorization", "Bearer k1"))
                .respond_with(ResponseTemplate::new(200).set_body_json(completion(
                    &json!({ "role": "assistant", "content": "x" }),
                    "stop",
                )))
                .expect(1)
                .mount(&server)
                .await;

            client(&server, &credentials)
                .send(&turn(vec![user("go")]))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn retries_transient_errors_then_gives_up_on_client_errors() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(200).set_body_json(completion(
                &json!({ "role": "assistant", "content": "x" }),
                "stop",
            )))
            .mount(&server)
            .await;

        let provider = client(&server, &Credentials::None);

        provider.send(&turn(vec![user("go")])).await.unwrap();

        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(
                ResponseTemplate::new(400).set_body_json(json!({ "error": { "message": "bad" } })),
            )
            .expect(1)
            .mount(&server)
            .await;

        let err = client(&server, &Credentials::None)
            .send(&turn(vec![user("go")]))
            .await
            .unwrap_err();

        assert!(matches!(err, Error::Api { status: 400, ref message } if message == "bad"));
    }

    #[tokio::test]
    async fn truncated_call_history_converts_to_tool_messages_then_continue() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(&json!({ "role": "assistant", "content": "ok" }), "stop"),
        )
        .await;

        let note =
            "Truncated by max_tokens before this call finished; send it again, smaller if needed";
        let history = vec![
            user("go"),
            json!({ "role": "assistant", "content": [
                { "type": "text", "text": "so far" },
                { "type": "tool_use", "id": "a", "name": "read", "input": {} },
                { "type": "tool_use", "id": "b", "name": "read", "input": {} },
            ] }),
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "a", "content": note, "is_error": true },
                { "type": "tool_result", "tool_use_id": "b", "content": note, "is_error": true },
                { "type": "text", "text": "Continue." },
            ] }),
        ];

        client(&server, &Credentials::None)
            .send(&turn(history))
            .await
            .unwrap();

        let messages = sent_body(&server).await["messages"].clone();
        let roles: Vec<&str> = messages
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m["role"].as_str().unwrap())
            .collect();

        assert_eq!(
            roles,
            ["system", "user", "assistant", "tool", "tool", "user"]
        );
        assert_eq!(messages[3]["tool_call_id"], "a");
        assert_eq!(messages[3]["content"], format!("ERROR: {note}"));
        assert_eq!(messages[4]["tool_call_id"], "b");
        assert_eq!(
            messages[5],
            json!({ "role": "user", "content": "Continue." })
        );
    }

    #[tokio::test]
    async fn tool_result_images_move_to_the_following_user_message() {
        let server = MockServer::start().await;
        serve(
            &server,
            completion(&json!({ "role": "assistant", "content": "ok" }), "stop"),
        )
        .await;

        let history = vec![
            user("go"),
            json!({ "role": "assistant", "content": [
                { "type": "tool_use", "id": "a", "name": "shot", "input": {} },
            ] }),
            json!({ "role": "user", "content": [
                { "type": "tool_result", "tool_use_id": "a", "content": [
                    { "type": "text", "text": "captured" },
                    { "type": "image", "source": {
                        "type": "base64", "media_type": "image/png", "data": "QUJD",
                    } },
                ] },
                { "type": "text", "text": "what is it" },
            ] }),
        ];

        client(&server, &Credentials::None)
            .send(&turn(history))
            .await
            .unwrap();

        let messages = sent_body(&server).await["messages"].clone();

        assert_eq!(
            messages[3],
            json!({ "role": "tool", "tool_call_id": "a",
                    "content": "captured\n\n[image attached below]" })
        );
        assert_eq!(
            messages[4],
            json!({ "role": "user", "content": [
                { "type": "image_url", "image_url": { "url": "data:image/png;base64,QUJD" } },
                { "type": "text", "text": "what is it" },
            ] })
        );
        assert_eq!(messages.as_array().unwrap().len(), 5);
    }

    #[tokio::test]
    async fn duplicate_and_missing_tool_call_ids_are_made_unique() {
        let server = MockServer::start().await;
        let call = |id: Value, args: &str| json!({ "id": id, "type": "function", "function": { "name": "r", "arguments": args } });
        serve(
            &server,
            completion(
                &json!({ "role": "assistant", "tool_calls": [
                    call(json!("c"), "{}"),
                    call(json!("c"), "{"),
                    call(json!("c"), "{}"),
                    call(Value::Null, "{}"),
                ] }),
                "tool_calls",
            ),
        )
        .await;

        let reply = client(&server, &Credentials::None)
            .send(&turn(vec![user("go")]))
            .await
            .unwrap();
        let ids: Vec<&str> = reply
            .content
            .iter()
            .map(|b| b["id"].as_str().unwrap())
            .collect();

        assert_eq!(ids, ["c", "c-2", "c-3", "call_3"]);
        assert_eq!(
            reply.invalid_tool_inputs,
            [("c-2".to_owned(), "{".to_owned())]
        );
    }
}
