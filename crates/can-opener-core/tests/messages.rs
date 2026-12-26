//! Messages client against a local mock server with recorded SSE streams

use std::time::Duration;

use can_opener_core::Error;
use can_opener_core::model::messages::MessagesClient;
use can_opener_core::model::{
    Credentials, Effort, ModelConfig, Provider, ProviderKind, Secret, Stop, ToolSpec, Turn, Usage,
};
use serde_json::{Value, json};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const API_KEY: &str = "sk-ant-test-key-do-not-leak";

fn fixture(name: &str) -> String {
    let file = format!(
        "{}/tests/fixtures/sse/{name}.sse",
        env!("CARGO_MANIFEST_DIR")
    );

    std::fs::read_to_string(file).unwrap()
}

fn sse(body: String) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_raw(body, "text/event-stream")
}

fn config(server: &MockServer, provider: ProviderKind, fallbacks: bool) -> ModelConfig {
    ModelConfig {
        provider,
        base_url: server.uri(),
        model: "claude-opus-5-5".to_owned(),
        fallbacks,
    }
}

fn api_key() -> Credentials {
    Credentials::ApiKey(Secret::new(API_KEY))
}

fn turn() -> Turn {
    Turn {
        system: "You rebuild tools.".to_owned(),
        tools: vec![ToolSpec {
            name: "read_file".to_owned(),
            description: "Read a file".to_owned(),
            schema: json!({
                "type": "object",
                "properties": { "path": { "type": "string" } },
                "required": ["path"],
                "additionalProperties": false
            }),
        }],
        messages: vec![json!({ "role": "user", "content": "hi" })],
        effort: Effort::High,
    }
}

async fn serve(stream: &str) -> (MockServer, MessagesClient) {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(sse(fixture(stream)))
        .mount(&server)
        .await;

    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();

    (server, client)
}

async fn first_request(server: &MockServer) -> wiremock::Request {
    server.received_requests().await.unwrap().remove(0)
}

#[tokio::test]
async fn text_reply_is_parsed() {
    let (_server, client) = serve("text").await;

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(
        reply.content,
        vec![json!({ "type": "text", "text": "Hello, world" })]
    );
    assert_eq!(reply.stop, Stop::EndTurn);
    assert_eq!(reply.model, "claude-opus-5-5-20261201");
    assert_eq!(
        reply.usage,
        Usage {
            input_tokens: 25,
            output_tokens: 12,
            cache_read_input_tokens: 1200,
            cache_creation_input_tokens: 40,
        }
    );
    assert_eq!(reply.invalid_tool_inputs, Vec::new());
}

#[tokio::test]
async fn tool_input_is_joined_and_parsed() {
    let (_server, client) = serve("tool_use").await;

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(reply.stop, Stop::ToolUse);
    assert_eq!(reply.content.len(), 2);
    assert_eq!(
        reply.content[1],
        json!({
            "type": "tool_use",
            "id": "toolu_01",
            "name": "read_file",
            "input": { "path": "src/main.rs", "lines": 10 }
        })
    );
}

#[tokio::test]
async fn thinking_is_reconstructed_exactly() {
    let (_server, client) = serve("thinking").await;

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(
        reply.content,
        vec![
            json!({
                "type": "thinking",
                "thinking": "Let me think about this.\nDone.",
                "signature": "EqQBCgIYAhIM1gbcDa9GJwZA2b3hGgxQ=="
            }),
            json!({ "type": "redacted_thinking", "data": "EmwKAhgBEgy3va3pzix" }),
            json!({ "type": "text", "text": "Answer." }),
        ]
    );
}

#[tokio::test]
async fn refusal_is_a_stop_reason_not_an_error() {
    let (_server, client) = serve("refusal").await;

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(
        reply.stop,
        Stop::Refusal {
            category: "cyber".to_owned(),
            explanation: "This request asks for malware.".to_owned(),
        }
    );
}

#[tokio::test]
async fn invalid_tool_json_keeps_the_block_with_empty_input() {
    let (_server, client) = serve("invalid_tool").await;

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(reply.stop, Stop::MaxTokens);
    assert_eq!(
        reply.content,
        vec![json!({ "type": "tool_use", "id": "toolu_02", "name": "read_file", "input": {} })]
    );
    assert_eq!(
        reply.invalid_tool_inputs,
        vec![("toolu_02".to_owned(), "{\"path\": \"src/ma".to_owned())]
    );
}

#[tokio::test]
async fn unknown_blocks_and_events_are_preserved_or_ignored() {
    let (_server, client) = serve("unknown_block").await;

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(
        reply.content,
        vec![
            json!({
                "type": "fallback",
                "from": "claude-opus-5-5",
                "to": "claude-fallback",
                "reason": { "kind": "refusal" }
            }),
            json!({ "type": "text", "text": "Hi." }),
        ]
    );
    assert_eq!(reply.stop, Stop::Other("stop_sequence".to_owned()));
}

#[tokio::test]
async fn stream_error_event_is_an_api_error() {
    let (_server, client) = serve("error_event").await;

    let err = client.send(&turn()).await.unwrap_err();

    assert!(err.is_transient());
    assert!(
        matches!(err.into_cause(), Error::Api { status: 529, ref message } if message == "Overloaded"),
        "stream error"
    );
}

#[tokio::test]
async fn truncated_stream_is_an_error() {
    let (_server, client) = serve("truncated").await;

    let err = client.send(&turn()).await.unwrap_err();

    assert!(err.is_transient());
    assert!(
        matches!(err.into_cause(), Error::Api { status: 0, .. }),
        "truncated"
    );
}

#[tokio::test]
async fn a_silent_stream_times_out_as_a_transient_error() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut buf = vec![0; 65536];

        // Read the request, send the headers and one event, then say nothing
        let _ = tokio::io::AsyncReadExt::read(&mut socket, &mut buf).await;
        let head = "HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\ntransfer-encoding: chunked\r\n\r\n";
        let event = "event: ping\ndata: {\"type\":\"ping\"}\n\n";

        socket
            .write_all(format!("{head}{:x}\r\n{event}\r\n", event.len()).as_bytes())
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_secs(30)).await;
    });

    let config = ModelConfig {
        base_url: format!("http://{addr}"),
        ..ModelConfig::default()
    };
    let client = MessagesClient::new(&config, api_key())
        .unwrap()
        .with_idle_timeout(Duration::from_millis(200));

    let err = client.send(&turn()).await.unwrap_err();

    assert!(err.is_transient());
    assert!(
        matches!(err.into_cause(), Error::Api { status: 0, ref message } if message.contains("no data")),
        "idle"
    );
}

#[tokio::test]
async fn rate_limit_is_retried_after_the_given_delay() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(429).insert_header("retry-after", "0"))
        .up_to_n_times(1)
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .respond_with(sse(fixture("text")))
        .mount(&server)
        .await;

    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(reply.stop, Stop::EndTurn);
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn overload_gives_up_after_three_retries() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(529).set_body_json(json!({
            "type": "error",
            "error": { "type": "overloaded_error", "message": "Overloaded" }
        })))
        .mount(&server)
        .await;

    let client = MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key())
        .unwrap()
        .with_backoff(Duration::ZERO);

    let err = client.send(&turn()).await.unwrap_err();

    assert!(err.is_transient());
    assert!(
        matches!(err.into_cause(), Error::Api { status: 529, ref message } if message == "Overloaded"),
        "stream error"
    );
    assert_eq!(server.received_requests().await.unwrap().len(), 4);
}

#[tokio::test]
async fn bad_request_is_not_retried_and_carries_the_api_message() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(400).set_body_json(json!({
            "type": "error",
            "error": { "type": "invalid_request_error", "message": "messages: field required" }
        })))
        .mount(&server)
        .await;

    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();

    let err = client.send(&turn()).await.unwrap_err();

    assert!(
        matches!(err, Error::Api { status: 400, ref message } if message.contains("messages: field required")),
        "{err:?}"
    );
    assert!(!format!("{err:?}").contains(API_KEY));
    assert_eq!(server.received_requests().await.unwrap().len(), 1);
}

async fn payment_error(provider: ProviderKind) -> Error {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(402).set_body_json(json!({
            "type": "error",
            "error": { "type": "insufficient_credits_error", "message": "insufficient credits" }
        })))
        .mount(&server)
        .await;

    let client = MessagesClient::new(&config(&server, provider, false), api_key()).unwrap();
    let err = client.send(&turn()).await.unwrap_err();

    assert_eq!(server.received_requests().await.unwrap().len(), 1);
    err
}

#[tokio::test]
async fn synapse_out_of_credits_points_to_billing_and_is_not_retried() {
    let err = payment_error(ProviderKind::Synapse).await;

    assert!(
        matches!(err, Error::Api { status: 402, ref message }
            if message.starts_with("insufficient credits. ")
                && message.contains("https://synapse.omni.dev/dashboard/billing")),
        "{err:?}"
    );
}

#[tokio::test]
async fn other_providers_get_no_synapse_hint() {
    let err = payment_error(ProviderKind::Anthropic).await;

    assert!(
        matches!(err, Error::Api { status: 402, ref message } if message == "insufficient credits"),
        "{err:?}"
    );
}

#[tokio::test]
async fn request_body_follows_the_messages_contract() {
    let (server, client) = serve("text").await;

    client.send(&turn()).await.unwrap();

    let request = first_request(&server).await;
    let body: Value = request.body_json().unwrap();

    for banned in ["temperature", "top_p", "top_k", "thinking", "tool_choice"] {
        assert!(body.get(banned).is_none(), "body must not send {banned}");
    }
    assert_eq!(body["model"], "claude-opus-5-5");
    assert_eq!(body["max_tokens"], 64000);
    assert_eq!(body["stream"], true);
    assert_eq!(body["cache_control"], json!({ "type": "ephemeral" }));
    assert_eq!(body["output_config"], json!({ "effort": "high" }));
    assert_eq!(
        body["system"],
        json!([{ "type": "text", "text": "You rebuild tools." }])
    );
    assert_eq!(
        body["messages"],
        json!([{ "role": "user", "content": "hi" }])
    );
    assert_eq!(
        body["tools"],
        json!([{
            "name": "read_file",
            "description": "Read a file",
            "input_schema": turn().tools[0].schema,
            "strict": true,
            "eager_input_streaming": true
        }])
    );

    let header = |name: &str| {
        request
            .headers
            .get(name)
            .map(|value| value.to_str().unwrap().to_owned())
    };

    assert_eq!(header("anthropic-version").as_deref(), Some("2023-06-01"));
    assert_eq!(header("content-type").as_deref(), Some("application/json"));
}

#[tokio::test]
async fn empty_tools_are_omitted() {
    let (server, client) = serve("text").await;
    let mut turn = turn();
    turn.tools.clear();

    client.send(&turn).await.unwrap();

    let body: Value = first_request(&server).await.body_json().unwrap();

    assert!(body.get("tools").is_none());
}

#[tokio::test]
async fn anthropic_with_fallbacks_sends_beta_and_api_key() {
    let (server, client) = serve("text").await;

    client.send(&turn()).await.unwrap();

    let request = first_request(&server).await;
    let body: Value = request.body_json().unwrap();

    assert_eq!(body["fallbacks"], "default");
    assert_eq!(
        request.headers.get("anthropic-beta").unwrap(),
        "server-side-fallback-2026-07-01"
    );
    assert_eq!(request.headers.get("x-api-key").unwrap(), API_KEY);
    assert!(request.headers.get("authorization").is_none());
}

#[tokio::test]
async fn anthropic_without_fallbacks_omits_them() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(sse(fixture("text")))
        .mount(&server)
        .await;
    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, false), api_key()).unwrap();

    client.send(&turn()).await.unwrap();

    let request = first_request(&server).await;
    let body: Value = request.body_json().unwrap();

    assert!(body.get("fallbacks").is_none());
    assert!(request.headers.get("anthropic-beta").is_none());
}

#[tokio::test]
async fn synapse_never_sends_fallbacks_and_uses_bearer() {
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(sse(fixture("text")))
        .mount(&server)
        .await;
    let client = MessagesClient::new(
        &config(&server, ProviderKind::Synapse, true),
        Credentials::Bearer(Secret::new("synapse-token")),
    )
    .unwrap();

    client.send(&turn()).await.unwrap();

    let request = first_request(&server).await;
    let body: Value = request.body_json().unwrap();

    assert!(body.get("fallbacks").is_none());
    assert!(request.headers.get("anthropic-beta").is_none());
    assert_eq!(
        request.headers.get("authorization").unwrap(),
        "Bearer synapse-token"
    );
    assert!(request.headers.get("x-api-key").is_none());
}

#[tokio::test]
async fn client_debug_never_shows_the_api_key() {
    let (_server, client) = serve("text").await;

    assert!(!format!("{client:?}").contains(API_KEY));
}

#[tokio::test]
async fn id_names_the_provider_and_model() {
    let server = MockServer::start().await;

    let anthropic =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();
    let synapse =
        MessagesClient::new(&config(&server, ProviderKind::Synapse, true), api_key()).unwrap();

    assert_eq!(anthropic.id(), "anthropic:claude-opus-5-5");
    assert_eq!(synapse.id(), "synapse:claude-opus-5-5");
}

#[tokio::test]
async fn redirects_are_never_followed() {
    let server = MockServer::start().await;

    Mock::given(method("POST"))
        .and(path("/v1/messages"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/elsewhere"))
        .mount(&server)
        .await;
    Mock::given(path("/elsewhere"))
        .respond_with(sse(fixture("text")))
        .mount(&server)
        .await;

    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();

    let err = client.send(&turn()).await.unwrap_err();

    assert!(matches!(err, Error::Api { status: 302, .. }), "{err:?}");

    let requests = server.received_requests().await.unwrap();

    assert_eq!(requests.len(), 1);
    assert!(requests.iter().all(|r| r.url.path() == "/v1/messages"));
}

#[tokio::test]
async fn truncated_final_event_is_a_stream_ended_error() {
    let server = MockServer::start().await;
    let body = format!(
        "{}event: message_stop\ndata: {{\"type\":\"mess",
        fixture("text").replace(
            "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
            ""
        )
    );

    Mock::given(method("POST"))
        .respond_with(sse(body))
        .mount(&server)
        .await;

    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();

    let err = client.send(&turn()).await.unwrap_err();

    assert!(
        matches!(err, Error::Api { status: 0, ref message } if message.contains("message_stop")),
        "{err:?}"
    );
}

#[tokio::test]
async fn input_json_deltas_replace_the_start_input() {
    let server = MockServer::start().await;
    let events = [
        r#"{"type":"message_start","message":{"model":"m","usage":{"input_tokens":1}}}"#,
        r#"{"type":"content_block_start","index":0,"content_block":{"type":"tool_use","id":"toolu_09","name":"read_file","input":{"stale":true}}}"#,
        r#"{"type":"content_block_delta","index":0,"delta":{"type":"input_json_delta","partial_json":"{\"path\":\"a\"}"}}"#,
        r#"{"type":"message_delta","delta":{"stop_reason":"tool_use"},"usage":{"output_tokens":2}}"#,
        r#"{"type":"message_stop"}"#,
    ];
    let body = format!("data: {}\n\n", events.join("\n\ndata: "));

    Mock::given(method("POST"))
        .respond_with(sse(body))
        .mount(&server)
        .await;

    let client =
        MessagesClient::new(&config(&server, ProviderKind::Anthropic, true), api_key()).unwrap();

    let reply = client.send(&turn()).await.unwrap();

    assert_eq!(
        reply.content,
        vec![json!({
            "type": "tool_use", "id": "toolu_09", "name": "read_file", "input": { "path": "a" }
        })]
    );
}
