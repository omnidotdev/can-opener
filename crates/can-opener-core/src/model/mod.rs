//! Model providers

pub mod messages;
pub mod mock;
pub mod openai;
mod sse;

/// Which model API a run talks to
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    /// The Anthropic Messages API (default)
    #[default]
    Anthropic,
    /// Omni Synapse
    Synapse,
    /// Any OpenAI-compatible chat completions API
    OpenaiCompatible,
}

/// Omni Synapse gateway, used when `--provider synapse` has no `--base-url`
pub const SYNAPSE_BASE_URL: &str = "https://gateway.synapse.omni.dev";

/// Model settings for a run; missing fields take their defaults
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(default)]
pub struct ModelConfig {
    /// Provider API
    pub provider: ProviderKind,
    /// API base URL
    pub base_url: String,
    /// Model id
    pub model: String,
    /// Whether to enable server-side refusal fallbacks
    pub fallbacks: bool,
}

impl Default for ModelConfig {
    fn default() -> Self {
        Self {
            provider: ProviderKind::default(),
            base_url: "https://api.anthropic.com".to_owned(),
            model: "claude-opus-5-5".to_owned(),
            fallbacks: true,
        }
    }
}

/// Reasoning effort per request
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Effort {
    /// Low effort
    Low,
    /// Medium effort
    Medium,
    /// High effort
    High,
    /// Extra-high effort
    Xhigh,
    /// Maximum effort
    Max,
}

/// A client tool definition (JSON Schema input)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolSpec {
    /// Tool name
    pub name: String,
    /// What the tool does, shown to the model
    pub description: String,
    /// JSON Schema for the tool input
    pub schema: serde_json::Value,
}

/// Provider-neutral request. Messages use Anthropic content-block JSON internally
#[derive(Debug, Clone)]
pub struct Turn {
    /// System prompt
    pub system: String,
    /// Client tools the model may call
    pub tools: Vec<ToolSpec>,
    /// Conversation so far, as Anthropic message objects
    pub messages: Vec<serde_json::Value>,
    /// Reasoning effort
    pub effort: Effort,
}

/// Why the model stopped
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Stop {
    /// The model finished its turn
    EndTurn,
    /// The model wants to call tools
    ToolUse,
    /// The output hit the token limit
    MaxTokens,
    /// The server paused a long turn; send the content back to continue
    PauseTurn,
    /// The model refused
    Refusal {
        /// Refusal category reported by the model
        category: String,
        /// Explanation reported by the model
        explanation: String,
    },
    /// Any other stop reason, verbatim
    Other(String),
}

/// Token usage for one request
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Usage {
    /// Uncached input tokens
    pub input_tokens: u64,
    /// Output tokens
    pub output_tokens: u64,
    /// Input tokens read from the prompt cache
    pub cache_read_input_tokens: u64,
    /// Input tokens written to the prompt cache
    pub cache_creation_input_tokens: u64,
}

/// A complete model reply
#[derive(Debug, Clone)]
pub struct Reply {
    /// Content blocks, exactly as they must be appended back to the conversation
    pub content: Vec<serde_json::Value>,
    /// Why the model stopped
    pub stop: Stop,
    /// Token usage
    pub usage: Usage,
    /// Model that produced the reply
    pub model: String,
    /// Tool calls whose streamed input was not valid JSON, as `(tool_use id, raw input)`;
    /// their blocks carry an empty `input` object
    pub invalid_tool_inputs: Vec<(String, String)>,
}

/// A model API
#[async_trait::async_trait]
pub trait Provider: Send + Sync {
    /// Send one turn and wait for the complete reply
    ///
    /// # Errors
    ///
    /// Returns an error when the request fails, the API rejects it, or the stream breaks
    async fn send(&self, turn: &Turn) -> crate::Result<Reply>;

    /// e.g. "anthropic:claude-opus-5-5", recorded in provenance
    fn id(&self) -> String;
}

/// A secret string whose `Debug` output is redacted
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wrap a secret value
    #[must_use]
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The raw secret; never log or print it
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for Secret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("***")
    }
}

/// How to authenticate with the model API
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Credentials {
    /// Sent as `x-api-key`
    ApiKey(Secret),
    /// Sent as `authorization: Bearer`
    Bearer(Secret),
    /// No authentication
    None,
}

impl Credentials {
    /// Read `ANTHROPIC_API_KEY`, then `ANTHROPIC_AUTH_TOKEN`
    #[must_use]
    pub fn from_env() -> Self {
        Self::from_vars(
            std::env::var("ANTHROPIC_API_KEY").ok(),
            std::env::var("ANTHROPIC_AUTH_TOKEN").ok(),
        )
    }

    /// Pick credentials from an API key and a bearer token; the API key wins and blank values
    /// count as unset
    #[must_use]
    pub fn from_vars(api_key: Option<String>, token: Option<String>) -> Self {
        let present = |value: Option<String>| value.filter(|v| !v.trim().is_empty());

        present(api_key)
            .map(|key| Self::ApiKey(Secret(key)))
            .or_else(|| present(token).map(|token| Self::Bearer(Secret(token))))
            .unwrap_or(Self::None)
    }
}

/// Build the provider for a config
///
/// # Errors
///
/// Returns [`crate::Error::Config`] for an unsupported provider or missing Anthropic credentials,
/// and [`crate::Error::Http`] when the HTTP client cannot be built
pub fn provider_for(
    config: &ModelConfig,
    credentials: Credentials,
) -> crate::Result<Box<dyn Provider>> {
    match config.provider {
        ProviderKind::Anthropic | ProviderKind::Synapse => Ok(Box::new(
            messages::MessagesClient::new(config, credentials)?,
        )),
        ProviderKind::OpenaiCompatible => {
            Ok(Box::new(openai::OpenaiClient::new(config, &credentials)?))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Credentials, Effort, ModelConfig, ProviderKind, SYNAPSE_BASE_URL, Secret, Usage,
        provider_for,
    };

    #[test]
    fn default_config_targets_anthropic_with_fallbacks() {
        let config = ModelConfig::default();

        assert_eq!(config.provider, ProviderKind::Anthropic);
        assert_eq!(config.base_url, "https://api.anthropic.com");
        assert_eq!(config.model, "claude-opus-5-5");
        assert!(config.fallbacks);
    }

    #[test]
    fn provider_serializes_as_snake_case() {
        assert_eq!(
            serde_json::to_value(ProviderKind::OpenaiCompatible).unwrap(),
            "openai_compatible"
        );
    }

    #[test]
    fn missing_fields_use_defaults() {
        let config: ModelConfig =
            serde_json::from_value(serde_json::json!({ "model": "acme-large" })).unwrap();

        assert_eq!(config.model, "acme-large");
        assert_eq!(config.base_url, ModelConfig::default().base_url);
        assert!(config.fallbacks);
    }

    #[test]
    fn effort_serializes_as_snake_case() {
        assert_eq!(serde_json::to_value(Effort::Xhigh).unwrap(), "xhigh");
        assert_eq!(serde_json::to_value(Effort::Max).unwrap(), "max");
    }

    #[test]
    fn usage_defaults_to_zero() {
        assert_eq!(Usage::default().output_tokens, 0);
    }

    #[test]
    fn secret_debug_is_redacted() {
        let secret = Secret::new("sk-ant-very-secret");

        assert_eq!(format!("{secret:?}"), "***");
        assert_eq!(secret.expose(), "sk-ant-very-secret");
    }

    #[test]
    fn credentials_prefer_api_key() {
        let credentials = Credentials::from_vars(Some("key".to_owned()), Some("token".to_owned()));

        assert!(matches!(credentials, Credentials::ApiKey(ref secret) if secret.expose() == "key"));
    }

    #[test]
    fn credentials_fall_back_to_bearer_token() {
        let credentials = Credentials::from_vars(None, Some("token".to_owned()));

        assert!(
            matches!(credentials, Credentials::Bearer(ref secret) if secret.expose() == "token")
        );
    }

    #[test]
    fn credentials_ignore_empty_values() {
        let credentials = Credentials::from_vars(Some(String::new()), Some("  ".to_owned()));

        assert!(matches!(credentials, Credentials::None));
    }

    #[test]
    fn credentials_debug_never_shows_the_secret() {
        let api_key = Credentials::from_vars(Some("sk-ant-hidden".to_owned()), None);
        let bearer = Credentials::from_vars(None, Some("tok-hidden".to_owned()));

        assert!(!format!("{api_key:?}").contains("sk-ant-hidden"));
        assert!(!format!("{bearer:?}").contains("tok-hidden"));
    }

    fn key() -> Credentials {
        Credentials::ApiKey(Secret::new("sk-ant-key"))
    }

    #[test]
    fn provider_for_anthropic_uses_the_messages_api() {
        let provider = provider_for(&ModelConfig::default(), key()).unwrap();

        assert_eq!(provider.id(), "anthropic:claude-opus-5-5");
    }

    #[test]
    fn provider_for_synapse_uses_the_messages_api() {
        let config = ModelConfig {
            provider: ProviderKind::Synapse,
            base_url: "https://synapse.example".to_owned(),
            ..ModelConfig::default()
        };

        let provider = provider_for(&config, key()).unwrap();

        assert_eq!(provider.id(), "synapse:claude-opus-5-5");
    }

    #[test]
    fn provider_for_openai_compatible_needs_no_credentials() {
        let config = ModelConfig {
            provider: ProviderKind::OpenaiCompatible,
            base_url: "http://localhost:8080".to_owned(),
            model: "local-model".to_owned(),
            ..ModelConfig::default()
        };

        let provider = provider_for(&config, Credentials::None).unwrap();

        assert_eq!(provider.id(), "openai-compatible:local-model");
    }

    #[test]
    fn provider_for_anthropic_requires_credentials() {
        let err = provider_for(&ModelConfig::default(), Credentials::None)
            .err()
            .unwrap();

        assert!(err.to_string().contains("ANTHROPIC_API_KEY"));
    }

    #[test]
    fn provider_for_synapse_requires_credentials() {
        let config = ModelConfig {
            provider: ProviderKind::Synapse,
            base_url: SYNAPSE_BASE_URL.to_owned(),
            ..ModelConfig::default()
        };

        let err = provider_for(&config, Credentials::None).err().unwrap();

        assert!(err.to_string().contains("SYNAPSE_API_KEY"));
    }
}
