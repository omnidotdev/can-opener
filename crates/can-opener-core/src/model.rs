//! Model providers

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

#[cfg(test)]
mod tests {
    use super::{ModelConfig, ProviderKind};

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
}
