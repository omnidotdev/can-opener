//! Model settings and credentials from flags and the environment

use can_opener_core::model::{
    Credentials, ModelConfig, Provider, ProviderKind, Secret, provider_for,
};

use crate::cli::ModelArgs;
use crate::error::{CliError, CliResult};

/// Model settings from flags
pub fn config(args: &ModelArgs) -> CliResult<ModelConfig> {
    let provider = ProviderKind::from(args.provider);
    let defaults = ModelConfig::default();
    let base_url = match (&args.base_url, provider) {
        (Some(url), _) => url.clone(),
        (None, ProviderKind::Anthropic) => defaults.base_url,
        (None, _) => {
            return Err(CliError::failed(
                "This provider needs --base-url (the API address to send requests to).",
            ));
        }
    };

    Ok(ModelConfig {
        provider,
        base_url,
        model: args.model.clone(),
        fallbacks: !args.no_fallbacks,
    })
}

/// Build the provider; credentials come from the environment only
pub fn provider(config: &ModelConfig) -> CliResult<Box<dyn Provider>> {
    provider_for(config, credentials(config.provider)).map_err(|error| match error {
        can_opener_core::Error::Config(message) => {
            CliError::failed(format!("{message}\n{}", login_hint(config.provider)))
        }
        other => other.into(),
    })
}

fn credentials(provider: ProviderKind) -> Credentials {
    match provider {
        ProviderKind::Anthropic => Credentials::from_env(),
        ProviderKind::Synapse => {
            env_secret("SYNAPSE_API_KEY").map_or(Credentials::None, Credentials::ApiKey)
        }
        ProviderKind::OpenaiCompatible => {
            env_secret("OPENAI_API_KEY").map_or(Credentials::None, Credentials::Bearer)
        }
    }
}

fn env_secret(name: &str) -> Option<Secret> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(Secret::new)
}

const fn login_hint(provider: ProviderKind) -> &'static str {
    match provider {
        ProviderKind::Anthropic => "Sign in with `ant auth login`, or set ANTHROPIC_API_KEY.",
        ProviderKind::Synapse => "Set SYNAPSE_API_KEY.",
        ProviderKind::OpenaiCompatible => "Set OPENAI_API_KEY if your endpoint needs a key.",
    }
}
