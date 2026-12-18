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
        (Some(url), _) => check_base_url(url)?,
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

/// Accept an http or https base URL without credentials or a query string
///
/// The URL is saved in the run state, so a secret in it would be stored. Errors name only the
/// scheme and host
fn check_base_url(raw: &str) -> CliResult<String> {
    let url = url::Url::parse(raw.trim())
        .ok()
        .filter(|url| matches!(url.scheme(), "http" | "https") && url.host_str().is_some());
    let Some(url) = url else {
        return Err(CliError::failed(
            "--base-url must be an http or https address with a host.",
        ));
    };

    if !url.username().is_empty() || url.password().is_some() {
        return Err(CliError::failed(format!(
            "--base-url for {}://{} must not contain a username or password. Credentials come from the environment.",
            url.scheme(),
            url.host_str().unwrap_or_default()
        )));
    }

    if url.query().is_some() || url.fragment().is_some() {
        return Err(CliError::failed(format!(
            "--base-url for {}://{} must not contain a query string or fragment. Credentials come from the environment.",
            url.scheme(),
            url.host_str().unwrap_or_default()
        )));
    }

    Ok(raw.trim().to_owned())
}

#[cfg(test)]
mod tests {
    use super::check_base_url;

    #[test]
    fn plain_urls_pass() {
        assert!(check_base_url("https://api.example.com/v1").is_ok());
        assert!(check_base_url("http://localhost:8080").is_ok());
    }

    #[test]
    fn credentials_and_queries_are_rejected_without_echoing_them() {
        for raw in [
            "https://user:hunter2@api.example.com/v1",
            "https://hunter2@api.example.com",
            "https://api.example.com/v1?key=hunter2",
            "https://api.example.com/v1#hunter2",
        ] {
            let error = match check_base_url(raw) {
                Err(crate::error::CliError::Failed(message)) => message,
                other => panic!("{raw}: {other:?}"),
            };

            assert!(!error.contains("hunter2"), "{error}");
            assert!(error.contains("https://api.example.com"), "{error}");
        }
    }

    #[test]
    fn other_schemes_and_junk_are_rejected() {
        for raw in ["ftp://example.com", "not a url", "https://"] {
            assert!(check_base_url(raw).is_err(), "{raw}");
        }
    }
}
