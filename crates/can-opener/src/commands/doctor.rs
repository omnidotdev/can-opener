//! The `doctor` command: what is ready, what is missing, and how to fix it

use can_opener_core::terms;

use super::model;
use crate::cli::ModelArgs;
use crate::error::{CliError, CliResult};
use crate::prereq;

/// Check the setup without a model request
pub async fn run() -> CliResult<()> {
    let model = ModelArgs {
        provider: None,
        base_url: None,
        model: "claude-opus-5-5".to_owned(),
        no_fallbacks: false,
    };
    let accepted = terms::require()
        .map(|_| ())
        .map_err(|_| "Read them with `can terms`, then run `can terms --accept`.".to_owned());
    let key = model::config(&model)
        .and_then(|config| model::provider(&config).map(|_| ()))
        .map_err(|_| {
            "Set ANTHROPIC_API_KEY or SYNAPSE_API_KEY. Not needed with --provider openai-compatible."
                .to_owned()
        });
    let docker = prereq::require_docker()
        .await
        .map_err(|_| prereq::DOCKER_HINT.to_owned());
    let browser = prereq::require_chromium().map_err(|_| prereq::CHROMIUM_HINT.to_owned());

    let mut ready = true;

    for (label, needed, result) in [
        ("Terms accepted", true, accepted),
        ("Model key", true, key),
        ("Docker running", true, docker),
        ("Browser (web apps only)", false, browser),
    ] {
        match result {
            Ok(()) => say!("ok       {label}"),
            Err(fix) => {
                ready &= !needed;
                say!(
                    "{}  {label}\n         {fix}",
                    if needed { "missing" } else { "skipped" }
                );
            }
        }
    }

    if ready {
        say!("\nReady. Start with `can scout <TARGET>`, which is free.");
        Ok(())
    } else {
        Err(CliError::failed(
            "Some of the setup is missing (see above).",
        ))
    }
}
