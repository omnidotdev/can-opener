//! The `scout` command

use can_opener_core::run::{Run, RunOptions, RunState};
use can_opener_core::stages::scout::{self, ScoutConfig};
use can_opener_core::stages::stacks::StackChoice;
use can_opener_core::target::Target;
use can_opener_core::terms;

use super::{model, show};
use crate::error::CliResult;
use crate::ui::Spinner;

/// Scout settings, with the dataset address overridable for mirrors and offline use
pub fn config() -> ScoutConfig {
    let mut config = ScoutConfig::default();

    if let Some(url) = std::env::var("CAN_OPENER_ALTERNATIVES_URL")
        .ok()
        .filter(|url| !url.is_empty())
    {
        config.alternatives_url = url;
    }

    config
}

/// Look up license and alternatives in a scratch run that is deleted afterwards
pub async fn run(target: &str, original_name: Option<&str>) -> CliResult<()> {
    let target = match Target::parse(target)? {
        // Accepted so the same arguments work for `open` and `scout`; nothing is rebuilt here
        web @ Target::Web { .. } => web,
        other => other.with_original_name(original_name)?,
    };
    let acceptance = terms::require()?;
    let options = RunOptions {
        new_name: "scout-only".to_owned(),
        license: "Apache-2.0".to_owned(),
        stack: StackChoice::Mirror,
        toggles: Vec::new(),
        sample_export: None,
        model: model::config(&crate::cli::ModelArgs {
            provider: None,
            base_url: None,
            model: "claude-opus-5-5".to_owned(),
            no_fallbacks: false,
        })?,
        extra_forbidden_names: Vec::new(),
        canaries: Vec::new(),
        allowed_names: Vec::new(),
        allow_partial_leak_corpus: false,
        max_original_requests: None,
        max_build_tokens: None,
    };
    let scratch = tempfile::tempdir()?;
    let run = Run::create_new(
        scratch.path(),
        RunState::new(target, options, Vec::new(), &acceptance),
    )?;

    let spinner = Spinner::start("scout");
    let report = scout::run(&run, &config()).await;

    spinner.finish(if report.is_ok() { "done" } else { "failed" });
    show::print_scout(&report?);

    Ok(())
}
