//! Command line definitions

use std::path::PathBuf;

use can_opener_core::model::ProviderKind;
use can_opener_core::run::{Stage, Toggle};
use clap::{Args, Parser, Subcommand, ValueEnum};

#[derive(Parser)]
#[command(name = "can")]
#[command(about = "Rebuild any tool as an independent open source reimplementation")]
#[command(version, arg_required_else_help = true)]
pub struct Cli {
    /// Folder that holds `.can-opener/` (default: the current directory)
    #[arg(long, global = true, default_value = ".")]
    pub out: PathBuf,

    #[command(subcommand)]
    pub command: Command,
}

#[derive(Subcommand)]
pub enum Command {
    /// Rebuild a tool (a source repo, a web app, or a folder of material about any software) as your own independent open source version
    Open(RebuildArgs),
    /// Continue the latest (or a given) run from its next stage
    Resume(ResumeArgs),
    /// Show the stages, stack, parity, audit result, and sign-off of a run
    Status(StatusArgs),
    /// Look up a target's license and open alternatives only
    Scout(ScoutArgs),
    /// Write the clean spec only (a rebuild that stops after filter)
    Spec(SpecArgs),
    /// Re-run the audit for a run
    ///
    /// The audit compares the rebuild with the study material of the run. A standalone audit
    /// of two arbitrary trees is not part of v1
    Audit(RunRef),
    /// Sign the provenance report of a run
    SignOff(SignOffArgs),
    /// Show the items the filter stage left for review and approve them
    Review(ReviewArgs),
    /// Check that everything a rebuild needs is set up
    Doctor,
    /// Print instructions for a coding agent, ready to save as a skill or agent file
    Guide,
    /// Show the terms of use, or accept them
    Terms {
        /// Show the terms and record that you accept them
        #[arg(long)]
        accept: bool,
    },
}

#[derive(Args)]
pub struct RunRef {
    /// Run id (default: the latest run)
    pub run_id: Option<String>,
}

#[derive(Args)]
pub struct StatusArgs {
    /// Run id (default: the latest run)
    pub run_id: Option<String>,
    /// Print the status as JSON
    #[arg(long)]
    pub json: bool,
}

#[derive(Args)]
pub struct ScoutArgs {
    /// Repository (URL or local path), web app URL, or a folder of material (screenshots, help
    /// pages, notes) about any software
    pub target: String,
    /// Name of the original software (required for a folder of material, optional for a web app);
    /// it is kept out of the rebuild
    #[arg(long)]
    pub original_name: Option<String>,
}

#[derive(Args)]
pub struct SignOffArgs {
    /// Run id (default: the latest run)
    pub run_id: Option<String>,
    /// Name to sign with (prompted when omitted)
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Args)]
pub struct ReviewArgs {
    /// Run id (default: the latest run)
    pub run_id: Option<String>,
    /// Your name, to approve without a prompt
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Args)]
pub struct ModelArgs {
    /// Model provider; credentials come from the environment (`SYNAPSE_API_KEY`,
    /// `ANTHROPIC_API_KEY`, or `OPENAI_API_KEY`). Default: synapse when
    /// `SYNAPSE_API_KEY` is set, otherwise anthropic
    #[arg(long, value_enum)]
    pub provider: Option<ProviderArg>,
    /// API base URL (default: the provider's own address; required for openai-compatible)
    #[arg(long)]
    pub base_url: Option<String>,
    /// Model id
    #[arg(long, default_value = "claude-opus-5-5")]
    pub model: String,
    /// Turn off server-side fallbacks
    #[arg(long)]
    pub no_fallbacks: bool,
}

#[derive(Args)]
pub struct SetupArgs {
    /// Repository (URL or local path), web app URL, or a folder of material (screenshots, help
    /// pages, notes) about any software
    pub target: String,
    /// Name of the original software (required for a folder of material, optional for a web app);
    /// it is kept out of the rebuild
    #[arg(long)]
    pub original_name: Option<String>,
    /// Name of the rebuild (required; it must differ from the original's names)
    #[arg(long)]
    pub name: String,
    /// SPDX license id of the rebuild (default: Apache-2.0, or a picker in a terminal)
    #[arg(long)]
    pub license: Option<String>,
    /// mirror, typescript, rust, python, go, or a description of your own
    #[arg(long)]
    pub stack: Option<String>,
    /// Behavior changes (default: all three, or a picker in a terminal); `none` turns them all off
    #[arg(long, value_enum, value_delimiter = ',')]
    pub toggle: Vec<ToggleArg>,
    /// A sample data export from the original, used to build an importer
    #[arg(long)]
    pub sample_export: Option<PathBuf>,
    #[command(flatten)]
    pub model: ModelArgs,
}

#[derive(Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct GateArgs {
    /// Accept the defaults instead of asking pickers; never skips terms, attestations, review, or sign-off
    #[arg(long)]
    pub yes: bool,
    /// Skip the human review of the clean spec (refused for open source, unknown-license, web, and folder targets)
    #[arg(long)]
    pub yes_review: bool,
    /// Confirm the standard attestation (the text is printed) without a prompt
    #[arg(long)]
    pub attest: bool,
    /// Confirm the open source target attestation without a prompt
    #[arg(long)]
    pub attest_open_source: bool,
}

#[derive(Args)]
pub struct FinishArgs {
    /// Stop after this stage
    #[arg(long, value_enum)]
    pub stop_after: Option<StopAfter>,
    /// Sign off the report with this name once the audit passes
    #[arg(long)]
    pub sign_off: Option<String>,
}

#[derive(Args)]
pub struct RebuildArgs {
    #[command(flatten)]
    pub setup: SetupArgs,
    #[command(flatten)]
    pub finish: FinishArgs,
    #[command(flatten)]
    pub gates: GateArgs,
}

#[derive(Args)]
pub struct SpecArgs {
    #[command(flatten)]
    pub setup: SetupArgs,
    #[command(flatten)]
    pub gates: GateArgs,
}

#[derive(Args)]
pub struct ResumeArgs {
    /// Run id (default: the latest run)
    pub run_id: Option<String>,
    #[command(flatten)]
    pub finish: FinishArgs,
    #[command(flatten)]
    pub gates: GateArgs,
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ProviderArg {
    Anthropic,
    Synapse,
    OpenaiCompatible,
}

impl From<ProviderArg> for ProviderKind {
    fn from(value: ProviderArg) -> Self {
        match value {
            ProviderArg::Anthropic => Self::Anthropic,
            ProviderArg::Synapse => Self::Synapse,
            ProviderArg::OpenaiCompatible => Self::OpenaiCompatible,
        }
    }
}

#[derive(Clone, Copy, ValueEnum)]
pub enum ToggleArg {
    NoTelemetry,
    Offline,
    SelfHost,
    /// No behavior changes at all
    None,
}

impl ToggleArg {
    /// The toggle this flag value turns on; `none` turns nothing on
    pub const fn toggle(self) -> Option<Toggle> {
        match self {
            Self::NoTelemetry => Some(Toggle::NoTelemetry),
            Self::Offline => Some(Toggle::Offline),
            Self::SelfHost => Some(Toggle::SelfHost),
            Self::None => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StopAfter {
    Scout,
    Study,
    Filter,
    Build,
    Verify,
}

impl From<StopAfter> for Stage {
    fn from(value: StopAfter) -> Self {
        match value {
            StopAfter::Scout => Self::Scout,
            StopAfter::Study => Self::Study,
            StopAfter::Filter => Self::Filter,
            StopAfter::Build => Self::Build,
            StopAfter::Verify => Self::Verify,
        }
    }
}
