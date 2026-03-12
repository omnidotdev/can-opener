use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "can-opener")]
#[command(about = "Pop the lid on closed source")]
#[command(version)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a .can-opener.toml config for the current project
    Init,
    /// Scan and produce a readiness report with score
    Check {
        /// Show detailed findings
        #[arg(short, long)]
        verbose: bool,
    },
    /// Run the full open-sourcing pipeline
    Open {
        /// Preview all changes as a diff without applying
        #[arg(long)]
        dry_run: bool,
        /// Path to config file
        #[arg(short, long, default_value = ".can-opener.toml")]
        config: String,
        /// Write output to a separate directory instead of modifying in-place
        #[arg(short, long)]
        output: Option<String>,
    },
    /// Inject or replace license file and source headers
    License {
        /// SPDX license identifier
        #[arg(short, long)]
        spdx: Option<String>,
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Detect and strip secrets, redact configs
    Sanitize {
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Generate community health files
    Community {
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Rewrite git history to strip secrets and remap authors
    History {
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Scaffold a README from project metadata
    Readme {
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Add CI/CD workflow scaffolding
    Ci {
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
    /// Strip or stub files marked with proprietary markers
    Redact {
        /// Preview changes without applying
        #[arg(long)]
        dry_run: bool,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();

    match cli.command {
        Commands::Init => {
            println!("TODO: interactive config generation");
            ExitCode::SUCCESS
        }
        Commands::Check { .. } => {
            println!("TODO: readiness scan");
            ExitCode::SUCCESS
        }
        Commands::Open { .. } => {
            println!("TODO: full pipeline");
            ExitCode::SUCCESS
        }
        Commands::License { .. } => {
            println!("TODO: license injection");
            ExitCode::SUCCESS
        }
        Commands::Sanitize { .. } => {
            println!("TODO: secret sanitization");
            ExitCode::SUCCESS
        }
        Commands::Community { .. } => {
            println!("TODO: community file generation");
            ExitCode::SUCCESS
        }
        Commands::History { .. } => {
            println!("TODO: history rewriting");
            ExitCode::SUCCESS
        }
        Commands::Readme { .. } => {
            println!("TODO: README scaffolding");
            ExitCode::SUCCESS
        }
        Commands::Ci { .. } => {
            println!("TODO: CI/CD scaffolding");
            ExitCode::SUCCESS
        }
        Commands::Redact { .. } => {
            println!("TODO: code redaction");
            ExitCode::SUCCESS
        }
    }
}
