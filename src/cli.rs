//! Command-line interface

use std::{io::IsTerminal, path::PathBuf, process::ExitCode};

use anyhow::{Context, Result};
use clap::{Parser, Subcommand};
use console::style;

use crate::{
    check, ci, community,
    config::{self, Config},
    history, init, license,
    open::{self, Step},
    output::{self, Level, Out},
    project::{self, Project},
    readme, redact,
    sanitize::{self, Sanitizer},
    workspace::{StepReport, Workspace},
};

#[derive(Debug, Parser)]
#[command(name = "can-opener", about = "Pop the lid on closed source", version)]
#[command(
    long_about = "Pop the lid on closed source.\n\nConvert a closed-source project into a FOSS-ready repository: scan for secrets, redact proprietary code, add a license and community files, scaffold CI, and scrub git history.\n\nStart with `can-opener check`, then preview the full pipeline with `can-opener open --dry-run`."
)]
struct Cli {
    /// Project directory
    #[arg(short = 'C', long = "dir", global = true, default_value = ".")]
    dir: PathBuf,

    /// Config file, relative to the project directory [default: .can-opener.toml]
    #[arg(short, long, global = true)]
    config: Option<PathBuf>,

    /// Preview changes as a diff without writing anything
    #[arg(long, global = true)]
    dry_run: bool,

    /// Only print warnings and errors
    #[arg(short, long, global = true)]
    quiet: bool,

    /// Disable colored output
    #[arg(long, global = true)]
    no_color: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Create a .can-opener.toml for this project
    Init {
        /// Accept detected defaults without prompting
        #[arg(short, long)]
        yes: bool,
        /// Overwrite an existing config
        #[arg(long)]
        force: bool,
    },
    /// Scan the project and score how ready it is to publish
    Check {
        /// Show every finding
        #[arg(short, long)]
        verbose: bool,
        /// Print the report as JSON
        #[arg(long)]
        json: bool,
        /// Exit non-zero below this score [default: from config, 80]
        #[arg(long)]
        min_score: Option<u8>,
        /// Skip scanning past commits
        #[arg(long)]
        no_history: bool,
    },
    /// Run the full pipeline: redact, sanitize, license, community, readme, ci, history
    Open {
        /// Work on a copy in this directory instead of in place
        #[arg(short, long)]
        output: Option<PathBuf>,
        /// Skip the history rewrite confirmation
        #[arg(short, long)]
        yes: bool,
        /// Steps to skip
        #[arg(long, value_enum, value_delimiter = ',')]
        skip: Vec<Step>,
        /// Replace existing license, community, README, and CI files
        #[arg(long)]
        force: bool,
    },
    /// Add or replace the license file and SPDX source headers
    License {
        /// SPDX license identifier (overrides config)
        #[arg(short, long)]
        spdx: Option<String>,
        /// Rewrite the license file even when it already matches
        #[arg(long)]
        force: bool,
    },
    /// Redact secrets, replace env files with examples, and scrub internal domains
    Sanitize,
    /// Add contributing, conduct, and security guides plus issue and PR templates
    Community {
        /// Replace existing files
        #[arg(long)]
        force: bool,
    },
    /// Rewrite git history to scrub secrets, remap authors, and drop paths
    History {
        /// Skip the confirmation prompt
        #[arg(short, long)]
        yes: bool,
    },
    /// Scaffold a README from project metadata
    Readme {
        /// Replace an existing README
        #[arg(long)]
        force: bool,
    },
    /// Add GitHub Actions workflows for the detected stack
    Ci {
        /// Replace existing workflows
        #[arg(long)]
        force: bool,
    },
    /// Remove code marked with proprietary markers and excluded directories
    Redact,
}

struct Ctx {
    root: PathBuf,
    config: Config,
    config_path: Option<PathBuf>,
    dry_run: bool,
    color: bool,
    out: Out,
}

/// Parse arguments, run the command, and map errors to exit codes.
pub fn run() -> ExitCode {
    let cli = Cli::parse();
    if cli.no_color || std::env::var_os("NO_COLOR").is_some() {
        console::set_colors_enabled(false);
        console::set_colors_enabled_stderr(false);
    }
    match execute(cli) {
        Ok(code) => ExitCode::from(code),
        Err(err) => {
            eprintln!("{} {err:#}", style("error:").red().bold());
            ExitCode::FAILURE
        }
    }
}

fn execute(cli: Cli) -> Result<u8> {
    let root = cli
        .dir
        .canonicalize()
        .with_context(|| format!("project directory not found: {}", cli.dir.display()))?;

    if let Commands::Init { yes, force } = cli.command {
        let msg = init::run(&root, yes, force)?;
        if !cli.quiet {
            println!("{msg}");
            println!("Next: can-opener check");
        }
        return Ok(0);
    }

    let loaded = config::load(&root, cli.config.as_deref())?;
    let ctx = Ctx {
        root,
        config: loaded.config,
        config_path: loaded.path.or_else(|| cli.config.clone()),
        dry_run: cli.dry_run,
        color: !cli.no_color && std::io::stdout().is_terminal(),
        out: Out {
            level: if cli.quiet {
                Level::Quiet
            } else {
                Level::Normal
            },
        },
    };

    match cli.command {
        Commands::Init { .. } => unreachable!("handled above"),
        Commands::Check {
            verbose,
            json,
            min_score,
            no_history,
        } => run_check(&ctx, verbose, json, min_score, no_history),
        Commands::Open {
            output,
            yes,
            skip,
            force,
        } => open::run(
            &ctx.root,
            &ctx.config,
            ctx.config_path.as_deref(),
            &open::Options {
                output,
                dry_run: ctx.dry_run,
                yes,
                skip,
                force,
                color: ctx.color,
            },
            ctx.out,
        ),
        Commands::License { spdx, force } => file_step(&ctx, "license", |ws, project| {
            license::run(ws, &ctx.config, project, &license::Options { spdx, force })
        }),
        Commands::Sanitize => file_step(&ctx, "sanitize", |ws, _| {
            let sanitizer = Sanitizer::new(&ctx.config.sanitize)?;
            sanitize::run(ws, &ctx.config, ctx.config_path.as_deref(), &sanitizer)
        }),
        Commands::Community { force } => file_step(&ctx, "community", |ws, project| {
            Ok(community::run(ws, &ctx.config, project, force))
        }),
        Commands::Readme { force } => file_step(&ctx, "readme", |ws, project| {
            Ok(readme::run(ws, &ctx.config, project, force))
        }),
        Commands::Ci { force } => file_step(&ctx, "ci", |ws, project| {
            ci::run(ws, &ctx.config, project, force)
        }),
        Commands::Redact => file_step(&ctx, "redact", |ws, _| {
            redact::run(ws, &ctx.config, ctx.config_path.as_deref())
        }),
        Commands::History { yes } => {
            ctx.out.step(if ctx.dry_run {
                "history (preview)"
            } else {
                "history"
            });
            let sanitizer = Sanitizer::new(&ctx.config.sanitize)?;
            let report = history::run(
                &ctx.root,
                &ctx.config,
                ctx.config_path.as_deref(),
                &sanitizer,
                &history::Options {
                    dry_run: ctx.dry_run,
                    yes,
                    extra_drops: Vec::new(),
                },
            )?;
            ctx.out.report(&report);
            Ok(0)
        }
    }
}

/// Run one working-tree step, then show or apply its changes
fn file_step(
    ctx: &Ctx,
    name: &str,
    step: impl FnOnce(&mut Workspace, &Project) -> Result<StepReport>,
) -> Result<u8> {
    let mut ws = Workspace::open(&ctx.root)?;
    let project = project::detect(&ws, &ctx.config);
    ctx.out.step(name);
    let report = step(&mut ws, &project)?;
    ctx.out.report(&report);
    finish(ctx, &ws)
}

fn finish(ctx: &Ctx, ws: &Workspace) -> Result<u8> {
    let changes = ws.changes();
    if changes.is_empty() {
        ctx.out.info("\nNothing to change");
        return Ok(0);
    }
    if ctx.dry_run {
        println!();
        let scanner = crate::secrets::Scanner::new(&ctx.config.sanitize.patterns)?;
        print!("{}", output::diff(&changes, ctx.color, &scanner));
        ctx.out.info(&format!(
            "\n{} (dry run, nothing written)",
            output::summary(&changes)
        ));
    } else {
        ws.apply()?;
        ctx.out.info(&format!("\n{}", output::summary(&changes)));
    }
    Ok(0)
}

fn run_check(
    ctx: &Ctx,
    verbose: bool,
    json: bool,
    min_score: Option<u8>,
    no_history: bool,
) -> Result<u8> {
    let ws = Workspace::open(&ctx.root)?;
    let project = project::detect(&ws, &ctx.config);
    let report = check::run(
        &ws,
        &ctx.config,
        ctx.config_path.as_deref(),
        &project.name,
        &check::Options {
            no_history,
            min_score,
        },
    )?;
    if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else if ctx.out.level != Level::Quiet {
        output::check_report(&report, verbose);
    } else if !report.passed {
        eprintln!(
            "readiness score {}/100 is below the minimum of {}",
            report.score, report.min_score
        );
    }
    Ok(u8::from(!report.passed))
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn cli_is_well_formed() {
        Cli::command().debug_assert();
    }
}
