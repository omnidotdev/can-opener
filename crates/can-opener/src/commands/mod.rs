//! Command implementations

mod audit;
mod doctor;
mod model;
mod pipeline;
mod rebuild;
mod review;
mod scout;
mod show;
mod signoff;
mod status;
mod terms;
mod usage;

use std::path::{Path, PathBuf};

use can_opener_core::run::Run;

use crate::cli::{Cli, Command};
use crate::error::{CliError, CliResult};

/// What every command knows about where and how it runs
pub struct Ctx {
    /// Folder that holds `.can-opener/`
    pub out: PathBuf,
    /// Whether prompts can be shown
    pub interactive: bool,
}

pub async fn dispatch(cli: Cli) -> CliResult<()> {
    crate::interrupt::install();

    let out = std::path::absolute(&cli.out).unwrap_or(cli.out);
    let ctx = Ctx {
        out,
        interactive: crate::ui::is_interactive(),
    };

    // These run nothing on a target, so they work before the terms are accepted
    match cli.command {
        Command::Terms { accept } => return terms::run(&ctx, accept),
        Command::Doctor => return doctor::run().await,
        Command::Guide => {
            say!("{}", include_str!("../guide.md").trim_end());

            return Ok(());
        }
        _ => {}
    }

    terms::ensure_accepted(&ctx)?;

    match cli.command {
        Command::Open(args) => rebuild::rebuild(&ctx, args).await,
        Command::Spec(args) => rebuild::spec(&ctx, args).await,
        Command::Resume(args) => rebuild::resume(&ctx, args).await,
        Command::Status(args) => status::run(&ctx, args.run_id.as_deref(), args.json),
        Command::Scout(args) => scout::run(&args.target, args.original_name.as_deref()).await,
        Command::Audit(args) => audit::run(&ctx, args.run_id.as_deref()).await,
        Command::SignOff(args) => signoff::run(&ctx, &args),
        Command::Review(args) => review::run(&ctx, &args),
        Command::Terms { .. } | Command::Doctor | Command::Guide => Ok(()),
    }
}

/// Open the run with `id`, or the latest one under the output folder
pub fn open_run(out: &Path, id: Option<&str>) -> CliResult<Run> {
    match id {
        Some(id) => Run::open(out, id).map_err(|_| {
            CliError::failed(format!(
                "No run named {id} under {}. Use --out to point at the folder that holds .can-opener/.",
                out.display()
            ))
        }),
        None => Run::latest(out)?.ok_or_else(|| {
            CliError::failed(format!(
                "No runs found under {}. Start one with `can open`.",
                out.display()
            ))
        }),
    }
}
