//! Can Opener command line

/// Print a line to stdout, ignoring write errors. `println!` panics when the
/// reader goes away (`can terms | head`), which would also cut a run short
macro_rules! say {
    ($($arg:tt)*) => {{
        use std::io::Write as _;

        let _ = writeln!(std::io::stdout(), $($arg)*);
    }};
}

mod cli;
mod commands;
mod error;
mod interrupt;
mod prereq;
mod ui;

use std::process::ExitCode;

use clap::Parser;

use crate::cli::Cli;
use crate::error::CliError;

fn main() -> ExitCode {
    let cli = Cli::parse();

    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("error: {error}");
            return ExitCode::from(1);
        }
    };

    match runtime.block_on(commands::dispatch(cli)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            report(&error);
            error.code()
        }
    }
}

fn report(error: &CliError) {
    match error {
        CliError::Failed(message) => eprintln!("error: {message}"),
        CliError::Paused(message) | CliError::AuditFailed(message) => eprintln!("{message}"),
        CliError::Interrupted(Some(run)) => {
            eprintln!("\nStopped. Resume with `can resume {run}`.");
        }
        CliError::Interrupted(None) => eprintln!("\nStopped."),
    }
}
