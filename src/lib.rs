//! Pop the lid on closed source: convert a closed-source project into a FOSS-ready repository

mod check;
mod ci;
mod cli;
mod community;
mod config;
mod git;
mod history;
mod init;
mod license;
mod open;
mod output;
mod project;
mod readme;
mod redact;
mod sanitize;
mod secrets;
mod workspace;

/// Run the CLI with the process arguments and return its exit code.
pub fn run() -> std::process::ExitCode {
    cli::run()
}
