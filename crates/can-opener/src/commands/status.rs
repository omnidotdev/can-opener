//! The `status` command

use can_opener_core::audit::report::Status;
use can_opener_core::run::Stage;
use can_opener_core::target::Target;

use super::usage::UsageLog;
use super::{Ctx, open_run, show};
use crate::error::CliResult;
use crate::ui;

pub fn run(ctx: &Ctx, run_id: Option<&str>) -> CliResult<()> {
    let run = open_run(&ctx.out, run_id)?;
    let state = &run.state;
    let target = match &state.target {
        Target::Web { url } => url.as_str(),
        Target::Repo { location } | Target::Folder { location, .. } => location.as_str(),
    };

    say!("Run:     {}", state.id);
    say!("Target:  {target}");
    say!(
        "Name:    {} ({})",
        state.options.new_name,
        state.options.license
    );
    say!("Stack:   {}", show::stack_line(&run));
    say!();

    for stage in Stage::ALL {
        let mark = if state.completed.contains(&stage) {
            "done"
        } else if run.next_stage() == Some(stage) {
            "next"
        } else {
            "-"
        };

        say!("  {:<8}{mark}", stage.name());
    }

    say!();

    if let Some(parity) = show::read_parity(&run) {
        say!("Parity:  {}", parity.headline.text);
    } else {
        say!("Parity:  not checked yet");
    }

    match show::read_audit(&run) {
        Some(report) if report.status == Status::Pass => say!("Audit:   passed"),
        Some(_) => say!("Audit:   failed (see audit/REPORT.md)"),
        None => say!("Audit:   not run yet"),
    }

    if let Some(sign_off) = &state.sign_off {
        say!("Signed:  {} on {}", sign_off.name, sign_off.signed_at);
    } else {
        say!("Signed:  no");
    }

    let total = UsageLog::load(&run).total();

    if total.input_tokens + total.output_tokens + total.cache_read_input_tokens > 0 {
        say!(
            "Usage:   {}",
            ui::describe_usage(&state.options.model.model, &total)
        );
    }

    match run.next_stage() {
        Some(_) => say!("\nContinue with `can resume {}`.", state.id),
        None if state.sign_off.is_none() => {
            say!("\nSign off with `can sign-off {}`.", state.id);
        }
        None => {}
    }

    Ok(())
}
