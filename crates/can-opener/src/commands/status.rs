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

    println!("Run:     {}", state.id);
    println!("Target:  {target}");
    println!(
        "Name:    {} ({})",
        state.options.new_name, state.options.license
    );
    println!("Stack:   {}", show::stack_line(&run));
    println!();

    for stage in Stage::ALL {
        let mark = if state.completed.contains(&stage) {
            "done"
        } else if run.next_stage() == Some(stage) {
            "next"
        } else {
            "-"
        };

        println!("  {:<8}{mark}", stage.name());
    }

    println!();

    match show::read_parity(&run) {
        Some(parity) => println!("Parity:  {}", parity.headline.text),
        None => println!("Parity:  not checked yet"),
    }

    match show::read_audit(&run) {
        Some(report) if report.status == Status::Pass => println!("Audit:   passed"),
        Some(_) => println!("Audit:   failed (see audit/REPORT.md)"),
        None => println!("Audit:   not run yet"),
    }

    match &state.sign_off {
        Some(sign_off) => println!("Signed:  {} on {}", sign_off.name, sign_off.signed_at),
        None => println!("Signed:  no"),
    }

    let total = UsageLog::load(&run).total();

    if total.input_tokens + total.output_tokens + total.cache_read_input_tokens > 0 {
        println!(
            "Usage:   {}",
            ui::describe_usage(&state.options.model.model, &total)
        );
    }

    match run.next_stage() {
        Some(_) => println!("\nContinue with `can resume {}`.", state.id),
        None if state.sign_off.is_none() => {
            println!("\nSign off with `can sign-off {}`.", state.id);
        }
        None => {}
    }

    Ok(())
}
