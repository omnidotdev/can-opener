//! The `review` command

use can_opener_core::run::Stage;
use can_opener_core::stages::{build, filter};

use super::{Ctx, open_run, show};
use crate::cli::ReviewArgs;
use crate::error::{CliError, CliResult};
use crate::ui;

pub fn run(ctx: &Ctx, args: &ReviewArgs) -> CliResult<()> {
    let run = open_run(&ctx.out, args.run_id.as_deref())?;
    let id = run.state.id.clone();

    if !run.state.completed.contains(&Stage::Filter) {
        return Err(CliError::failed(
            "The filter stage has not finished, so there is nothing to review yet.",
        ));
    }

    if !filter::needs_review(&run)? {
        println!("Nothing to review for run {id}.");
        return Ok(());
    }

    if build::is_review_approved(&run)? {
        println!("The review for run {id} is already approved.");
        return Ok(());
    }

    println!("{}", show::read_review(&run).unwrap_or_default());

    let name = match (&args.name, ctx.interactive) {
        (Some(name), _) => name.clone(),
        (None, true) => ui::ask("Type your name to approve this review", false)?,
        (None, false) => {
            return Err(CliError::paused(format!(
                "Review needed. Read the items above, then run `can-opener review {id} --name <YOUR NAME>` in a terminal or with a name to approve."
            )));
        }
    };

    build::approve_review(&run, &name)?;
    println!(
        "Review approved by {}. Continue with `can-opener resume {id}`.",
        name.trim()
    );

    Ok(())
}
