//! The `sign-off` command

use can_opener_core::audit;

use super::{Ctx, open_run, pipeline};
use crate::cli::SignOffArgs;
use crate::error::{CliError, CliResult};
use crate::ui;

pub fn run(ctx: &Ctx, args: &SignOffArgs) -> CliResult<()> {
    let mut run = open_run(&ctx.out, args.run_id.as_deref())?;
    let name = match (&args.name, ctx.interactive) {
        (Some(name), _) => name.clone(),
        (None, true) => ui::ask("Type your name to sign off", false)?,
        (None, false) => {
            return Err(CliError::failed(
                "A name is needed to sign off. Pass --name <YOUR NAME>.",
            ));
        }
    };

    audit::sign_off(&mut run, &name)?;
    pipeline::print_summary(&run);

    Ok(())
}
