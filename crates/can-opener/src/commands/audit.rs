//! The `audit` command

use super::{Ctx, open_run, pipeline};
use crate::error::CliResult;

pub async fn run(ctx: &Ctx, run_id: Option<&str>) -> CliResult<()> {
    let mut run = open_run(&ctx.out, run_id)?;
    let outcome = pipeline::run_audit(ctx, &mut run).await?;

    say!("Audit passed. Report: {}", outcome.report_path.display());
    say!("Sign it with `can sign-off {}`.", run.state.id);

    Ok(())
}
