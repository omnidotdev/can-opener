//! The `audit` command

use super::{Ctx, open_run, pipeline};
use crate::error::CliResult;

pub async fn run(ctx: &Ctx, run_id: Option<&str>) -> CliResult<()> {
    let mut run = open_run(&ctx.out, run_id)?;
    let outcome = pipeline::run_audit(ctx, &mut run).await?;

    println!("Audit passed. Report: {}", outcome.report_path.display());
    println!("Sign it with `can-opener sign-off {}`.", run.state.id);

    Ok(())
}
