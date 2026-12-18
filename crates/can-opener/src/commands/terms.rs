//! The `terms` command and the terms gate

use can_opener_core::Error as CoreError;
use can_opener_core::terms::{self, TERMS_TEXT, TERMS_VERSION};

use super::Ctx;
use crate::error::{CliError, CliResult};
use crate::ui;

/// Show the terms, or show and accept them
pub fn run(_ctx: &Ctx, accept: bool) -> CliResult<()> {
    println!("{TERMS_TEXT}");

    if accept {
        let acceptance = terms::accept()?;

        println!("\nTerms version {} accepted.", acceptance.version);
        return Ok(());
    }

    match terms::accepted()? {
        Some(acceptance) if acceptance.version == TERMS_VERSION => {
            println!("\nYou accepted these terms on {}.", acceptance.accepted_at);
        }
        _ => println!("\nNot accepted yet. Run `can-opener terms --accept` to accept."),
    }

    Ok(())
}

/// Require accepted terms; in a terminal, show them and ask. `--yes` never skips this
pub fn ensure_accepted(ctx: &Ctx) -> CliResult<()> {
    match terms::require() {
        Ok(_) => Ok(()),
        Err(CoreError::TermsNotAccepted) if ctx.interactive => {
            println!("{TERMS_TEXT}\n");

            if ui::confirm_word("Do you accept these terms?", "accept")? {
                terms::accept()?;
                Ok(())
            } else {
                Err(CliError::failed(
                    "The terms were not accepted, so nothing was run.",
                ))
            }
        }
        Err(CoreError::TermsNotAccepted) => Err(CliError::failed(
            "The terms of use have not been accepted. Run `can-opener terms --accept` to read and accept them.",
        )),
        Err(error) => Err(error.into()),
    }
}
