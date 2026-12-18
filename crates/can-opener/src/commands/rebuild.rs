//! The `rebuild`, `spec`, and `resume` commands

use can_opener_core::audit::leak::{self, ForbiddenNames};
use can_opener_core::license;
use can_opener_core::run::{Run, RunOptions, RunState, Stage, Toggle};
use can_opener_core::stages::stacks::StackChoice;
use can_opener_core::target::Target;
use can_opener_core::terms;

use super::pipeline::{self, Gates};
use super::{Ctx, model, open_run};
use crate::cli::{RebuildArgs, ResumeArgs, SetupArgs, SpecArgs};
use crate::error::{CliError, CliResult};
use crate::ui;

/// Longest new name accepted, in characters
const MAX_NAME: usize = 100;

pub async fn rebuild(ctx: &Ctx, args: RebuildArgs) -> CliResult<()> {
    let stack_given = args.setup.stack.is_some();
    let mut run = create_run(ctx, &args.setup, args.gates.yes)?;
    let gates = Gates::new(
        &args.gates,
        args.finish.sign_off,
        args.finish.stop_after.map(Stage::from),
        stack_given,
    );

    pipeline::drive(ctx, &mut run, &gates).await
}

pub async fn spec(ctx: &Ctx, args: SpecArgs) -> CliResult<()> {
    let stack_given = args.setup.stack.is_some();
    let mut run = create_run(ctx, &args.setup, args.gates.yes)?;
    let gates = Gates::new(&args.gates, None, Some(Stage::Filter), stack_given);

    pipeline::drive(ctx, &mut run, &gates).await
}

pub async fn resume(ctx: &Ctx, args: ResumeArgs) -> CliResult<()> {
    let mut run = open_run(&ctx.out, args.run_id.as_deref())?;
    let gates = Gates::new(
        &args.gates,
        args.finish.sign_off,
        args.finish.stop_after.map(Stage::from),
        false,
    );

    println!("Resuming run {}.", run.state.id);
    pipeline::drive(ctx, &mut run, &gates).await
}

/// Check the choices, then create the run folder
fn create_run(ctx: &Ctx, setup: &SetupArgs, yes: bool) -> CliResult<Run> {
    let target = Target::parse(&setup.target)?;
    let name = clean_name(&setup.name)?;
    let acceptance = terms::require()?;
    let ask = ctx.interactive && !yes;

    let mut options = RunOptions {
        new_name: name.clone(),
        license: choose_license(setup.license.as_deref(), ask)?,
        stack: setup
            .stack
            .as_deref()
            .map_or(StackChoice::Mirror, StackChoice::parse),
        toggles: choose_toggles(setup, ask)?,
        sample_export: setup.sample_export.clone(),
        model: model::config(&setup.model)?,
        extra_forbidden_names: Vec::new(),
        canaries: Vec::new(),
        allowed_names: Vec::new(),
        allow_partial_leak_corpus: false,
        max_build_tokens: None,
    };

    if let Some(sample) = &setup.sample_export {
        if !sample.is_file() {
            return Err(CliError::failed(format!(
                "The sample export {} was not found.",
                sample.display()
            )));
        }

        options.sample_export = Some(std::path::absolute(sample)?);
    }

    // Reject a clashing name before any credentials, network, or folders are involved
    let scratch = tempfile::tempdir()?;
    let probe = Run {
        root: scratch.path().to_path_buf(),
        state: RunState::new(target.clone(), options.clone(), Vec::new(), &acceptance),
    };

    check_name(&probe, &name)?;
    model::provider(&options.model)?;

    let run = Run::create_new(
        &ctx.out,
        RunState::new(target, options, Vec::new(), &acceptance),
    )?;

    println!("Run {} in {}", run.state.id, run.root.display());

    Ok(run)
}

fn clean_name(raw: &str) -> CliResult<String> {
    let name = raw.trim();

    if name.is_empty() || name.chars().count() > MAX_NAME || name.chars().any(char::is_control) {
        return Err(CliError::failed(
            "The name must be 1 to 100 characters, with no control characters.",
        ));
    }

    Ok(name.to_owned())
}

fn choose_license(flag: Option<&str>, ask: bool) -> CliResult<String> {
    if let Some(value) = flag {
        return license::normalize(value).map(str::to_owned).ok_or_else(|| {
            CliError::failed(format!(
                "Unsupported license {value}. Supported: {}.",
                license::SUPPORTED.join(", ")
            ))
        });
    }

    if !ask {
        return Ok("Apache-2.0".to_owned());
    }

    let items: Vec<String> = license::SUPPORTED
        .iter()
        .map(|id| (*id).to_owned())
        .collect();
    let default = license::SUPPORTED
        .iter()
        .position(|id| *id == "Apache-2.0")
        .unwrap_or(0);
    let chosen = ui::select("License for the rebuild", &items, default)?;

    Ok(items[chosen].clone())
}

fn choose_toggles(setup: &SetupArgs, ask: bool) -> CliResult<Vec<Toggle>> {
    if !setup.toggle.is_empty() {
        let mut toggles: Vec<Toggle> = setup.toggle.iter().map(|toggle| (*toggle).into()).collect();

        toggles.dedup();

        return Ok(toggles);
    }

    if !ask {
        return Ok(Vec::new());
    }

    let all = [
        (Toggle::NoTelemetry, "No telemetry or analytics"),
        (Toggle::Offline, "Work without network access"),
        (
            Toggle::SelfHost,
            "Make every hosted dependency self-hostable",
        ),
    ];
    let items: Vec<(String, bool)> = all
        .iter()
        .map(|(_, label)| ((*label).to_owned(), true))
        .collect();
    let chosen = ui::multi_select("Behavior changes (space to toggle)", &items)?;

    Ok(chosen.into_iter().map(|index| all[index].0).collect())
}

/// Fail when `name` is, or contains, a name the original is known by
pub fn check_name(run: &Run, name: &str) -> CliResult<()> {
    let forbidden = leak::forbidden_names(run)?;

    clash(name, &forbidden).map_or(Ok(()), |found| {
        Err(CliError::failed(format!(
            "The name {name} is too close to the original's name ({found}). Choose a different name."
        )))
    })
}

/// The forbidden name `name` equals in any separator form, or (for names that are not single
/// generic words) contains as whole words
fn clash(name: &str, forbidden: &ForbiddenNames) -> Option<String> {
    let words = leak::name_tokens(name);
    let joined = words.concat();

    for flagged in &forbidden.flag {
        if leak::name_tokens(flagged).concat() == joined {
            return Some(flagged.clone());
        }
    }

    for hard in &forbidden.hard {
        let hard_words = leak::name_tokens(hard);

        if hard_words.is_empty() {
            continue;
        }

        if hard_words.concat() == joined
            || words
                .windows(hard_words.len())
                .any(|window| window == hard_words.as_slice())
        {
            return Some(hard.clone());
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use can_opener_core::audit::leak::ForbiddenNames;

    use super::clash;

    fn names(hard: &[&str], flag: &[&str]) -> ForbiddenNames {
        ForbiddenNames {
            hard: hard.iter().map(|name| (*name).to_owned()).collect(),
            flag: flag.iter().map(|name| (*name).to_owned()).collect(),
        }
    }

    #[test]
    fn separator_variants_clash() {
        let forbidden = names(&["Acme Flow"], &[]);

        for name in ["acme-flow", "AcmeFlow", "acme_flow", "ACME FLOW"] {
            assert!(clash(name, &forbidden).is_some(), "{name}");
        }
    }

    #[test]
    fn names_containing_the_original_as_words_clash() {
        let forbidden = names(&["acmeflow"], &[]);

        assert!(clash("acmeflow-lite", &forbidden).is_some());
        assert!(clash("sunflow", &forbidden).is_none());
    }

    #[test]
    fn flagged_generic_names_clash_only_when_equal() {
        let forbidden = names(&[], &["notes"]);

        assert!(clash("Notes", &forbidden).is_some());
        assert!(clash("notes-pro", &forbidden).is_none());
    }
}
