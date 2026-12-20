//! Runs the stages of a run in order, with the human gates between them

use std::future::Future;

use can_opener_core::Error as CoreError;
use can_opener_core::audit;
use can_opener_core::license::LicenseKind;
use can_opener_core::model::Provider;
use can_opener_core::run::{Run, Stage};
use can_opener_core::stages::audit::{self as audit_stage, AuditOutcome};
use can_opener_core::stages::build::{self, DockerSandboxFactory};
use can_opener_core::stages::scout::{self, ScoutReport};
use can_opener_core::stages::stacks::{PROFILES, StackChoice};
use can_opener_core::stages::{filter, study, verify};
use can_opener_core::target::Target;
use can_opener_core::terms::{Attestation, AttestationKind, REPORT_DISCLAIMER};

use super::usage::{Metered, UsageLog, since};
use super::{Ctx, model, rebuild, scout as scout_cmd, show};
use crate::cli::GateArgs;
use crate::error::{CliError, CliResult};
use crate::ui::{self, Spinner};

/// What the user allowed for this invocation
#[allow(clippy::struct_excessive_bools)]
pub struct Gates {
    yes: bool,
    yes_review: bool,
    attest: bool,
    attest_open_source: bool,
    sign_off: Option<String>,
    stop_after: Option<Stage>,
    stack_given: bool,
}

impl Gates {
    pub const fn new(
        args: &GateArgs,
        sign_off: Option<String>,
        stop_after: Option<Stage>,
        stack_given: bool,
    ) -> Self {
        Self {
            yes: args.yes,
            yes_review: args.yes_review,
            attest: args.attest,
            attest_open_source: args.attest_open_source,
            sign_off,
            stop_after,
            stack_given,
        }
    }

    fn stops_after(&self, stage: Stage) -> bool {
        self.stop_after == Some(stage)
    }
}

/// Run every stage that is not done yet, up to the stop point
#[allow(clippy::too_many_lines)]
pub async fn drive(ctx: &Ctx, run: &mut Run, gates: &Gates) -> CliResult<()> {
    let id = run.state.id.clone();

    crate::interrupt::set_run(&id);

    let mut usage = UsageLog::load(run);
    let needs_model = !gates.stops_after(Stage::Scout)
        && run.next_stage().is_some_and(|stage| stage <= Stage::Verify);
    let metered = if needs_model {
        Some(Metered::new(model::provider(&run.state.options.model)?))
    } else {
        None
    };

    // Before any model call, so a missing tool does not cost a stage of tokens
    check_prereqs(run, gates).await?;

    let mut scout_shown = false;

    if !run.state.completed.contains(&Stage::Scout) {
        timed("scout", scout::run(run, &scout_cmd::config())).await?;
        run.mark_done(Stage::Scout)?;
        rebuild::check_name(run, &run.state.options.new_name.clone())?;

        if let Some(report) = show::read_scout(run) {
            show::print_scout(&report);
            scout_shown = true;
        }
    }

    if gates.stops_after(Stage::Scout) {
        stopped(run, Stage::Scout);
        return Ok(());
    }

    // Scout is done here, so a missing or unreadable report must stop the run: reading it as
    // "not open source" would skip the open source attestation
    let scout_report = show::read_scout(run).ok_or_else(|| {
        CliError::failed(format!(
            "The scout report of run {id} is missing or unreadable, so the license of the target is unknown. Start again with `can open`, or re-run scout for this target."
        ))
    })?;

    // Refuse --yes-review right after Scout, before Study and Filter spend tokens
    if gates.yes_review && !build::is_review_approved(run)? {
        check_yes_review(run, gates)?;
    }

    // Always checked, whichever stages are done, so a run resumed with empty attestations asks again
    attest(ctx, run, gates, &scout_report, scout_shown)?;

    let provider = metered.as_ref().map(|metered| metered as &dyn Provider);
    let meter = || metered.as_ref().map(Metered::total).unwrap_or_default();

    if !run.state.completed.contains(&Stage::Study) {
        let before = meter();
        let result = match &run.state.target {
            Target::Repo { .. } => timed("study", study::run_repo(run, need(provider)?)).await,
            Target::Web { .. } => timed("study", study::run_web(run, need(provider)?)).await,
        };
        let outcome = settle(
            run,
            &mut usage,
            Stage::Study,
            &since(&meter(), &before),
            result,
        )?;

        println!("  {} features found", outcome.features);

        for warning in &outcome.warnings {
            println!("  note: {warning}");
        }

        record(run, &mut usage, Stage::Study, &outcome.usage);
    }

    if gates.stops_after(Stage::Study) {
        stopped(run, Stage::Study);
        return Ok(());
    }

    if !run.state.completed.contains(&Stage::Filter) {
        pick_stack(ctx, run, gates)?;

        let before = meter();
        let result = timed("filter", filter::run(run, need(provider)?)).await;
        let outcome = settle(
            run,
            &mut usage,
            Stage::Filter,
            &since(&meter(), &before),
            result,
        )?;

        println!("  {} features in the clean spec", outcome.features);
        record(run, &mut usage, Stage::Filter, &outcome.usage);
    }

    if gates.stops_after(Stage::Filter) {
        if filter::needs_review(run)? && !build::is_review_approved(run)? {
            println!(
                "  The spec has items for review. Run `can review {id}`, then `can resume {id}`."
            );
        }

        stopped(run, Stage::Filter);
        return Ok(());
    }

    review_gate(ctx, run, gates)?;

    if !run.state.completed.contains(&Stage::Build) {
        crate::prereq::require_docker().await?;

        let before = meter();
        let result = timed(
            "build",
            build::run(run, need(provider)?, &DockerSandboxFactory),
        )
        .await;
        let outcome = settle(
            run,
            &mut usage,
            Stage::Build,
            &since(&meter(), &before),
            result,
        )?;
        let tests = if outcome.tests_passed { "pass" } else { "fail" };

        println!("  {} files, tests {tests}", outcome.files);
        record(run, &mut usage, Stage::Build, &outcome.usage);
    }

    if gates.stops_after(Stage::Build) {
        stopped(run, Stage::Build);
        return Ok(());
    }

    if !run.state.completed.contains(&Stage::Verify) {
        crate::prereq::require_docker().await?;

        let before = meter();
        let result = timed(
            "verify",
            verify::run(run, need(provider)?, &DockerSandboxFactory),
        )
        .await;
        let outcome = settle(
            run,
            &mut usage,
            Stage::Verify,
            &since(&meter(), &before),
            result,
        )?;

        println!("  {}", outcome.headline.text);
        record(run, &mut usage, Stage::Verify, &outcome.usage);
    }

    if gates.stops_after(Stage::Verify) {
        stopped(run, Stage::Verify);
        return Ok(());
    }

    if !run.state.completed.contains(&Stage::Audit) {
        run_audit(ctx, run).await?;
    }

    sign_off(ctx, run, gates)?;
    print_usage(run, &usage);
    print_summary(run);

    Ok(())
}

fn need(provider: Option<&dyn Provider>) -> CliResult<&dyn Provider> {
    provider.ok_or_else(|| CliError::failed("No model provider is available for this stage."))
}

fn record(run: &Run, usage: &mut UsageLog, stage: Stage, used: &can_opener_core::model::Usage) {
    println!(
        "  {}",
        ui::describe_usage(&run.state.options.model.model, used)
    );
    usage.add(stage, used);
}

/// Pass a stage result through; when the stage failed, record the tokens it used first
///
/// `used` is what the model provider counted during the stage, since a failed stage returns no
/// outcome of its own
fn settle<T>(
    run: &Run,
    usage: &mut UsageLog,
    stage: Stage,
    used: &can_opener_core::model::Usage,
    result: CliResult<T>,
) -> CliResult<T> {
    if result.is_err() && *used != can_opener_core::model::Usage::default() {
        usage.add(stage, used);
        println!(
            "  {} (stage failed)",
            ui::describe_usage(&run.state.options.model.model, used)
        );
        print_usage(run, usage);
    }

    result
}

/// Check the tools the remaining stages need, before any model call
async fn check_prereqs(run: &Run, gates: &Gates) -> CliResult<()> {
    let remaining = |stage: Stage| {
        !run.state.completed.contains(&stage) && gates.stop_after.is_none_or(|stop| stage <= stop)
    };

    if remaining(Stage::Study) && matches!(run.state.target, Target::Web { .. }) {
        crate::prereq::require_chromium()?;
    }

    if remaining(Stage::Build) || remaining(Stage::Verify) {
        crate::prereq::require_docker().await?;
    }

    Ok(())
}

fn stopped(run: &Run, stage: Stage) {
    println!(
        "Stopped after {}. Continue with `can resume {}`.",
        stage.name(),
        run.state.id
    );
}

/// Show a spinner while `work` runs; Ctrl-C is handled for the whole command by `interrupt`
async fn timed<T>(label: &str, work: impl Future<Output = Result<T, CoreError>>) -> CliResult<T> {
    let spinner = Spinner::start(label);
    let result = work.await.map_err(CliError::from);

    spinner.finish(if result.is_ok() { "done" } else { "stopped" });

    result
}

/// Refuse `--yes-review` unless Scout positively says the target is not open source
fn check_yes_review(run: &Run, gates: &Gates) -> CliResult<()> {
    if gates.yes_review && !filter::can_skip_review(run) {
        return Err(CliError::failed(
            "--yes-review is not allowed here. It needs a target whose license was detected as closed, with no open project of the same name, and this one is open source, has no detected license, or is a web app. Review the spec yourself with `can review`.",
        ));
    }

    Ok(())
}

/// Show and record the attestations every model stage needs; those already on record are skipped
fn attest(
    ctx: &Ctx,
    run: &mut Run,
    gates: &Gates,
    report: &ScoutReport,
    scout_shown: bool,
) -> CliResult<()> {
    let mut kinds = vec![AttestationKind::Standard];

    if report.is_open_source {
        kinds.push(AttestationKind::OpenSourceTarget);
    }

    for kind in kinds {
        if run.state.attestations.iter().any(|done| done.kind == kind) {
            continue;
        }

        let (flag, flag_name) = match kind {
            AttestationKind::OpenSourceTarget => (gates.attest_open_source, "--attest-open-source"),
            _ => (gates.attest, "--attest"),
        };

        if kind == AttestationKind::OpenSourceTarget {
            println!("\nThis target is already open source.");

            if !scout_shown {
                show::print_scout(report);
            }
        } else if report.license.kind == LicenseKind::ProprietaryOrUnknown {
            // The license could not be confirmed as closed, so show what else exists first
            if report.license.id.is_none() {
                println!("\nThe license of this target is unknown.");
            }

            if !scout_shown {
                show::print_scout(report);
            }
        }

        println!("\n{}\n", kind.text());

        let confirmed = if flag {
            true
        } else if ctx.interactive {
            ui::confirm_word("Do you confirm this?", "yes")?
        } else {
            return Err(CliError::failed(format!(
                "Confirmation needed. Read the text above and pass {flag_name} to confirm it."
            )));
        };

        if !confirmed {
            return Err(CliError::failed(
                "Not confirmed, so nothing was studied. Resume with `can resume` when you are ready.",
            ));
        }

        run.record_attestation(Attestation::confirm(kind))?;
    }

    Ok(())
}

/// In a terminal, let the user pick the build stack once Study has detected the original's
fn pick_stack(ctx: &Ctx, run: &mut Run, gates: &Gates) -> CliResult<()> {
    if !ctx.interactive || gates.yes || gates.stack_given {
        return Ok(());
    }

    let detected = show::detected_stack(run).unwrap_or_else(|| "nothing detected".to_owned());
    let mut items = vec![format!("Mirror the original (detected: {detected})")];

    items.extend(PROFILES.iter().map(|profile| profile.id.to_owned()));
    items.push("Describe your own...".to_owned());

    let default = match &run.state.options.stack {
        StackChoice::Mirror => 0,
        StackChoice::Profile { id } => PROFILES
            .iter()
            .position(|profile| profile.id == id)
            .map_or(0, |index| index + 1),
        StackChoice::Custom { .. } => items.len() - 1,
    };
    let chosen = ui::select("Stack for the rebuild", &items, default)?;
    let choice = if chosen == 0 {
        StackChoice::Mirror
    } else if chosen == items.len() - 1 {
        StackChoice::parse(&ui::ask(
            "Describe the stack (for example Go + htmx + SQLite)",
            false,
        )?)
    } else {
        StackChoice::Profile {
            id: PROFILES[chosen - 1].id.to_owned(),
        }
    };

    run.set_stack(choice)?;

    Ok(())
}

/// Hold the run until a person has approved the review notes, when Filter left any
fn review_gate(ctx: &Ctx, run: &Run, gates: &Gates) -> CliResult<()> {
    if !filter::needs_review(run)? || build::is_review_approved(run)? {
        return Ok(());
    }

    let id = &run.state.id;

    if gates.yes_review {
        check_yes_review(run, gates)?;
        build::approve_review(run, "--yes-review (no human review)")?;
        println!("Review skipped with --yes-review.");

        return Ok(());
    }

    if !ctx.interactive {
        return Err(CliError::paused(format!(
            "Review needed before the build. Run `can review {id}`, then `can resume {id}`."
        )));
    }

    println!("\nThe filter stage left items for you to review:\n");
    println!("{}", show::read_review(run).unwrap_or_default());

    let name = ui::ask("Type your name to approve this review", false)?;

    build::approve_review(run, &name)?;

    Ok(())
}

/// Run the audit off the async threads; reloads `run` afterwards
pub async fn run_audit(ctx: &Ctx, run: &mut Run) -> CliResult<AuditOutcome> {
    let id = run.state.id.clone();

    crate::interrupt::set_run(&id);

    let out = ctx.out.clone();
    let task_id = id.clone();
    let result = timed("audit", async move {
        tokio::task::spawn_blocking(move || {
            let mut run = Run::open(&out, &task_id)?;

            audit_stage::run(&mut run)
        })
        .await
        .map_err(|error| CoreError::Stage {
            stage: "audit",
            reason: error.to_string(),
        })?
    })
    .await;

    *run = Run::open(&ctx.out, &id)?;

    result
}

/// Ask for the sign-off, or hold the run when nobody can give one
fn sign_off(ctx: &Ctx, run: &mut Run, gates: &Gates) -> CliResult<()> {
    if run.state.sign_off.is_some() {
        return Ok(());
    }

    let name = match (&gates.sign_off, ctx.interactive) {
        (Some(name), _) => name.clone(),
        (None, true) => ui::ask("Type your name to sign off", false)?,
        (None, false) => {
            return Err(CliError::paused(format!(
                "The audit passed. Sign off with `can sign-off {} --name <YOUR NAME>`.",
                run.state.id
            )));
        }
    };

    audit::sign_off(run, &name)?;

    Ok(())
}

fn print_usage(run: &Run, usage: &UsageLog) {
    let total = usage.total();

    if total != can_opener_core::model::Usage::default() {
        println!(
            "Model use, all stages: {}",
            ui::describe_usage(&run.state.options.model.model, &total)
        );
    }
}

pub fn print_summary(run: &Run) {
    let build = run.root.join("build");
    let state = &run.state;

    println!("\nDone.");
    println!("  Rebuild:  {}", build.display());
    println!("  Report:   {}", build.join("PROVENANCE.md").display());

    if let Some(parity) = show::read_parity(run) {
        println!("  Parity:   {}", parity.headline.text);
    }

    println!("  License:  {}", state.options.license);

    if let Some(sign_off) = &state.sign_off {
        println!("  Signed:   {}", sign_off.name);
    }

    println!("\nAI-assisted independent reimplementation; review it before you publish.");
    println!("{REPORT_DISCLAIMER}");
}
