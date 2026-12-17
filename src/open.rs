//! The full open-sourcing pipeline

use std::{
    fs,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, bail};
use clap::ValueEnum;

use crate::{
    check, ci, community,
    config::Config,
    git, history, license,
    output::{self, Out},
    project, readme, redact,
    sanitize::{self, Sanitizer},
    workspace::{StepReport, Workspace},
};

/// Pipeline steps, in run order
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Step {
    Redact,
    Sanitize,
    License,
    Community,
    Readme,
    Ci,
    History,
}

/// Options for `open`
#[derive(Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct Options {
    pub output: Option<PathBuf>,
    pub dry_run: bool,
    pub yes: bool,
    pub skip: Vec<Step>,
    pub force: bool,
    pub color: bool,
}

/// Commit message for the pipeline's working-tree changes
const COMMIT_MESSAGE: &str = "chore: prepare for open source";

/// Run every step, then rewrite history.
#[allow(clippy::too_many_lines)]
pub fn run(
    source: &Path,
    config: &Config,
    config_path: Option<&Path>,
    opts: &Options,
    out: Out,
) -> Result<u8> {
    let root = match &opts.output {
        Some(dest) if !opts.dry_run => prepare_output(source, dest, out)?,
        _ => source.to_path_buf(),
    };
    let is_repo = git::is_repo(&root);
    if !opts.dry_run && opts.output.is_none() && is_repo && !git::is_clean(&root)? {
        bail!(
            "working tree has uncommitted changes: commit or stash them, or use --output to work on a copy"
        );
    }

    let mut ws = Workspace::open(&root)?;
    let project = project::detect(&ws, config);
    let sanitizer = Sanitizer::new(&config.sanitize)?;
    let enabled = |step: Step| !opts.skip.contains(&step);
    let config_rel = config_path.filter(|p| ws.exists(p)).map(Path::to_path_buf);

    if enabled(Step::Redact) {
        out.step("redact");
        out.report(&redact::run(&mut ws, config, config_rel.as_deref())?);
    }
    if enabled(Step::Sanitize) {
        out.step("sanitize");
        out.report(&sanitize::run(
            &mut ws,
            config,
            config_rel.as_deref(),
            &sanitizer,
        )?);
    }
    if enabled(Step::License) {
        out.step("license");
        out.report(&license::run(
            &mut ws,
            config,
            &project,
            &license::Options {
                spdx: None,
                force: opts.force,
            },
        )?);
    }
    if enabled(Step::Community) {
        out.step("community");
        out.report(&community::run(&mut ws, config, &project, opts.force));
    }
    if enabled(Step::Readme) {
        out.step("readme");
        out.report(&readme::run(&mut ws, config, &project, opts.force));
    }
    if enabled(Step::Ci) {
        out.step("ci");
        out.report(&ci::run(&mut ws, config, &project, opts.force)?);
    }

    // a config that names internal domains or people must not ship
    let mut kept_config: Option<(PathBuf, String)> = None;
    if let Some(rel) = &config_rel
        && (!config.sanitize.internal_domains.is_empty() || !config.history.author_map.is_empty())
    {
        if let Some(text) = ws.read(rel) {
            kept_config = Some((rel.clone(), text));
        }
        ws.delete(rel);
        out.step("config");
        let mut report = StepReport::default();
        report.note(format!(
            "removed {} from the published tree (it lists internal domains or identities)",
            rel.display()
        ));
        out.report(&report);
    }

    let changes = ws.changes();
    let drops = ws.deleted();

    if opts.dry_run {
        if !changes.is_empty() {
            println!();
            print!("{}", output::diff(&changes, opts.color, &sanitizer.scanner));
        }
        out.info(&format!(
            "\n{} (dry run, nothing written)",
            output::summary(&changes)
        ));
        if enabled(Step::History) {
            out.step("history (preview)");
            out.report(&history::run(
                &root,
                config,
                config_path,
                &sanitizer,
                &history::Options {
                    dry_run: true,
                    yes: false,
                    extra_drops: drops,
                },
            )?);
        }
        return Ok(0);
    }

    ws.apply()?;
    out.info(&format!("\n{}", output::summary(&changes)));

    if is_repo {
        git::run(&root, &["add", "-A"])?;
        let staged = git::run(&root, &["diff", "--cached", "--name-only"])?;
        if !staged.is_empty() {
            git::run(&root, &["commit", "--quiet", "-m", COMMIT_MESSAGE])
                .context("failed to commit pipeline changes (is git user.name/user.email set?)")?;
            out.info(&format!("committed changes: \"{COMMIT_MESSAGE}\""));
        }
        if enabled(Step::History) {
            out.step("history");
            out.report(&history::run(
                &root,
                config,
                config_path,
                &sanitizer,
                &history::Options {
                    dry_run: false,
                    yes: opts.yes || opts.output.is_some(),
                    extra_drops: drops,
                },
            )?);
        }
    }

    if let Some((rel, text)) = kept_config {
        restore_local_config(&root, &rel, &text, is_repo)?;
    }

    let ws = Workspace::open(&root)?;
    let report = check::run(
        &ws,
        config,
        config_path,
        &project.name,
        &check::Options::default(),
    )?;
    out.info(&format!(
        "\nReadiness score: {}/100{}",
        report.score,
        if report.passed {
            String::new()
        } else {
            format!(
                " (run `can-opener check -C {}` for details)",
                root.display()
            )
        }
    ));
    if opts.output.is_some() {
        out.info(&format!("Open-source copy ready at {}", root.display()));
    }
    Ok(0)
}

/// Put the config back on disk but keep it out of git
fn restore_local_config(root: &Path, rel: &Path, text: &str, is_repo: bool) -> Result<()> {
    fs::write(root.join(rel), text)?;
    if is_repo {
        let git_dir = PathBuf::from(git::run(root, &["rev-parse", "--absolute-git-dir"])?);
        let exclude = git_dir.join("info").join("exclude");
        let mut current = fs::read_to_string(&exclude).unwrap_or_default();
        let line = format!("/{}", rel.display());
        if !current.lines().any(|l| l == line) {
            if !current.is_empty() && !current.ends_with('\n') {
                current.push('\n');
            }
            current.push_str(&line);
            current.push('\n');
            fs::create_dir_all(exclude.parent().unwrap_or(&git_dir))?;
            fs::write(&exclude, current)?;
        }
    }
    Ok(())
}

/// Copy the project (with full history when it is a git repo) to `dest`.
fn prepare_output(source: &Path, dest: &Path, out: Out) -> Result<PathBuf> {
    if dest.exists() && fs::read_dir(dest)?.next().is_some() {
        bail!("output directory {} is not empty", dest.display());
    }

    if git::is_repo(source) {
        if !git::is_clean(source)? {
            eprintln!(
                "  {} uncommitted changes in {} are not included in the copy",
                console::style("!").yellow().bold(),
                source.display()
            );
        }
        let status = std::process::Command::new("git")
            .args(["clone", "--no-local", "--quiet"])
            .arg(source)
            .arg(dest)
            .status()
            .context("failed to run git clone")?;
        if !status.success() {
            bail!(
                "failed to clone {} into {}",
                source.display(),
                dest.display()
            );
        }
        let current = git::current_branch(dest).unwrap_or_default();
        let remote_branches = git::run(
            dest,
            &[
                "for-each-ref",
                "--format=%(refname:short)",
                "refs/remotes/origin",
            ],
        )?;
        for remote in remote_branches.lines() {
            let Some(name) = remote.strip_prefix("origin/") else {
                continue;
            };
            if name == "HEAD" || name == current || name.is_empty() {
                continue;
            }
            git::run(dest, &["branch", "--quiet", name, remote])?;
        }
        git::run(dest, &["remote", "remove", "origin"])?;
    } else {
        let ws = Workspace::open(source)?;
        for rel in ws.files() {
            let target = dest.join(&rel);
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::copy(source.join(&rel), &target)
                .with_context(|| format!("failed to copy {}", rel.display()))?;
        }
    }
    out.info(&format!("Working on a copy at {}", dest.display()));
    dest.canonicalize()
        .context("failed to resolve output directory")
}
