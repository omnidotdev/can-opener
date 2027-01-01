//! The `open`, `spec`, and `resume` commands

use can_opener_core::audit::leak::{self, ForbiddenNames};
use can_opener_core::license;
use can_opener_core::run::{Run, RunOptions, RunState, Stage, Toggle};
use can_opener_core::stages::stacks::StackChoice;
use can_opener_core::stages::study;
use can_opener_core::target::{Target, is_literal_local, registrable_domain};
use can_opener_core::terms;
use unicode_normalization::{UnicodeNormalization, char::is_combining_mark};

use super::pipeline::{self, Gates};
use super::{Ctx, model, open_run};
use crate::cli::{RebuildArgs, ResumeArgs, SetupArgs, SpecArgs, ToggleArg};
use crate::error::{CliError, CliResult};
use crate::ui;

/// Longest new name accepted, in characters
const MAX_NAME: usize = 100;

/// Every behavior change, in display order, with its picker label
const ALL_TOGGLES: [(Toggle, &str); 3] = [
    (Toggle::NoTelemetry, "No telemetry or analytics"),
    (Toggle::Offline, "Work without network access"),
    (
        Toggle::SelfHost,
        "Make every hosted dependency self-hostable",
    ),
];

/// Shortest site name taken as the original's name without asking (`x` in `x.com` says too little)
const SITE_NAME_MIN: usize = 4;

/// Shortest forbidden name that is also matched inside a longer joined name
const SUBSTRING_MIN: usize = 5;

pub async fn rebuild(ctx: &Ctx, args: RebuildArgs) -> CliResult<()> {
    let stack_given = args.setup.stack.is_some();
    let mut run = create_run(ctx, &args.setup, args.gates.yes).await?;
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
    let mut run = create_run(ctx, &args.setup, args.gates.yes).await?;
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

    say!("Resuming run {}.", run.state.id);
    pipeline::drive(ctx, &mut run, &gates).await
}

/// Check the choices, then create the run folder
async fn create_run(ctx: &Ctx, setup: &SetupArgs, yes: bool) -> CliResult<Run> {
    let parsed = Target::parse(&setup.target)?;
    let name = clean_name(&setup.name)?;
    let acceptance = terms::require()?;
    let (target, extra_forbidden_names) = match parsed {
        Target::Web { url } => web_target(ctx, setup, &name, url).await?,
        other => (
            other.with_original_name(setup.original_name.as_deref())?,
            Vec::new(),
        ),
    };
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
        extra_forbidden_names,
        canaries: Vec::new(),
        allowed_names: Vec::new(),
        allow_partial_leak_corpus: false,
        max_original_requests: None,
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

    say!("Run {} in {}", run.state.id, run.root.display());

    Ok(run)
}

/// The target for a web address, and the names it adds to the forbidden ones
///
/// A site that closes itself to automated tools is rebuilt from material the user collects, kept
/// in `<domain>-material`. The first run creates that folder and explains what to put in it, and
/// the same command then picks it up
async fn web_target(
    ctx: &Ctx,
    setup: &SetupArgs,
    new_name: &str,
    url: String,
) -> CliResult<(Target, Vec<String>)> {
    let given = setup
        .original_name
        .as_deref()
        .map(str::trim)
        .filter(|name| !name.is_empty());

    if !study::closed_to_robots(&url).await? {
        return Ok((
            Target::Web { url },
            given.map(str::to_owned).into_iter().collect(),
        ));
    }

    let host = url::Url::parse(&url)
        .ok()
        .and_then(|parsed| parsed.host_str().map(registrable_domain))
        .ok_or_else(|| CliError::failed("The web address has no host."))?;
    let site = Target::Web { url }.display_name();
    let original = match given {
        Some(name) => name.to_owned(),
        None if site.chars().count() >= SITE_NAME_MIN => site,
        None if ctx.interactive => ui::ask(&format!("Name of the original behind {host}"), false)?,
        None => {
            return Err(CliError::failed(format!(
                "Name the original behind {host}: add --original-name \"<NAME>\"."
            )));
        }
    };

    // Before the user collects anything under a name that will be refused
    let forbidden = ForbiddenNames {
        hard: vec![original.clone(), host.clone()],
        flag: Vec::new(),
    };

    reject_clash(new_name, &forbidden)?;

    // IPv6 hosts carry characters that are not allowed in file names everywhere
    let folder = ctx
        .out
        .join(format!("{}-material", host.replace([':', '[', ']'], "_")));

    std::fs::create_dir_all(&folder)?;

    if !has_material(&folder)? {
        return Err(CliError::failed(format!(
            "{host} blocks automated tools, or its robots.txt could not be read, so Can Opener \
             works from what you collect instead. Nothing was spent.\n\n\
             1. Use {host} yourself and save what you see to {}:\n   \
             - screenshots of each screen (PNG, JPEG, GIF or WebP, up to 3 MB each)\n   \
             - notes on what each button and page does, as .md or .txt\n   \
             - public help pages, saved as text\n\
             2. Run the same command again{}.",
            folder.display(),
            if given.is_none() {
                format!(" (add --original-name \"{original}\" to skip the question)")
            } else {
                String::new()
            },
        )));
    }

    say!(
        "{host} blocks automated tools, so this run uses {}.",
        folder.display()
    );

    let location = folder
        .canonicalize()?
        .into_os_string()
        .into_string()
        .map_err(|_| CliError::failed("The material folder path is not valid UTF-8."))?;
    let target = Target::Folder {
        location,
        name: String::new(),
    }
    .with_original_name(Some(&original))?;

    // A local address is no brand, and rebuilds mention it all the time
    let brand = Some(host)
        .filter(|host| !is_literal_local(host) && host.parse::<std::net::IpAddr>().is_err());

    Ok((target, brand.into_iter().collect()))
}

/// Whether `folder` holds anything besides hidden files such as `.DS_Store`
fn has_material(folder: &std::path::Path) -> CliResult<bool> {
    for entry in std::fs::read_dir(folder)? {
        if !entry?.file_name().to_string_lossy().starts_with('.') {
            return Ok(true);
        }
    }

    Ok(false)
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
        let none = setup
            .toggle
            .iter()
            .any(|toggle| matches!(toggle, ToggleArg::None));
        let mut toggles: Vec<Toggle> = setup.toggle.iter().filter_map(|t| t.toggle()).collect();

        if none && !toggles.is_empty() {
            return Err(CliError::failed(
                "--toggle none cannot be combined with other toggles.",
            ));
        }

        toggles.sort_by_key(|toggle| ALL_TOGGLES.iter().position(|(t, _)| t == toggle));
        toggles.dedup();

        return Ok(toggles);
    }

    // Every toggle is on unless the user opts out with `--toggle none` or unticks it in the picker
    if !ask {
        return Ok(ALL_TOGGLES.iter().map(|(toggle, _)| *toggle).collect());
    }

    let all = ALL_TOGGLES;
    let items: Vec<(String, bool)> = all
        .iter()
        .map(|(_, label)| ((*label).to_owned(), true))
        .collect();
    let chosen = ui::multi_select("Behavior changes (space to toggle)", &items)?;

    Ok(chosen.into_iter().map(|index| all[index].0).collect())
}

/// Fail when `name` is, or contains, a name the original is known by
pub fn check_name(run: &Run, name: &str) -> CliResult<()> {
    reject_clash(name, &leak::forbidden_names(run)?)
}

fn reject_clash(name: &str, forbidden: &ForbiddenNames) -> CliResult<()> {
    clash(name, forbidden).map_or(Ok(()), |found| {
        Err(CliError::failed(format!(
            "The name {name} is too close to the original's name ({found}). Choose a different name."
        )))
    })
}

/// Lowercase-preserving form of `text` for comparison: NFKC (so fullwidth letters become plain
/// ones), then diacritics stripped
fn fold(text: &str) -> String {
    text.nfkc()
        .collect::<String>()
        .nfd()
        .filter(|ch| !is_combining_mark(*ch))
        .collect()
}

/// Words of `text` after folding
fn words(text: &str) -> Vec<String> {
    leak::name_tokens(&fold(text))
}

/// The forbidden name `name` equals in any separator form, or contains as whole words; a longer
/// forbidden name (5 or more characters) is also found inside the joined form, so `QuillPadFree`
/// and `quillpad2` clash with `quillpad` while a short generic name stays whole-word only
fn clash(name: &str, forbidden: &ForbiddenNames) -> Option<String> {
    let words = words(name);
    let joined = words.concat();

    for flagged in &forbidden.flag {
        if self::words(flagged).concat() == joined {
            return Some(flagged.clone());
        }
    }

    for hard in &forbidden.hard {
        let hard_words = self::words(hard);

        if hard_words.is_empty() {
            continue;
        }

        let hard_joined = hard_words.concat();

        if hard_joined == joined
            || words
                .windows(hard_words.len())
                .any(|window| window == hard_words.as_slice())
            || (hard_joined.chars().count() >= SUBSTRING_MIN && joined.contains(&hard_joined))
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
    fn long_names_clash_inside_a_longer_joined_name() {
        let forbidden = names(&["QuillPad"], &[]);

        for name in ["quillpadfree", "quillpad2", "QuillPadX", "my-quillpad"] {
            assert!(clash(name, &forbidden).is_some(), "{name}");
        }

        assert!(clash("quill", &forbidden).is_none());
    }

    #[test]
    fn short_names_clash_only_as_whole_words() {
        let forbidden = names(&["Acme"], &[]);

        assert!(clash("acme-lite", &forbidden).is_some());
        assert!(clash("acmeish", &forbidden).is_none());
    }

    #[test]
    fn fullwidth_and_accented_forms_clash() {
        let forbidden = names(&["quillpad"], &[]);

        for name in [
            "ｑｕｉｌｌｐａｄ",
            "Quíllpàd",
            "QUILLPAD",
            "Quillpad\u{301}",
            "ｑｕｉｌｌｐａｄ２",
        ] {
            assert!(clash(name, &forbidden).is_some(), "{name}");
        }

        assert!(clash("zenith", &forbidden).is_none());
    }

    #[test]
    fn flagged_generic_names_clash_only_when_equal() {
        let forbidden = names(&[], &["notes"]);

        assert!(clash("Notes", &forbidden).is_some());
        assert!(clash("notes-pro", &forbidden).is_none());
    }
}
