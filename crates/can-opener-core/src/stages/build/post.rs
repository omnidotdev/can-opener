//! Deterministic post-step after the Build agent: license and community files

use std::{fmt::Write as _, io::Read as _, path::Path};

use super::tools::open_nofollow;
use crate::{
    Error, Result,
    run::{Run, Stage, Toggle},
    stages::spec::Spec,
    terms::{NOTICE_TEXT, README_DISCLAIMER},
    util::write_bytes_atomic,
};

const CODE_OF_CONDUCT: &str = include_str!("templates/CODE_OF_CONDUCT.md");

const DISCLAIMER_HEADING: &str = "## Disclaimer";
const LICENSE_HEADING: &str = "## License";

/// Files the post-step may write, checked for symlinks before anything is written
const OWNED: [&str; 6] = [
    "LICENSE",
    "NOTICE",
    "README.md",
    "CONTRIBUTING.md",
    "CODE_OF_CONDUCT.md",
    "SECURITY.md",
];

/// What the post-step writes, for the audit to tell canonical files from edited ones
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// The license text
    pub license: String,
    /// `NOTICE`
    pub notice: String,
    /// The community files, `(file name, content)`
    pub community: Vec<(&'static str, String)>,
    /// The body of the README's Disclaimer section
    pub readme_disclaimer: String,
    /// The body of the README's License section
    pub readme_license: String,
}

/// The canonical files for this run, or `None` when its license is not supported
#[must_use]
pub fn expected(run: &Run) -> Option<Expected> {
    let options = &run.state.options;
    let name = options.new_name.trim();
    let license = crate::license::normalize(&options.license)?;
    let holder = format!("The {name} contributors");

    Some(Expected {
        license: crate::license::text(license, &holder, &year(&run.state.created_at)),
        notice: notice(name, license),
        community: vec![
            ("CONTRIBUTING.md", contributing(name)),
            ("CODE_OF_CONDUCT.md", CODE_OF_CONDUCT.to_owned()),
            ("SECURITY.md", security(name)),
        ],
        readme_disclaimer: README_DISCLAIMER.to_owned(),
        readme_license: format!("Licensed under {license}. See [LICENSE](LICENSE)."),
    })
}

/// What the post-step did
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PostReport {
    /// File names written, relative to the build folder
    pub files_written: Vec<String>,
    /// Things worth telling the user
    pub notes: Vec<String>,
}

/// Write the legal and community files into `<run>/build/`
///
/// `LICENSE` and `NOTICE` are always rewritten, `README.md` is merged with any README the Build
/// agent wrote (its `## License` and `## Disclaimer` sections are always set to the canonical
/// text), and the community files are written only when absent. The caller must have stopped
/// the builder first (the sandbox keeps it paused between commands), since the folder is
/// otherwise writable by a process outside this one. As a second line of defense every file is
/// checked for a symlink right before it is written, the README is opened without following a
/// symlink, and writes go through a temp file and rename, which replaces a link instead of
/// following it
///
/// # Errors
///
/// Returns [`Error::Config`] for an unsupported license id, [`Error::Sandbox`] when a target
/// file is a symlink, or an I/O error when a file cannot be read or written
pub fn write_post_files(run: &Run) -> Result<PostReport> {
    let options = &run.state.options;
    let name = options.new_name.trim();
    let license = crate::license::normalize(&options.license).ok_or_else(|| {
        Error::Config(format!(
            "unsupported license `{}`; supported: {}",
            options.license,
            crate::license::SUPPORTED.join(", ")
        ))
    })?;

    let build = run.dir(Stage::Build)?;
    refuse_symlinks(&build)?;

    let spec_dir = run.root.join("spec");
    let spec = Spec::read(&spec_dir)?;
    let overview = match std::fs::read_to_string(spec_dir.join("00-overview.md")) {
        Ok(text) => text,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(err) => return Err(err.into()),
    };
    let mut report = PostReport::default();

    let holder = format!("The {name} contributors");
    let license_text = crate::license::text(license, &holder, &year(&run.state.created_at));
    put(&build, "LICENSE", &license_text, &mut report)?;
    put(&build, "NOTICE", &notice(name, license), &mut report)?;

    let self_host = options.toggles.contains(&Toggle::SelfHost);
    let readme = merge_readme(&build, name, license, &overview, &spec, self_host)?;
    put(&build, "README.md", &readme, &mut report)?;

    let community = [
        ("CONTRIBUTING.md", contributing(name)),
        ("CODE_OF_CONDUCT.md", CODE_OF_CONDUCT.to_owned()),
        ("SECURITY.md", security(name)),
    ];
    for (file, content) in community {
        if build.join(file).symlink_metadata().is_ok() {
            report.notes.push(format!("kept existing {file}"));
        } else {
            put(&build, file, &content, &mut report)?;
        }
    }

    Ok(report)
}

/// Delete installed dependencies and caches from the build folder: `node_modules`, `.venv`,
/// `__pycache__`, and `target` beside a `Cargo.toml`, at any depth
///
/// The audit refuses a rebuild that holds them (it reads every file of the rebuild, and they are
/// large and not part of it). Nothing is followed: a link with one of these names is removed as
/// a link, and removal works only inside `build`. Returns the paths removed, relative to `build`
///
/// # Errors
///
/// Returns an I/O error when a folder cannot be read or removed
pub fn remove_installed_dependencies(build: &Path) -> Result<Vec<String>> {
    let mut removed = Vec::new();
    let mut pending = vec![build.to_path_buf()];

    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            let path = entry.path();
            let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
            let installed = matches!(name.as_str(), "node_modules" | ".venv" | "__pycache__")
                || (name == "target" && dir.join("Cargo.toml").is_file());

            if installed {
                if kind.is_dir() {
                    std::fs::remove_dir_all(&path)?;
                } else {
                    std::fs::remove_file(&path)?;
                }

                removed.push(
                    path.strip_prefix(build)
                        .unwrap_or(&path)
                        .to_string_lossy()
                        .into_owned(),
                );
            } else if kind.is_dir() && name != ".git" {
                pending.push(path);
            }
        }
    }

    removed.sort();

    Ok(removed)
}

fn refuse_symlinks(build: &Path) -> Result<()> {
    for file in OWNED {
        refuse_symlink(&build.join(file), file)?;
    }

    Ok(())
}

fn refuse_symlink(path: &Path, file: &str) -> Result<()> {
    if let Ok(meta) = path.symlink_metadata()
        && meta.file_type().is_symlink()
    {
        return Err(Error::Sandbox(format!(
            "refusing to write {file}: it is a symbolic link"
        )));
    }

    Ok(())
}

fn put(build: &Path, file: &str, content: &str, report: &mut PostReport) -> Result<()> {
    refuse_symlink(&build.join(file), file)?;
    write_bytes_atomic(&build.join(file), content.as_bytes())?;
    report.files_written.push(file.to_owned());

    Ok(())
}

/// Four digit year from an RFC 3339 timestamp, else the current year
fn year(created_at: &str) -> String {
    let head: String = created_at.chars().take(4).collect();
    if head.len() == 4 && head.chars().all(|c| c.is_ascii_digit()) {
        head
    } else {
        time::OffsetDateTime::now_utc().year().to_string()
    }
}

fn notice(name: &str, license: &str) -> String {
    format!(
        "{name}\n\n{NOTICE_TEXT}\n\nLicensed under {license}.\n\nBuilt with Can-Opener (https://can-opener.omni.dev)\n"
    )
}

fn disclaimer_block() -> String {
    format!("{DISCLAIMER_HEADING}\n\n{README_DISCLAIMER}\n")
}

fn license_block(license: &str) -> String {
    format!("{LICENSE_HEADING}\n\nLicensed under {license}. See [LICENSE](LICENSE).\n")
}

/// The generated README body (without the License and Disclaimer sections)
fn generated_body(name: &str, overview: &str, spec: &Spec, self_host: bool) -> String {
    let mut out = format!("# {name}\n\n");

    let description = description(overview);
    if description.is_empty() {
        let _ = write!(out, "{name} is an open source application.\n\n");
    } else {
        out.push_str(&description);
        out.push_str("\n\n");
    }

    let features = spec.features();
    if !features.is_empty() {
        out.push_str("## Features\n\n");
        for feature in &features {
            let _ = writeln!(out, "- {}", feature.title);
        }
        out.push('\n');
    }

    if self_host {
        out.push_str(
            "## Getting started\n\nCopy `.env.example` to `.env` and adjust the values, then start the stack:\n\n```sh\ndocker compose up\n```\n\n",
        );
    } else {
        out.push_str("## Getting started\n\nSee the project's build and run scripts.\n\n");
    }

    out
}

/// Up to two leading prose paragraphs of the overview, skipping headings
fn description(overview: &str) -> String {
    let mut paragraphs: Vec<String> = Vec::new();
    let mut current: Vec<&str> = Vec::new();

    for line in overview.lines().map(str::trim) {
        let heading = line.starts_with('#');
        if line.is_empty() || heading {
            if !current.is_empty() {
                paragraphs.push(current.join(" "));
                current.clear();
            }
            continue;
        }
        current.push(line);
    }
    if !current.is_empty() {
        paragraphs.push(current.join(" "));
    }

    paragraphs.truncate(2);
    paragraphs.join("\n\n")
}

fn is_heading(line: &str, heading: &str) -> bool {
    line.trim_end().eq_ignore_ascii_case(heading)
}

/// Whether `line` opens or closes a fenced code block
fn is_fence(line: &str) -> bool {
    let line = line.trim_start();

    line.starts_with("```") || line.starts_with("~~~")
}

/// Whether `line` is a heading of level one or two, outside a code fence
fn is_section_start(line: &str) -> bool {
    line.starts_with("# ") || line.starts_with("## ") || line == "#" || line == "##"
}

/// Replace the body of every section titled `heading` with `block` (which carries its own
/// heading), or append `block` when the text has no such section. Idempotent
fn set_section(text: &str, heading: &str, block: &str) -> String {
    let mut out = String::new();
    let mut found = false;
    let mut skipping = false;
    let mut fenced = false;

    for line in text.lines() {
        let started = !fenced && is_section_start(line);

        if started {
            skipping = false;
        }

        if !fenced && is_heading(line, heading) {
            // Keep only the first section; later ones with the same title are dropped
            if !found {
                found = true;
                out = out.trim_end().to_owned();
                out.push_str("\n\n");
                out.push_str(block);
                out.push('\n');
            }
            skipping = true;
            continue;
        }

        if is_fence(line) {
            fenced = !fenced;
        }

        if !skipping {
            out.push_str(line);
            out.push('\n');
        }
    }

    if !found {
        out = out.trim_end().to_owned();
        out.push_str("\n\n");
        out.push_str(block);
    }

    let mut out = out.trim_end().to_owned();

    out.push('\n');

    out
}

/// Read the README the agent wrote, without following a symlink
fn read_existing_readme(path: &Path) -> Result<Option<String>> {
    let mut file = match open_nofollow(path) {
        Ok(file) => file,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            if path
                .symlink_metadata()
                .is_ok_and(|meta| meta.file_type().is_symlink())
            {
                return Err(Error::Sandbox(
                    "refusing to read README.md: it is a symbolic link".to_owned(),
                ));
            }

            return Err(err.into());
        }
    };
    let mut text = String::new();

    file.read_to_string(&mut text)?;

    Ok(Some(text))
}

fn merge_readme(
    build: &Path,
    name: &str,
    license: &str,
    overview: &str,
    spec: &Spec,
    self_host: bool,
) -> Result<String> {
    let text = match read_existing_readme(&build.join("README.md"))? {
        Some(existing) if !existing.trim().is_empty() => existing.trim_end().to_owned() + "\n",
        _ => generated_body(name, overview, spec, self_host),
    };
    let text = set_section(&text, LICENSE_HEADING, &license_block(license));

    Ok(set_section(&text, DISCLAIMER_HEADING, &disclaimer_block()))
}

fn contributing(name: &str) -> String {
    format!(
        "# Contributing to {name}\n\nThanks for your interest in contributing.\n\n## Getting started\n\n1. Fork the repository and clone your fork\n2. Create a branch for your change\n3. Follow the setup steps in the [README](README.md)\n\n## Making a change\n\n- Keep pull requests focused on one change\n- Add or update tests for any behavior you change\n- Update documentation when behavior, setup, or configuration changes\n- Make sure the test suite passes before opening a pull request\n\n## Reporting bugs and requesting features\n\nOpen an issue. For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.\n\n## Code of conduct\n\nThis project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold it.\n"
    )
}

fn security(name: &str) -> String {
    format!(
        "# Security policy\n\n## Reporting a vulnerability\n\nPlease do not report security vulnerabilities through public issues.\n\nReport them privately using the repository's security advisory feature. Include a description of the issue, steps to reproduce it, and the affected versions.\n\n## Supported versions\n\nSecurity fixes are applied to the latest release of {name}.\n"
    )
}

#[cfg(test)]
mod tests;
