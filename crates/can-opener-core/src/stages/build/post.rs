//! Deterministic post-step after the Build agent: license and community files

use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

use crate::{
    Error, Result,
    run::{Run, Stage},
    stages::spec::Spec,
    terms::{NOTICE_TEXT, REPORT_DISCLAIMER},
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
/// agent wrote, and the community files are written only when absent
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

    let readme = merge_readme(&build, name, license, &overview, &spec)?;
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

fn refuse_symlinks(build: &Path) -> Result<()> {
    for file in OWNED {
        let path = build.join(file);
        if let Ok(meta) = path.symlink_metadata()
            && meta.file_type().is_symlink()
        {
            return Err(Error::Sandbox(format!(
                "refusing to write {file}: it is a symbolic link"
            )));
        }
    }

    Ok(())
}

fn put(build: &Path, file: &str, content: &str, report: &mut PostReport) -> Result<()> {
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
    format!(
        "{DISCLAIMER_HEADING}\n\nThis project is an independent reimplementation, written with AI assistance from a behavioral specification. It is not affiliated with or endorsed by any other product. It is provided as is, without warranty of any kind. {REPORT_DISCLAIMER}\n"
    )
}

fn license_block(license: &str) -> String {
    format!("{LICENSE_HEADING}\n\nLicensed under {license}. See [LICENSE](LICENSE).\n")
}

/// The generated README body (without the License and Disclaimer sections)
fn generated_body(name: &str, overview: &str, spec: &Spec) -> String {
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

    out.push_str(
        "## Getting started\n\nCopy `.env.example` to `.env` and adjust the values, then start the stack:\n\n```sh\ndocker compose up\n```\n\n",
    );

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

fn has_heading(text: &str, heading: &str) -> bool {
    text.lines()
        .any(|line| line.trim_end().eq_ignore_ascii_case(heading))
}

fn merge_readme(
    build: &Path,
    name: &str,
    license: &str,
    overview: &str,
    spec: &Spec,
) -> Result<String> {
    let path: PathBuf = build.join("README.md");
    let mut text = match std::fs::read_to_string(&path) {
        Ok(existing) if !existing.trim().is_empty() => existing.trim_end().to_owned() + "\n",
        Ok(_) => generated_body(name, overview, spec),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            generated_body(name, overview, spec)
        }
        Err(err) => return Err(err.into()),
    };

    if !has_heading(&text, LICENSE_HEADING) {
        text.push('\n');
        text.push_str(&license_block(license));
    }
    if !has_heading(&text, DISCLAIMER_HEADING) {
        text.push('\n');
        text.push_str(&disclaimer_block());
    }

    Ok(text)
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
