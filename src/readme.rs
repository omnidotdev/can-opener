//! README scaffolding from project metadata

use std::{fmt::Write as _, path::PathBuf};

use crate::{
    config::Config,
    license,
    project::{Project, Stack},
    workspace::{StepReport, Workspace},
};

/// Existing README, if any
pub fn find(ws: &Workspace) -> Option<PathBuf> {
    ws.files().into_iter().find(|p| {
        p.parent() == Some(std::path::Path::new(""))
            && p.to_string_lossy()
                .to_ascii_lowercase()
                .starts_with("readme")
    })
}

fn install_section(project: &Project) -> String {
    let mut out = String::new();
    let repo = project.repository.as_deref();
    for stack in &project.stacks {
        match stack {
            Stack::Rust => {
                let _ = writeln!(out, "```sh\ncargo install {}\n```\n", project.name);
            }
            Stack::Node(_) => {
                let _ = writeln!(out, "```sh\nnpm install {}\n```\n", project.name);
            }
            Stack::Python => {
                let _ = writeln!(out, "```sh\npip install {}\n```\n", project.name);
            }
            Stack::Go => {
                if let Some(repo) = repo {
                    let module = repo.trim_start_matches("https://");
                    let _ = writeln!(out, "```sh\ngo install {module}@latest\n```\n");
                }
            }
        }
    }
    if out.is_empty()
        && let Some(repo) = repo
    {
        let _ = writeln!(out, "```sh\ngit clone {repo}\n```\n");
    }
    out
}

/// Render a README for the project
pub fn render(project: &Project, config: &Config, license_id: &str) -> String {
    let mut out = format!("# {}\n\n", project.name);

    if config.readme.badges {
        let encoded = license_id.replace('-', "--");
        let _ = writeln!(
            out,
            "[![License: {license_id}](https://img.shields.io/badge/license-{encoded}-blue.svg)](LICENSE)\n"
        );
    }

    match &project.description {
        Some(desc) => {
            let _ = writeln!(out, "{desc}\n");
        }
        None => out.push_str("<!-- Describe what this project does and who it is for -->\n\n"),
    }

    let install = install_section(project);
    if !install.is_empty() {
        let _ = write!(out, "## Installation\n\n{install}");
    }

    out.push_str("## Usage\n\n<!-- Show the most common way to use this project -->\n\n");

    let commands = project.commands();
    if !commands.is_empty() {
        out.push_str("## Development\n\n```sh\n");
        for (label, cmd) in &commands {
            let _ = writeln!(out, "{cmd:<24} # {label}");
        }
        out.push_str("```\n\n");
    }

    out.push_str("## Contributing\n\nContributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md) to get started.\n\n");
    let _ = writeln!(
        out,
        "## License\n\nLicensed under {license_id}. See [LICENSE](LICENSE) for details."
    );
    out
}

/// Write a README unless one exists.
pub fn run(ws: &mut Workspace, config: &Config, project: &Project, force: bool) -> StepReport {
    let mut report = StepReport::default();
    let existing = find(ws);
    if let Some(path) = &existing
        && !force
    {
        report.note(format!(
            "{} already exists (use --force to replace it)",
            path.display()
        ));
        return report;
    }
    let license_id = license::normalize(&config.license.spdx).unwrap_or("Apache-2.0");
    let path = existing.unwrap_or_else(|| PathBuf::from("README.md"));
    ws.write(&path, render(project, config, license_id));
    report.note(format!("wrote {}", path.display()));
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_sections() {
        let project = Project {
            name: "acme".into(),
            description: Some("Does acme things".into()),
            stacks: vec![Stack::Rust],
            ..Project::default()
        };
        let out = render(&project, &Config::default(), "Apache-2.0");
        assert!(out.starts_with("# acme\n"));
        assert!(out.contains("license-Apache--2.0-blue"));
        assert!(out.contains("cargo install acme"));
        assert!(out.contains("cargo test"));
    }
}
