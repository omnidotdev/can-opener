//! Community health files

use std::{fmt::Write as _, path::Path};

use crate::{
    config::Config,
    project::Project,
    workspace::{StepReport, Workspace},
};

const CODE_OF_CONDUCT: &str = include_str!("community/templates/CODE_OF_CONDUCT.md");

/// Placeholder written when no contact is configured
pub const CONTACT_PLACEHOLDER: &str = "[INSERT CONTACT EMAIL]";

const BUG_REPORT: &str = r"name: Bug report
description: Report something that is not working
labels: [bug]
body:
  - type: textarea
    id: what-happened
    attributes:
      label: What happened?
      description: What did you expect, and what happened instead?
    validations:
      required: true
  - type: textarea
    id: reproduce
    attributes:
      label: Steps to reproduce
      placeholder: |
        1. ...
        2. ...
    validations:
      required: true
  - type: input
    id: version
    attributes:
      label: Version
  - type: textarea
    id: environment
    attributes:
      label: Environment
      description: OS, runtime versions, and anything else relevant
";

const FEATURE_REQUEST: &str = r"name: Feature request
description: Suggest an idea or improvement
labels: [enhancement]
body:
  - type: textarea
    id: problem
    attributes:
      label: Problem
      description: What are you trying to do, and what gets in the way?
    validations:
      required: true
  - type: textarea
    id: solution
    attributes:
      label: Proposed solution
  - type: textarea
    id: alternatives
    attributes:
      label: Alternatives considered
";

const PULL_REQUEST: &str = "## Description

<!-- What does this change and why? Link related issues, e.g. Closes #123 -->

## Checklist

- [ ] Tests added or updated
- [ ] Documentation updated
";

/// Locations a community file may already live in
fn exists_anywhere(ws: &Workspace, name: &str) -> bool {
    ["", ".github/", "docs/"].iter().any(|dir| {
        ws.files().iter().any(|p| {
            p.to_string_lossy().strip_prefix(dir).is_some_and(|rest| {
                rest.eq_ignore_ascii_case(name) || rest.eq_ignore_ascii_case(&format!("{name}.md"))
            })
        })
    })
}

/// Whether a community file named `name` (without extension) exists
pub fn has(ws: &Workspace, name: &str) -> bool {
    exists_anywhere(ws, name)
}

fn contributing(project: &Project) -> String {
    let mut out = format!(
        "# Contributing to {}\n\nThanks for your interest in contributing. This guide covers how to set up the project, make a change, and open a pull request.\n\n## Getting started\n\n1. Fork the repository and clone your fork\n2. Create a branch for your change: `git checkout -b my-change`\n",
        project.name
    );
    let commands = project.commands();
    if !commands.is_empty() {
        out.push_str("\n## Development\n\n```sh\n");
        for (label, cmd) in &commands {
            let _ = writeln!(out, "{cmd:<24} # {label}");
        }
        out.push_str("```\n");
    }
    out.push_str(
        "\n## Making a change\n\n- Keep pull requests focused on one change\n- Add or update tests for any behavior you change\n- Update documentation when behavior, setup, or configuration changes\n- Make sure the test suite passes before opening a pull request\n\n## Reporting bugs and requesting features\n\nOpen an issue using one of the templates. For security issues, follow [SECURITY.md](SECURITY.md) instead of opening a public issue.\n\n## Code of conduct\n\nThis project follows the [Code of Conduct](CODE_OF_CONDUCT.md). By participating, you agree to uphold it.\n",
    );
    out
}

fn security(project: &Project, contact: &str) -> String {
    format!(
        "# Security policy\n\n## Reporting a vulnerability\n\nPlease do not report security vulnerabilities through public issues.\n\nReport them privately to {contact}. Include a description of the issue, steps to reproduce it, and the affected versions. You will receive a response as soon as possible, and you will be kept informed while a fix is prepared.\n\n## Supported versions\n\nSecurity fixes are applied to the latest release of {}.\n",
        project.name
    )
}

/// Generate missing community files.
pub fn run(ws: &mut Workspace, config: &Config, project: &Project, force: bool) -> StepReport {
    let mut report = StepReport::default();
    let cfg = &config.community;
    let contact = cfg
        .contact
        .clone()
        .unwrap_or_else(|| CONTACT_PLACEHOLDER.into());
    let mut wrote_placeholder = false;

    let emit = |ws: &mut Workspace, report: &mut StepReport, name: &str, content: String| {
        let path = Path::new(name);
        if !force && (ws.exists(path) || exists_anywhere(ws, name.trim_end_matches(".md"))) {
            report.note(format!("{name} already exists"));
            return;
        }
        ws.write(path, content);
        report.note(format!("wrote {name}"));
    };

    if cfg.contributing {
        emit(ws, &mut report, "CONTRIBUTING.md", contributing(project));
    }
    if cfg.code_of_conduct {
        let before = ws.exists(Path::new("CODE_OF_CONDUCT.md"));
        emit(
            ws,
            &mut report,
            "CODE_OF_CONDUCT.md",
            CODE_OF_CONDUCT.replace("{{contact}}", &contact),
        );
        wrote_placeholder |= !before && cfg.contact.is_none();
    }
    if cfg.security {
        let before = ws.exists(Path::new("SECURITY.md"));
        emit(ws, &mut report, "SECURITY.md", security(project, &contact));
        wrote_placeholder |= !before && cfg.contact.is_none();
    }
    if cfg.templates {
        let has_templates = ws
            .files()
            .iter()
            .any(|p| p.starts_with(".github/ISSUE_TEMPLATE"));
        if has_templates && !force {
            report.note("issue templates already exist");
        } else {
            ws.write(".github/ISSUE_TEMPLATE/bug_report.yml", BUG_REPORT.into());
            ws.write(
                ".github/ISSUE_TEMPLATE/feature_request.yml",
                FEATURE_REQUEST.into(),
            );
            report.note("wrote issue templates");
        }
        let pr = Path::new(".github/PULL_REQUEST_TEMPLATE.md");
        if !ws.exists(pr) || force {
            ws.write(pr, PULL_REQUEST.into());
            report.note("wrote pull request template");
        }
    }

    if wrote_placeholder {
        report.warn(format!(
            "set `contact` under [community] (or replace {CONTACT_PLACEHOLDER} by hand) before publishing"
        ));
    }
    report
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn writes_missing_files_only() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join(".github")).unwrap();
        fs::write(dir.path().join(".github/CONTRIBUTING.md"), "custom").unwrap();

        let mut config = Config::default();
        config.community.contact = Some("conduct@acme.dev".into());
        let mut ws = Workspace::open(dir.path()).unwrap();
        let project = Project {
            name: "acme".into(),
            ..Project::default()
        };
        let report = run(&mut ws, &config, &project, false);

        assert!(!ws.exists(Path::new("CONTRIBUTING.md")));
        assert!(
            ws.read(Path::new("CODE_OF_CONDUCT.md"))
                .unwrap()
                .contains("conduct@acme.dev.")
        );
        assert!(ws.exists(Path::new(".github/ISSUE_TEMPLATE/bug_report.yml")));
        assert_eq!(report.warnings.len(), 0);
    }
}
