//! Interactive `.can-opener.toml` generation

use std::{fmt::Write as _, io::IsTerminal, path::Path};

use anyhow::{Result, bail};
use dialoguer::{Confirm, Input, Select};

use crate::{
    config::{Config, DEFAULT_CONFIG},
    license,
    project::{self, Project},
    workspace::Workspace,
};

/// History handling chosen during init
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HistoryMode {
    Rewrite,
    Fresh,
}

/// Answers that shape the generated config
#[derive(Debug, Clone)]
pub struct Answers {
    pub spdx: String,
    pub holder: String,
    pub headers: bool,
    pub contact: Option<String>,
    pub internal_domains: Vec<String>,
    pub history: HistoryMode,
    pub readiness_gate: bool,
}

/// Defaults detected from the project
pub fn defaults(ws: &Workspace, project: &Project) -> Answers {
    let detected = license::license_files(ws)
        .iter()
        .find_map(|p| ws.read(p).as_deref().and_then(license::detect))
        .or_else(|| project.license.as_deref().and_then(license::normalize));
    let config = Config::default();
    Answers {
        spdx: detected.unwrap_or("Apache-2.0").to_string(),
        holder: license::holder(ws, &config, project).unwrap_or_default(),
        headers: true,
        contact: None,
        internal_domains: Vec::new(),
        history: HistoryMode::Rewrite,
        readiness_gate: true,
    }
}

/// Ask for each answer, starting from detected defaults.
pub fn prompt(mut answers: Answers) -> Result<Answers> {
    let index = license::SUPPORTED
        .iter()
        .position(|id| *id == answers.spdx)
        .unwrap_or(0);
    let choice = Select::new()
        .with_prompt("License")
        .items(license::SUPPORTED)
        .default(index)
        .interact()?;
    answers.spdx = license::SUPPORTED[choice].to_string();

    answers.holder = Input::new()
        .with_prompt("Copyright holder")
        .with_initial_text(answers.holder)
        .interact_text()?;

    answers.headers = Confirm::new()
        .with_prompt("Add SPDX headers to source files?")
        .default(answers.headers)
        .interact()?;

    let contact: String = Input::new()
        .with_prompt("Contact for conduct and security reports (email, blank to skip)")
        .allow_empty(true)
        .interact_text()?;
    answers.contact = Some(contact.trim().to_string()).filter(|c| !c.is_empty());

    let domains: String = Input::new()
        .with_prompt("Internal domains to scrub, comma separated (blank for none)")
        .allow_empty(true)
        .interact_text()?;
    answers.internal_domains = domains
        .split(',')
        .map(str::trim)
        .filter(|d| !d.is_empty())
        .map(str::to_string)
        .collect();

    let mode = Select::new()
        .with_prompt("Git history")
        .items([
            "Keep history, scrub secrets and remap authors",
            "Start fresh with a single commit",
        ])
        .default(0)
        .interact()?;
    answers.history = if mode == 0 {
        HistoryMode::Rewrite
    } else {
        HistoryMode::Fresh
    };

    answers.readiness_gate = Confirm::new()
        .with_prompt("Add a CI check that keeps the repo publish-ready?")
        .default(answers.readiness_gate)
        .interact()?;
    Ok(answers)
}

fn quote(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

/// Render a commented config file
pub fn render(answers: &Answers, project: &Project) -> String {
    let mut out = format!(
        "# Can-Opener config for {}\n# Docs: https://docs.omni.dev/products/can-opener\n\n",
        project.name
    );

    let _ = writeln!(out, "[license]\nspdx = {}", quote(&answers.spdx));
    if !answers.holder.is_empty() {
        let _ = writeln!(out, "holder = {}", quote(&answers.holder));
    }
    let _ = writeln!(
        out,
        "headers = {}\n# header_exclude = [\"generated/\"]\n",
        answers.headers
    );

    let domains: Vec<String> = answers.internal_domains.iter().map(|d| quote(d)).collect();
    let _ = writeln!(
        out,
        "[sanitize]\n# Extra secret patterns (capture group 1 is the secret)\n# patterns = [\"ACME_[A-Z0-9]{{32}}\"]\ninternal_domains = [{}]\n# exclude_paths = [\"fixtures/\"]\n",
        domains.join(", ")
    );

    out.push_str("[redact]\n# Files with a `@proprietary` comment are removed; `@proprietary-start`/`-end` blocks are stripped\nmarkers = [\"@proprietary\"]\n# exclude_dirs = [\"internal/\"]\n\n");

    out.push_str("[community]\n");
    match &answers.contact {
        Some(contact) => {
            let _ = writeln!(out, "contact = {}\n", quote(contact));
        }
        None => out.push_str("# contact = \"security@example.com\"\n\n"),
    }

    let _ = writeln!(
        out,
        "[history]\nfresh = {}\nclean_secrets = true\n# author_map = {{ \"@corp.example.com\" = \"@example.com\" }}\n# drop_paths = [\"secrets/\"]\n",
        answers.history == HistoryMode::Fresh
    );

    let _ = writeln!(
        out,
        "[ci]\nreadiness_gate = {}\n\n[check]\nmin_score = 80",
        answers.readiness_gate
    );
    out
}

/// Write `.can-opener.toml`, prompting unless `yes` or stdin is not a terminal.
pub fn run(root: &Path, yes: bool, force: bool) -> Result<String> {
    let path = root.join(DEFAULT_CONFIG);
    if path.exists() && !force {
        bail!("{DEFAULT_CONFIG} already exists (use --force to overwrite)");
    }
    let ws = Workspace::open(root)?;
    let project = project::detect(&ws, &Config::default());
    let mut answers = defaults(&ws, &project);
    if !yes && std::io::stdin().is_terminal() {
        answers = prompt(answers)?;
    }
    let text = render(&answers, &project);
    // validate the output parses before writing it
    toml::from_str::<Config>(&text)?;
    std::fs::write(&path, &text)?;
    Ok(format!("wrote {DEFAULT_CONFIG} for {}", project.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rendered_config_round_trips() {
        let answers = Answers {
            spdx: "MIT".into(),
            holder: "Acme \"Labs\"".into(),
            headers: false,
            contact: Some("oss@acme.dev".into()),
            internal_domains: vec!["corp.acme.com".into()],
            history: HistoryMode::Fresh,
            readiness_gate: true,
        };
        let project = Project {
            name: "acme".into(),
            ..Project::default()
        };
        let config: Config = toml::from_str(&render(&answers, &project)).unwrap();
        assert_eq!(config.license.holder.as_deref(), Some("Acme \"Labs\""));
        assert!(config.history.fresh);
        assert!(!config.license.headers);
        assert_eq!(config.sanitize.internal_domains, vec!["corp.acme.com"]);
    }
}
