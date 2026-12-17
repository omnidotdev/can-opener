//! GitHub Actions scaffolding

use std::{fmt::Write as _, path::Path};

use anyhow::{Result, bail};

use crate::{
    config::Config,
    project::{NodePm, Project, Stack},
    workspace::{StepReport, Workspace},
};

const CI_PATH: &str = ".github/workflows/ci.yml";
const GATE_PATH: &str = ".github/workflows/can-opener.yml";

/// Download URL for the latest Linux release binary
const RELEASE_URL: &str = "https://github.com/omnidotdev/can-opener/releases/latest/download/can-opener-x86_64-unknown-linux-gnu.tar.gz";

fn job(project: &Project, stack: Stack) -> String {
    let (id, name, steps) = match stack {
        Stack::Rust => (
            "rust",
            "Rust",
            "      - uses: dtolnay/rust-toolchain@stable
        with:
          components: clippy, rustfmt
      - run: cargo fmt --check
      - run: cargo clippy --all-targets -- -D warnings
      - run: cargo test
"
            .to_string(),
        ),
        Stack::Node(pm) => ("node", "Node", node_steps(project, pm)),
        Stack::Python => (
            "python",
            "Python",
            "      - uses: actions/setup-python@v5
        with:
          python-version: \"3.x\"
      - run: python -m pip install --upgrade pip
      - run: if [ -f requirements.txt ]; then pip install -r requirements.txt; fi
      - run: if [ -f pyproject.toml ] || [ -f setup.py ]; then pip install -e .; fi
      - run: pip install pytest && pytest
"
            .to_string(),
        ),
        Stack::Go => (
            "go",
            "Go",
            "      - uses: actions/setup-go@v5
        with:
          go-version-file: go.mod
      - run: go vet ./...
      - run: go test ./...
"
            .to_string(),
        ),
    };
    format!(
        "  {id}:\n    name: {name}\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n{steps}"
    )
}

fn node_steps(project: &Project, pm: NodePm) -> String {
    let mut steps = match pm {
        NodePm::Bun => "      - uses: oven-sh/setup-bun@v2\n      - run: bun install --frozen-lockfile\n".to_string(),
        NodePm::Npm => "      - uses: actions/setup-node@v4\n        with:\n          node-version: lts/*\n          cache: npm\n      - run: npm ci\n".to_string(),
        NodePm::Pnpm => "      - uses: pnpm/action-setup@v4\n      - uses: actions/setup-node@v4\n        with:\n          node-version: lts/*\n          cache: pnpm\n      - run: pnpm install --frozen-lockfile\n".to_string(),
        NodePm::Yarn => "      - uses: actions/setup-node@v4\n        with:\n          node-version: lts/*\n          cache: yarn\n      - run: yarn install --frozen-lockfile\n".to_string(),
    };
    for script in ["lint", "build", "test"] {
        if project.has_script(script) {
            let _ = writeln!(steps, "      - run: {} {script}", pm.run());
        }
    }
    steps
}

/// Render the main CI workflow
pub fn render_ci(project: &Project) -> String {
    let mut out = String::from(
        "name: CI\n\non:\n  push:\n    branches: [main, master]\n  pull_request:\n\npermissions:\n  contents: read\n\njobs:\n",
    );
    let jobs: Vec<String> = project.stacks.iter().map(|s| job(project, *s)).collect();
    out.push_str(&jobs.join("\n"));
    out
}

/// Render the readiness gate workflow
pub fn render_gate(min_score: u8) -> String {
    format!(
        "name: Open source readiness\n\non:\n  push:\n    branches: [main, master]\n  pull_request:\n\npermissions:\n  contents: read\n\njobs:\n  check:\n    name: can-opener check\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v4\n        with:\n          fetch-depth: 0\n      - name: Install can-opener\n        run: |\n          mkdir -p \"$HOME/.local/bin\"\n          curl -fsSL {RELEASE_URL} | tar -xz -C \"$HOME/.local/bin\" can-opener\n          echo \"$HOME/.local/bin\" >> \"$GITHUB_PATH\"\n      - name: Check readiness\n        run: can-opener check --min-score {min_score}\n"
    )
}

/// Write CI workflows that do not exist yet.
pub fn run(
    ws: &mut Workspace,
    config: &Config,
    project: &Project,
    force: bool,
) -> Result<StepReport> {
    let mut report = StepReport::default();
    if config.ci.provider != "github-actions" {
        bail!(
            "unsupported CI provider `{}` (supported: github-actions)",
            config.ci.provider
        );
    }

    let ci = Path::new(CI_PATH);
    let has_workflows = ws
        .files()
        .iter()
        .any(|p| p.starts_with(".github/workflows") && p != Path::new(GATE_PATH));
    if project.stacks.is_empty() {
        report.note("no Rust, Node, Python, or Go manifest at the root; skipped the CI workflow");
    } else if has_workflows && !force {
        report.note("CI workflows already exist");
    } else {
        ws.write(ci, render_ci(project));
        let names: Vec<&str> = project.stacks.iter().map(|s| s.name()).collect();
        report.note(format!("wrote {CI_PATH} ({})", names.join(", ")));
    }

    if config.ci.readiness_gate {
        let gate = Path::new(GATE_PATH);
        if ws.exists(gate) && !force {
            report.note(format!("{GATE_PATH} already exists"));
        } else {
            ws.write(gate, render_gate(config.check.min_score));
            report.note(format!("wrote {GATE_PATH} (readiness gate)"));
        }
    }
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_jobs_per_stack() {
        let project = Project {
            name: "acme".into(),
            stacks: vec![Stack::Rust, Stack::Node(NodePm::Bun)],
            scripts: vec!["test".into()],
            ..Project::default()
        };
        let out = render_ci(&project);
        assert!(out.contains("  rust:\n"));
        assert!(out.contains("oven-sh/setup-bun@v2"));
        assert!(out.contains("bun run test"));
        assert!(!out.contains("bun run build"));
    }

    #[test]
    fn gate_uses_min_score() {
        assert!(render_gate(90).contains("can-opener check --min-score 90"));
    }
}
