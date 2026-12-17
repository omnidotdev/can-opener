//! Project metadata detection from manifests

use std::path::Path;

use crate::{config::Config, git, workspace::Workspace};

/// Node package manager, from the lockfile present
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodePm {
    Bun,
    Npm,
    Pnpm,
    Yarn,
}

impl NodePm {
    pub const fn install(self) -> &'static str {
        match self {
            Self::Bun => "bun install",
            Self::Npm => "npm install",
            Self::Pnpm => "pnpm install",
            Self::Yarn => "yarn install",
        }
    }

    pub const fn run(self) -> &'static str {
        match self {
            Self::Bun => "bun run",
            Self::Npm => "npm run",
            Self::Pnpm => "pnpm run",
            Self::Yarn => "yarn",
        }
    }
}

/// Language stack detected at the project root
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stack {
    Rust,
    Node(NodePm),
    Python,
    Go,
}

impl Stack {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Rust => "Rust",
            Self::Node(_) => "JavaScript/TypeScript",
            Self::Python => "Python",
            Self::Go => "Go",
        }
    }
}

/// Everything later steps need to know about the project
#[derive(Debug, Clone, Default)]
pub struct Project {
    pub name: String,
    pub description: Option<String>,
    pub repository: Option<String>,
    pub authors: Vec<String>,
    pub license: Option<String>,
    pub stacks: Vec<Stack>,
    /// npm scripts available in `package.json`
    pub scripts: Vec<String>,
}

impl Project {
    pub fn has_script(&self, name: &str) -> bool {
        self.scripts.iter().any(|s| s == name)
    }

    /// Development commands: (label, command)
    pub fn commands(&self) -> Vec<(&'static str, String)> {
        let mut cmds = Vec::new();
        for stack in &self.stacks {
            match stack {
                Stack::Rust => {
                    cmds.push(("Build", "cargo build".into()));
                    cmds.push(("Test", "cargo test".into()));
                }
                Stack::Node(pm) => {
                    cmds.push(("Install", pm.install().into()));
                    for script in ["build", "test", "lint"] {
                        if self.has_script(script) {
                            let label = match script {
                                "build" => "Build",
                                "test" => "Test",
                                _ => "Lint",
                            };
                            cmds.push((label, format!("{} {script}", pm.run())));
                        }
                    }
                }
                Stack::Python => {
                    cmds.push(("Install", "pip install -e .".into()));
                    cmds.push(("Test", "pytest".into()));
                }
                Stack::Go => {
                    cmds.push(("Build", "go build ./...".into()));
                    cmds.push(("Test", "go test ./...".into()));
                }
            }
        }
        cmds
    }
}

/// Detect project metadata, letting `[project]` config win.
#[allow(clippy::too_many_lines)]
pub fn detect(ws: &Workspace, config: &Config) -> Project {
    let mut project = Project::default();

    if let Some(text) = ws.read(Path::new("Cargo.toml")) {
        project.stacks.push(Stack::Rust);
        if let Ok(doc) = text.parse::<toml::Table>() {
            let pkg = doc.get("package").and_then(toml::Value::as_table);
            if let Some(pkg) = pkg {
                fill_str(&mut project.name, pkg.get("name"));
                fill_opt(&mut project.description, pkg.get("description"));
                fill_opt(&mut project.repository, pkg.get("repository"));
                fill_opt(&mut project.license, pkg.get("license"));
                if let Some(authors) = pkg.get("authors").and_then(toml::Value::as_array) {
                    project.authors.extend(
                        authors
                            .iter()
                            .filter_map(|a| a.as_str().map(str::to_string)),
                    );
                }
            }
        }
    }

    if let Some(text) = ws.read(Path::new("package.json")) {
        let pm = if ws.exists(Path::new("bun.lock")) || ws.exists(Path::new("bun.lockb")) {
            NodePm::Bun
        } else if ws.exists(Path::new("pnpm-lock.yaml")) {
            NodePm::Pnpm
        } else if ws.exists(Path::new("yarn.lock")) {
            NodePm::Yarn
        } else {
            NodePm::Npm
        };
        project.stacks.push(Stack::Node(pm));
        if let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) {
            if project.name.is_empty()
                && let Some(name) = json["name"].as_str()
            {
                project.name = name.rsplit('/').next().unwrap_or(name).to_string();
            }
            if project.description.is_none() {
                project.description = json["description"].as_str().map(str::to_string);
            }
            if project.license.is_none() {
                project.license = json["license"].as_str().map(str::to_string);
            }
            if project.repository.is_none() {
                project.repository = json["repository"]
                    .as_str()
                    .or_else(|| json["repository"]["url"].as_str())
                    .map(|u| git::web_url(u.trim_start_matches("git+")));
            }
            match &json["author"] {
                serde_json::Value::String(a) => project.authors.push(a.clone()),
                serde_json::Value::Object(o) => {
                    if let Some(n) = o.get("name").and_then(|n| n.as_str()) {
                        project.authors.push(n.to_string());
                    }
                }
                _ => {}
            }
            if let Some(scripts) = json["scripts"].as_object() {
                project.scripts = scripts.keys().cloned().collect();
            }
        }
    }

    if let Some(text) = ws.read(Path::new("pyproject.toml")) {
        project.stacks.push(Stack::Python);
        if let Ok(doc) = text.parse::<toml::Table>() {
            let table = doc
                .get("project")
                .or_else(|| doc.get("tool").and_then(|t| t.get("poetry")))
                .and_then(toml::Value::as_table);
            if let Some(table) = table {
                fill_str(&mut project.name, table.get("name"));
                fill_opt(&mut project.description, table.get("description"));
            }
        }
    } else if ws.exists(Path::new("setup.py")) || ws.exists(Path::new("requirements.txt")) {
        project.stacks.push(Stack::Python);
    }

    if let Some(text) = ws.read(Path::new("go.mod")) {
        project.stacks.push(Stack::Go);
        if project.name.is_empty()
            && let Some(module) = text.lines().find_map(|l| l.trim().strip_prefix("module "))
        {
            project.name = module.trim().rsplit('/').next().unwrap_or("").to_string();
        }
    }

    if project.repository.is_none() {
        project.repository =
            git::config_value(ws.root(), "remote.origin.url").map(|u| git::web_url(&u));
    }
    if project.name.is_empty() {
        project.name = ws
            .root()
            .canonicalize()
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "project".into());
    }

    if let Some(name) = &config.project.name {
        project.name.clone_from(name);
    }
    if config.project.description.is_some() {
        project.description.clone_from(&config.project.description);
    }
    if config.project.repository.is_some() {
        project.repository.clone_from(&config.project.repository);
    }
    project
}

fn fill_str(target: &mut String, value: Option<&toml::Value>) {
    if target.is_empty()
        && let Some(v) = value.and_then(toml::Value::as_str)
    {
        *target = v.to_string();
    }
}

fn fill_opt(target: &mut Option<String>, value: Option<&toml::Value>) {
    if target.is_none() {
        *target = value.and_then(toml::Value::as_str).map(str::to_string);
    }
}

/// Strip an `<email>` suffix from an author string
pub fn author_name(author: &str) -> String {
    author
        .split('<')
        .next()
        .unwrap_or(author)
        .trim()
        .to_string()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn detects_cargo_and_bun() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("Cargo.toml"),
            "[package]\nname = \"acme\"\ndescription = \"Acme tool\"\nauthors = [\"Acme <a@b.c>\"]\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("package.json"),
            r#"{"name":"@acme/web","scripts":{"test":"vitest","build":"vite build"}}"#,
        )
        .unwrap();
        fs::write(dir.path().join("bun.lock"), "").unwrap();

        let ws = Workspace::open(dir.path()).unwrap();
        let project = detect(&ws, &Config::default());
        assert_eq!(project.name, "acme");
        assert_eq!(project.stacks, vec![Stack::Rust, Stack::Node(NodePm::Bun)]);
        assert_eq!(author_name(&project.authors[0]), "Acme");
        assert!(project.commands().iter().any(|(_, c)| c == "bun run test"));
    }
}
