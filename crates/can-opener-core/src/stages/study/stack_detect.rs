//! Deterministic stack detection from manifests and lockfiles
//!
//! Runs before the Study agent. Framework and library names are public tools, so they are named
//! plainly. Manifests are looked up to a few folders deep, skipping dependency and build folders

use std::fmt::Write as _;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::Result;

/// Deepest folder level searched for manifests
const MAX_DEPTH: usize = 6;

/// Largest manifest read
const MAX_MANIFEST_BYTES: u64 = 2 * 1024 * 1024;

/// Folders never searched
const SKIP_DIRS: [&str; 8] = [
    ".git",
    "node_modules",
    "target",
    "vendor",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
];

/// Component order in reports
const COMPONENTS: [&str; 6] = [
    "language",
    "runtime",
    "framework",
    "orm",
    "database",
    "deploy",
];

static IMAGE_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?im)^\s*(?:-\s*)?(?:image:|from)\s+['"]?([\w./:@${}-]+)"#)
        .expect("image pattern is valid")
});

static GEM_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?m)^\s*gem\s+['"]([\w.-]+)['"]"#).expect("gem pattern is valid")
});

/// One detected fact about the original's stack
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StackFact {
    /// `language`, `framework`, `database`, `runtime`, `orm`, or `deploy`
    pub component: String,
    /// What was detected, for example `Next.js`
    pub value: String,
    /// How sure the detection is, from 0 to 1
    pub confidence: f32,
    /// Manifest the fact came from, relative to the source root
    pub evidence: String,
}

/// How a dependency name maps to a fact
struct Rule {
    /// Dependency name, or a prefix when it ends in `/`
    name: &'static str,
    component: &'static str,
    value: &'static str,
}

const fn rule(name: &'static str, component: &'static str, value: &'static str) -> Rule {
    Rule {
        name,
        component,
        value,
    }
}

const NPM: [Rule; 24] = [
    rule("next", "framework", "Next.js"),
    rule("nuxt", "framework", "Nuxt"),
    rule("@remix-run/", "framework", "Remix"),
    rule("@sveltejs/kit", "framework", "SvelteKit"),
    rule("astro", "framework", "Astro"),
    rule("express", "framework", "Express"),
    rule("fastify", "framework", "Fastify"),
    rule("hono", "framework", "Hono"),
    rule("elysia", "framework", "Elysia"),
    rule("@nestjs/core", "framework", "NestJS"),
    rule("react", "framework", "React"),
    rule("vue", "framework", "Vue"),
    rule("svelte", "framework", "Svelte"),
    rule("@angular/core", "framework", "Angular"),
    rule("prisma", "orm", "Prisma"),
    rule("@prisma/client", "orm", "Prisma"),
    rule("drizzle-orm", "orm", "Drizzle"),
    rule("typeorm", "orm", "TypeORM"),
    rule("mongoose", "orm", "Mongoose"),
    rule("mongoose", "database", "MongoDB"),
    rule("pg", "database", "PostgreSQL"),
    rule("mysql2", "database", "MySQL"),
    rule("better-sqlite3", "database", "SQLite"),
    rule("postgres", "database", "PostgreSQL"),
];

const CARGO: [Rule; 11] = [
    rule("axum", "framework", "Axum"),
    rule("actix-web", "framework", "Actix Web"),
    rule("rocket", "framework", "Rocket"),
    rule("warp", "framework", "Warp"),
    rule("leptos", "framework", "Leptos"),
    rule("yew", "framework", "Yew"),
    rule("dioxus", "framework", "Dioxus"),
    rule("sqlx", "orm", "SQLx"),
    rule("diesel", "orm", "Diesel"),
    rule("sea-orm", "orm", "SeaORM"),
    rule("tokio", "runtime", "Tokio"),
];

const PYTHON: [Rule; 5] = [
    rule("django", "framework", "Django"),
    rule("flask", "framework", "Flask"),
    rule("fastapi", "framework", "FastAPI"),
    rule("sqlalchemy", "orm", "SQLAlchemy"),
    rule("celery", "framework", "Celery"),
];

/// Matched as substrings of `go.mod` module paths
const GO: [Rule; 7] = [
    rule("github.com/gin-gonic/gin", "framework", "Gin"),
    rule("github.com/labstack/echo", "framework", "Echo"),
    rule("github.com/gofiber/fiber", "framework", "Fiber"),
    rule("github.com/go-chi/chi", "framework", "Chi"),
    rule("gorm.io/gorm", "orm", "GORM"),
    rule("github.com/jackc/pgx", "database", "PostgreSQL"),
    rule("github.com/sqlc-dev/sqlc", "orm", "sqlc"),
];

const GEMS: [Rule; 2] = [
    rule("rails", "framework", "Rails"),
    rule("sinatra", "framework", "Sinatra"),
];

const COMPOSER: [Rule; 2] = [
    rule("laravel/framework", "framework", "Laravel"),
    rule("symfony/", "framework", "Symfony"),
];

/// Images, matched as substrings of the image name
const IMAGES: [(&str, &str); 5] = [
    ("postgres", "PostgreSQL"),
    ("mysql", "MySQL"),
    ("mariadb", "MariaDB"),
    ("redis", "Redis"),
    ("mongo", "MongoDB"),
];

fn matches(rule: &Rule, dep: &str) -> bool {
    if rule.name.ends_with('/') {
        dep.starts_with(rule.name)
    } else {
        dep == rule.name
    }
}

struct Collector {
    facts: Vec<StackFact>,
}

impl Collector {
    fn add(&mut self, component: &str, value: &str, confidence: f32, evidence: &str) {
        self.facts.push(StackFact {
            component: component.to_owned(),
            value: value.to_owned(),
            confidence,
            evidence: evidence.to_owned(),
        });
    }

    fn deps(&mut self, rules: &[Rule], deps: &[(String, bool)], evidence: &str) {
        for (dep, runtime) in deps {
            for rule in rules.iter().filter(|rule| matches(rule, dep)) {
                let confidence = if *runtime { 0.9 } else { 0.7 };

                self.add(rule.component, rule.value, confidence, evidence);
            }
        }
    }
}

/// Detect the stack of the tree under `root`
///
/// # Errors
///
/// Returns an error when `root` cannot be walked at all
pub fn detect(root: &Path) -> Result<Vec<StackFact>> {
    let mut collector = Collector { facts: Vec::new() };
    let walker = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .max_depth(Some(MAX_DEPTH))
        .sort_by_file_path(Ord::cmp)
        .filter_entry(|entry| {
            !(entry.file_type().is_some_and(|kind| kind.is_dir())
                && SKIP_DIRS.iter().any(|skip| entry.file_name() == *skip))
        })
        .build();

    for entry in walker {
        let entry = entry.map_err(|err| std::io::Error::other(err.to_string()))?;

        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        let name = entry.file_name().to_string_lossy().into_owned();
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_string_lossy()
            .replace('\\', "/");

        read_manifest(entry.path(), &name, &rel, &mut collector);
    }

    Ok(finish(collector.facts))
}

fn read_text(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;

    if meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }

    std::fs::read(path)
        .ok()
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

fn read_manifest(path: &Path, name: &str, rel: &str, out: &mut Collector) {
    match name {
        "package.json" => {
            if let Some(text) = read_text(path) {
                package_json(&text, rel, out);
            }
        }
        "bun.lock" | "bun.lockb" => out.add("runtime", "Bun", 0.9, rel),
        "deno.json" | "deno.jsonc" | "deno.lock" => out.add("runtime", "Deno", 0.9, rel),
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" => {
            out.add("runtime", "Node.js", 0.7, rel);
        }
        "Cargo.toml" => {
            if let Some(text) = read_text(path) {
                cargo_toml(&text, rel, out);
            }
        }
        "pyproject.toml" => {
            if let Some(text) = read_text(path) {
                pyproject(&text, rel, out);
            }
        }
        "requirements.txt" => {
            if let Some(text) = read_text(path) {
                out.add("language", "Python", 0.9, rel);
                let deps: Vec<(String, bool)> = text
                    .lines()
                    .filter_map(requirement_name)
                    .map(|dep| (dep, true))
                    .collect();

                out.deps(&PYTHON, &deps, rel);
            }
        }
        "go.mod" => {
            if let Some(text) = read_text(path) {
                go_mod(&text, rel, out);
            }
        }
        "sqlc.yaml" | "sqlc.yml" | "sqlc.json" => out.add("orm", "sqlc", 0.9, rel),
        "Gemfile" => {
            if let Some(text) = read_text(path) {
                out.add("language", "Ruby", 0.9, rel);
                let deps: Vec<(String, bool)> = GEM_LINE
                    .captures_iter(&text)
                    .map(|found| (found[1].to_owned(), true))
                    .collect();

                out.deps(&GEMS, &deps, rel);
            }
        }
        "composer.json" => {
            if let Some(text) = read_text(path) {
                composer_json(&text, rel, out);
            }
        }
        "pom.xml" => {
            if let Some(text) = read_text(path) {
                out.add("language", "Java", 0.8, rel);

                if text.contains("spring-boot") {
                    out.add("framework", "Spring Boot", 0.9, rel);
                }
            }
        }
        "build.gradle" | "build.gradle.kts" => {
            if let Some(text) = read_text(path) {
                let kotlin = text.contains("kotlin");

                out.add("language", if kotlin { "Kotlin" } else { "Java" }, 0.6, rel);

                if text.contains("spring-boot") {
                    out.add("framework", "Spring Boot", 0.9, rel);
                }
            }
        }
        _ if name == "Dockerfile" || name.starts_with("Dockerfile.") => {
            out.add("deploy", "Docker", 0.9, rel);

            if let Some(text) = read_text(path) {
                images(&text, rel, out);
            }
        }
        _ if is_compose(name) => {
            out.add("deploy", "Docker Compose", 0.9, rel);

            if let Some(text) = read_text(path) {
                images(&text, rel, out);
            }
        }
        _ => {}
    }
}

fn is_compose(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();

    (lower.starts_with("docker-compose") || lower.starts_with("compose"))
        && Path::new(&lower)
            .extension()
            .is_some_and(|ext| ext == "yml" || ext == "yaml")
}

fn package_json(text: &str, rel: &str, out: &mut Collector) {
    let Ok(json) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let mut deps: Vec<(String, bool)> = Vec::new();

    for (key, runtime) in [
        ("dependencies", true),
        ("peerDependencies", true),
        ("devDependencies", false),
    ] {
        if let Some(map) = json[key].as_object() {
            deps.extend(map.keys().map(|name| (name.clone(), runtime)));
        }
    }

    if deps.iter().any(|(name, _)| name == "typescript") {
        out.add("language", "TypeScript", 0.9, rel);
    } else {
        out.add("language", "JavaScript", 0.8, rel);
    }

    out.deps(&NPM, &deps, rel);
}

fn cargo_toml(text: &str, rel: &str, out: &mut Collector) {
    let Ok(value) = text.parse::<toml::Table>() else {
        return;
    };
    let mut deps: Vec<(String, bool)> = Vec::new();
    let mut tables = vec![
        (value.get("dependencies"), true),
        (value.get("dev-dependencies"), false),
        (value.get("build-dependencies"), false),
        (
            value.get("workspace").and_then(|w| w.get("dependencies")),
            true,
        ),
    ];

    if let Some(targets) = value.get("target").and_then(|t| t.as_table()) {
        for target in targets.values() {
            tables.push((target.get("dependencies"), true));
        }
    }

    for (table, runtime) in tables {
        if let Some(table) = table.and_then(|t| t.as_table()) {
            deps.extend(table.keys().map(|name| (name.clone(), runtime)));
        }
    }

    out.add("language", "Rust", 0.95, rel);
    out.deps(&CARGO, &deps, rel);
}

/// Package name at the start of a requirement such as `Django>=4.2; python_version>"3"`
fn requirement_name(line: &str) -> Option<String> {
    let line = line.trim();

    if line.is_empty() || line.starts_with(['#', '-']) {
        return None;
    }

    let end = line
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(line.len());
    let name = line[..end].to_ascii_lowercase().replace('_', "-");

    (!name.is_empty()).then_some(name)
}

fn pyproject(text: &str, rel: &str, out: &mut Collector) {
    let Ok(value) = text.parse::<toml::Table>() else {
        return;
    };
    let mut deps: Vec<(String, bool)> = Vec::new();
    let project = value.get("project");

    if let Some(list) = project
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_array())
    {
        deps.extend(
            list.iter()
                .filter_map(|d| d.as_str())
                .filter_map(requirement_name)
                .map(|name| (name, true)),
        );
    }

    if let Some(groups) = project
        .and_then(|p| p.get("optional-dependencies"))
        .and_then(|d| d.as_table())
    {
        for list in groups.values().filter_map(|g| g.as_array()) {
            deps.extend(
                list.iter()
                    .filter_map(|d| d.as_str())
                    .filter_map(requirement_name)
                    .map(|name| (name, false)),
            );
        }
    }

    if let Some(poetry) = value
        .get("tool")
        .and_then(|t| t.get("poetry"))
        .and_then(|p| p.get("dependencies"))
        .and_then(|d| d.as_table())
    {
        deps.extend(poetry.keys().map(|name| (name.to_ascii_lowercase(), true)));
    }

    out.add("language", "Python", 0.9, rel);
    out.deps(&PYTHON, &deps, rel);
}

fn go_mod(text: &str, rel: &str, out: &mut Collector) {
    out.add("language", "Go", 0.95, rel);

    for line in text.lines() {
        let line = line.trim();

        for rule in &GO {
            if line.starts_with(rule.name) || line.contains(&format!(" {}", rule.name)) {
                let confidence = if line.contains("// indirect") {
                    0.5
                } else {
                    0.9
                };

                out.add(rule.component, rule.value, confidence, rel);
            }
        }
    }
}

fn composer_json(text: &str, rel: &str, out: &mut Collector) {
    let Ok(json) = serde_json::from_str::<Value>(text) else {
        return;
    };
    let mut deps: Vec<(String, bool)> = Vec::new();

    for (key, runtime) in [("require", true), ("require-dev", false)] {
        if let Some(map) = json[key].as_object() {
            deps.extend(map.keys().map(|name| (name.clone(), runtime)));
        }
    }

    out.add("language", "PHP", 0.9, rel);
    out.deps(&COMPOSER, &deps, rel);
}

fn images(text: &str, rel: &str, out: &mut Collector) {
    for found in IMAGE_LINE.captures_iter(text) {
        let image = found[1].to_ascii_lowercase();
        let name = image.rsplit('/').next().unwrap_or(&image);

        for (needle, value) in IMAGES {
            if name.contains(needle) {
                out.add("database", value, 0.8, rel);
            }
        }
    }
}

/// Merge duplicates (best confidence wins, first evidence on a tie) and sort for reports
fn finish(facts: Vec<StackFact>) -> Vec<StackFact> {
    let mut merged: Vec<StackFact> = Vec::new();

    for fact in facts {
        match merged
            .iter_mut()
            .find(|have| have.component == fact.component && have.value == fact.value)
        {
            Some(have) if fact.confidence > have.confidence => *have = fact,
            Some(_) => {}
            None => merged.push(fact),
        }
    }

    let order = |component: &str| {
        COMPONENTS
            .iter()
            .position(|known| *known == component)
            .unwrap_or(COMPONENTS.len())
    };

    merged.sort_by(|a, b| {
        order(&a.component)
            .cmp(&order(&b.component))
            .then(b.confidence.total_cmp(&a.confidence))
            .then_with(|| a.value.cmp(&b.value))
    });

    merged
}

/// Render facts as the Markdown for `05-stack.md`
#[must_use]
pub fn render_markdown(facts: &[StackFact]) -> String {
    let mut out = String::from("# Stack of the original\n\n");

    if facts.is_empty() {
        out.push_str("No stack facts were detected from manifests or lockfiles.\n");

        return out;
    }

    out.push_str("Detected from manifests and lockfiles in the source tree.\n\n");
    out.push_str("| Component | Value | Confidence | Evidence |\n");
    out.push_str("| --- | --- | --- | --- |\n");

    for fact in facts {
        let _ = writeln!(
            out,
            "| {} | {} | {:.2} | {} |",
            cell(&fact.component),
            cell(&fact.value),
            fact.confidence,
            cell(&fact.evidence)
        );
    }

    out
}

fn cell(text: &str) -> String {
    text.replace('|', "\\|").replace('\n', " ")
}

#[cfg(test)]
mod tests {
    use super::{StackFact, detect, render_markdown};

    fn project(files: &[(&str, &str)]) -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();

        for (path, content) in files {
            let full = dir.path().join(path);

            std::fs::create_dir_all(full.parent().unwrap()).unwrap();
            std::fs::write(full, content).unwrap();
        }

        dir
    }

    fn has(facts: &[StackFact], component: &str, value: &str) -> Option<StackFact> {
        facts
            .iter()
            .find(|f| f.component == component && f.value == value)
            .cloned()
    }

    #[test]
    fn next_and_prisma_project() {
        let dir = project(&[
            (
                "package.json",
                r#"{"dependencies":{"next":"15","react":"19","@prisma/client":"6","pg":"8"},
                    "devDependencies":{"typescript":"5","prisma":"6"}}"#,
            ),
            ("bun.lock", ""),
        ]);
        let facts = detect(dir.path()).unwrap();

        assert_eq!(
            has(&facts, "language", "TypeScript").unwrap().evidence,
            "package.json"
        );
        assert!(has(&facts, "framework", "Next.js").is_some());
        assert!(has(&facts, "framework", "React").is_some());
        assert!(has(&facts, "database", "PostgreSQL").is_some());
        assert!(has(&facts, "runtime", "Bun").is_some());

        let prisma = has(&facts, "orm", "Prisma").unwrap();

        assert!(
            (prisma.confidence - 0.9).abs() < f32::EPSILON,
            "runtime dep wins over dev dep"
        );
        assert_eq!(facts.iter().filter(|f| f.value == "Prisma").count(), 1);
    }

    #[test]
    fn cargo_axum_and_sqlx_project() {
        let dir = project(&[(
            "Cargo.toml",
            "[package]\nname = \"widget\"\n[dependencies]\naxum = \"0.8\"\n\
             sqlx = { version = \"0.8\" }\ntokio = \"1\"\n[dev-dependencies]\nwarp = \"0.3\"\n",
        )]);
        let facts = detect(dir.path()).unwrap();

        assert!(has(&facts, "language", "Rust").is_some());
        assert!(has(&facts, "framework", "Axum").is_some());
        assert!(has(&facts, "orm", "SQLx").is_some());
        assert!(has(&facts, "runtime", "Tokio").is_some());
        assert!(has(&facts, "framework", "Warp").unwrap().confidence < 0.8);
    }

    #[test]
    fn go_chi_and_pgx_project() {
        let dir = project(&[(
            "go.mod",
            "module example.com/widget\n\ngo 1.23\n\nrequire (\n\tgithub.com/go-chi/chi/v5 v5.1.0\n\
             \tgithub.com/jackc/pgx/v5 v5.7.0\n)\n",
        )]);
        let facts = detect(dir.path()).unwrap();

        assert!(has(&facts, "language", "Go").is_some());
        assert!(has(&facts, "framework", "Chi").is_some());
        assert!(has(&facts, "database", "PostgreSQL").is_some());
    }

    #[test]
    fn compose_file_names_database_images() {
        let dir = project(&[(
            "deploy/docker-compose.yml",
            "services:\n  db:\n    image: postgres:16\n  cache:\n    image: \"redis:7\"\n  web:\n    image: ghcr.io/example/widget:1\n",
        )]);
        let facts = detect(dir.path()).unwrap();

        assert_eq!(
            has(&facts, "database", "PostgreSQL").unwrap().evidence,
            "deploy/docker-compose.yml"
        );
        assert!(has(&facts, "database", "Redis").is_some());
        assert!(has(&facts, "deploy", "Docker Compose").is_some());
        assert!(has(&facts, "database", "MongoDB").is_none());
    }

    #[test]
    fn other_ecosystems() {
        let dir = project(&[
            (
                "api/requirements.txt",
                "Django>=4.2\ncelery[redis]==5\n# note\nsqlalchemy\n",
            ),
            (
                "blog/Gemfile",
                "source 'https://rubygems.org'\ngem 'rails', '~> 7'\n",
            ),
            (
                "shop/composer.json",
                r#"{"require":{"laravel/framework":"^11","symfony/console":"^7"}}"#,
            ),
            (
                "svc/pom.xml",
                "<parent><artifactId>spring-boot-starter-parent</artifactId></parent>",
            ),
            ("Dockerfile", "FROM mongo:7\n"),
        ]);
        let facts = detect(dir.path()).unwrap();

        for (component, value) in [
            ("language", "Python"),
            ("framework", "Django"),
            ("framework", "Celery"),
            ("orm", "SQLAlchemy"),
            ("framework", "Rails"),
            ("framework", "Laravel"),
            ("framework", "Symfony"),
            ("framework", "Spring Boot"),
            ("database", "MongoDB"),
            ("deploy", "Docker"),
        ] {
            assert!(
                has(&facts, component, value).is_some(),
                "{component} {value}"
            );
        }
    }

    #[test]
    fn dependency_folders_are_skipped_and_empty_trees_are_empty() {
        let dir = project(&[(
            "node_modules/next/package.json",
            r#"{"dependencies":{"express":"4"}}"#,
        )]);

        assert_eq!(detect(dir.path()).unwrap().len(), 0);
        assert!(render_markdown(&[]).contains("No stack facts"));
    }

    #[test]
    fn renders_a_markdown_table() {
        let facts = vec![StackFact {
            component: "framework".to_owned(),
            value: "A|B".to_owned(),
            confidence: 0.9,
            evidence: "package.json".to_owned(),
        }];
        let text = render_markdown(&facts);

        assert!(text.contains("| Component | Value | Confidence | Evidence |"));
        assert!(text.contains("| framework | A\\|B | 0.90 | package.json |"));
    }

    #[test]
    fn facts_are_ordered_by_component_then_confidence() {
        let dir = project(&[(
            "package.json",
            r#"{"dependencies":{"react":"19","pg":"8"},"devDependencies":{"vue":"3"}}"#,
        )]);
        let facts = detect(dir.path()).unwrap();
        let order: Vec<&str> = facts.iter().map(|f| f.value.as_str()).collect();

        assert_eq!(order, ["JavaScript", "React", "Vue", "PostgreSQL"]);
    }
}
