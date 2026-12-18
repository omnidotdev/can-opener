//! Dependency check: the rebuild must not depend on the package it reimplements
//!
//! When the original is a package (its root manifest names one), the rebuild's manifests are
//! read and any dependency on that package fails the audit. Names are compared the way each
//! registry compares them: npm names lowercase, crate names with `_` equal to `-`, Python names
//! with runs of `-`, `_`, and `.` equal, and Go module paths by prefix

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

/// Manifest file names read in the rebuild
pub const MANIFESTS: [&str; 4] = ["package.json", "Cargo.toml", "pyproject.toml", "go.mod"];

/// One dependency of the rebuild on the original's package
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DependencyHit {
    /// Rebuild manifest, relative to the build folder
    pub manifest: String,
    /// The dependency as written there
    pub dependency: String,
}

/// The result of the dependency check
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DependencyReport {
    /// Whether the original is a package at all
    pub original_is_package: bool,
    /// Packages the original publishes under, checked against the rebuild's manifests
    pub original_packages: usize,
    /// Rebuild manifests read, relative to the build folder
    pub manifests: Vec<String>,
    /// Dependencies read across those manifests
    pub dependencies_checked: usize,
    /// Dependencies on the original's packages
    pub hits: Vec<DependencyHit>,
    /// Rebuild manifests that were found but could not be parsed, so their dependencies are
    /// unknown (this fails the check)
    #[serde(default)]
    pub unreadable: Vec<String>,
}

impl DependencyReport {
    /// Whether the dependency check passed
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.hits.is_empty() && self.unreadable.is_empty()
    }
}

/// Which registry a name belongs to
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Registry {
    /// npm
    Npm,
    /// crates.io
    Crates,
    /// `PyPI`
    Pypi,
    /// Go modules
    Go,
}

/// A package: registry and normalized name
pub type Package = (Registry, String);

fn normalize(registry: Registry, name: &str) -> String {
    let name = name.trim();

    match registry {
        Registry::Npm | Registry::Go => name.to_lowercase(),
        Registry::Crates => name.to_lowercase().replace('_', "-"),
        Registry::Pypi => {
            let mut out = String::new();

            for ch in name.to_lowercase().chars() {
                if matches!(ch, '-' | '_' | '.') {
                    if !out.ends_with('-') {
                        out.push('-');
                    }
                } else {
                    out.push(ch);
                }
            }

            out
        }
    }
}

/// Packages the original publishes under, from the manifests at the root of its source and from
/// its workspace members (npm, bun, and pnpm workspaces, Cargo workspace members, and `go.work`
/// modules)
#[must_use]
pub fn original_packages(source: &Path) -> BTreeSet<Package> {
    let mut found = BTreeSet::new();

    manifest_packages(source, &mut found);

    for member in workspace_members(source) {
        manifest_packages(&member, &mut found);
    }

    found
}

/// The packages named by the manifests directly in `dir`
fn manifest_packages(dir: &Path, found: &mut BTreeSet<Package>) {
    let mut add = |registry, name: &str| {
        let normal = normalize(registry, name);

        if !normal.is_empty() {
            found.insert((registry, normal));
        }
    };

    if let Some(text) = super::leak::read_small(&dir.join("package.json"))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(name) = value["name"].as_str()
    {
        add(Registry::Npm, name);
    }

    if let Some(table) = read_toml(&dir.join("Cargo.toml"))
        && let Some(name) = table
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
    {
        add(Registry::Crates, name);
    }

    if let Some(table) = read_toml(&dir.join("pyproject.toml")) {
        let project = table.get("project").and_then(|project| project.get("name"));
        let poetry = table
            .get("tool")
            .and_then(|tool| tool.get("poetry"))
            .and_then(|poetry| poetry.get("name"));

        for name in [project, poetry]
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
        {
            add(Registry::Pypi, name);
        }
    }

    if let Some(text) = super::leak::read_small(&dir.join("go.mod"))
        && let Some(module) = go_module(&text)
    {
        add(Registry::Go, &module);
    }
}

/// Most workspace member folders read
const MAX_MEMBERS: usize = 2000;

/// The member folders the root manifests of `source` list
fn workspace_members(source: &Path) -> Vec<PathBuf> {
    let mut patterns: Vec<String> = Vec::new();

    if let Some(text) = super::leak::read_small(&source.join("package.json"))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
    {
        let list = value["workspaces"]
            .as_array()
            .or_else(|| value["workspaces"]["packages"].as_array());

        patterns.extend(
            list.into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .map(str::to_owned),
        );
    }

    if let Some(text) = super::leak::read_small(&source.join("pnpm-workspace.yaml"))
        && let Ok(value) = serde_norway::from_str::<serde_json::Value>(&text)
    {
        patterns.extend(
            value["packages"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str())
                .map(str::to_owned),
        );
    }

    if let Some(table) = read_toml(&source.join("Cargo.toml")) {
        patterns.extend(
            table
                .get("workspace")
                .and_then(|workspace| workspace.get("members"))
                .and_then(toml::Value::as_array)
                .into_iter()
                .flatten()
                .filter_map(toml::Value::as_str)
                .map(str::to_owned),
        );
    }

    if let Some(text) = super::leak::read_small(&source.join("go.work")) {
        patterns.extend(go_work_uses(&text));
    }

    let mut members = BTreeSet::new();

    for pattern in patterns.iter().filter(|pattern| !pattern.starts_with('!')) {
        for dir in expand(source, pattern.trim_start_matches("./")) {
            if members.len() >= MAX_MEMBERS {
                break;
            }

            members.insert(dir);
        }
    }

    members.into_iter().collect()
}

/// The directories of the `use` directives in a `go.work` file
fn go_work_uses(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut in_block = false;

    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();

        if line.starts_with("use (") || line == "use(" {
            in_block = true;
        } else if in_block && line == ")" {
            in_block = false;
        } else if in_block {
            out.extend(
                line.split_whitespace()
                    .next()
                    .map(|d| d.trim_matches('"').to_owned()),
            );
        } else if let Some(dir) = line.strip_prefix("use ") {
            out.extend(
                dir.split_whitespace()
                    .next()
                    .map(|d| d.trim_matches('"').to_owned()),
            );
        }
    }

    out
}

/// Whether `name` matches `pattern`, where `*` matches any run of characters and `?` any one
fn wildcard(pattern: &[char], name: &[char]) -> bool {
    match (pattern.first(), name.first()) {
        (None, None) => true,
        (Some('*'), _) => {
            wildcard(&pattern[1..], name) || (!name.is_empty() && wildcard(pattern, &name[1..]))
        }
        (Some('?'), Some(_)) => wildcard(&pattern[1..], &name[1..]),
        (Some(a), Some(b)) if a == b => wildcard(&pattern[1..], &name[1..]),
        _ => false,
    }
}

/// Sub-folders of `dir` (links are not followed; dependency and metadata folders are skipped)
fn child_dirs(dir: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };

    entries
        .flatten()
        .filter(|entry| {
            entry.file_type().is_ok_and(|kind| kind.is_dir())
                && !matches!(
                    entry.file_name().to_str(),
                    Some("node_modules" | ".git" | "target")
                )
        })
        .map(|entry| entry.path())
        .collect()
}

/// The folders under `root` that a workspace glob names (`packages/*`, `crates/**`, `apps/web`)
fn expand(root: &Path, pattern: &str) -> Vec<PathBuf> {
    let mut current = vec![root.to_path_buf()];

    for segment in pattern
        .split('/')
        .filter(|segment| !segment.is_empty() && *segment != ".")
    {
        let mut next = Vec::new();

        if segment == "**" {
            // Every folder below, to a depth that covers real layouts
            let mut layer = current.clone();

            next.extend(current.iter().cloned());

            for _ in 0..6 {
                layer = layer.iter().flat_map(|dir| child_dirs(dir)).collect();
                next.extend(layer.iter().cloned());

                if next.len() > MAX_MEMBERS {
                    break;
                }
            }
        } else if segment.contains(['*', '?']) {
            let pattern: Vec<char> = segment.chars().collect();

            for dir in &current {
                for child in child_dirs(dir) {
                    let name: Vec<char> = child
                        .file_name()
                        .and_then(|name| name.to_str())
                        .unwrap_or("")
                        .chars()
                        .collect();

                    if wildcard(&pattern, &name) {
                        next.push(child);
                    }
                }
            }
        } else {
            for dir in &current {
                let child = dir.join(segment);

                if std::fs::symlink_metadata(&child).is_ok_and(|meta| meta.is_dir()) {
                    next.push(child);
                }
            }
        }

        current = next;
    }

    current.retain(|dir| dir != root);

    current
}

fn read_toml(path: &Path) -> Option<toml::Table> {
    toml::from_str(&super::leak::read_small(path)?).ok()
}

fn go_module(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find_map(|line| line.strip_prefix("module "))
        .map(|module| module.trim().trim_matches('"').to_owned())
}

/// Dependencies a manifest declares: `(registry, name as written)`; `None` when the manifest
/// does not parse
fn declared(name: &str, text: &str) -> Option<Vec<(Registry, String)>> {
    let file = name.rsplit('/').next().unwrap_or(name);

    match file {
        "package.json" => npm_dependencies(text),
        "Cargo.toml" => cargo_dependencies(text),
        "pyproject.toml" => pyproject_dependencies(text),
        "go.mod" => Some(go_dependencies(text)),
        _ if is_requirements(file) => Some(
            text.lines()
                .filter_map(requirement_name)
                .map(|name| (Registry::Pypi, name))
                .collect(),
        ),
        _ => Some(Vec::new()),
    }
}

fn is_requirements(file: &str) -> bool {
    file.starts_with("requirements")
        && Path::new(file)
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("txt"))
}

fn npm_dependencies(text: &str) -> Option<Vec<(Registry, String)>> {
    let value = serde_json::from_str::<serde_json::Value>(text).ok()?;
    let mut out = Vec::new();

    for section in [
        "dependencies",
        "devDependencies",
        "peerDependencies",
        "optionalDependencies",
    ] {
        let Some(map) = value[section].as_object() else {
            continue;
        };

        for (name, version) in map {
            out.push((Registry::Npm, name.clone()));

            // `"alias": "npm:real-name@1"` depends on `real-name`
            if let Some(real) = version.as_str().and_then(|v| v.strip_prefix("npm:")) {
                let real = real
                    .rsplit_once('@')
                    .filter(|(head, _)| !head.is_empty())
                    .map_or(real, |(head, _)| head);

                out.push((Registry::Npm, real.to_owned()));
            }
        }
    }

    Some(out)
}

fn collect_cargo(value: &toml::Value, out: &mut Vec<(Registry, String)>) {
    let Some(table) = value.as_table() else {
        return;
    };

    for (key, inner) in table {
        if matches!(
            key.as_str(),
            "dependencies" | "dev-dependencies" | "build-dependencies"
        ) {
            let Some(deps) = inner.as_table() else {
                continue;
            };

            for (name, spec) in deps {
                let renamed = spec.get("package").and_then(toml::Value::as_str);

                out.push((Registry::Crates, renamed.unwrap_or(name).to_owned()));
            }
        } else {
            collect_cargo(inner, out);
        }
    }
}

fn cargo_dependencies(text: &str) -> Option<Vec<(Registry, String)>> {
    let table = toml::from_str::<toml::Table>(text).ok()?;
    let mut out = Vec::new();

    // Covers `[dependencies]`, `[target.*.dependencies]`, and `[workspace.dependencies]`
    collect_cargo(&toml::Value::Table(table), &mut out);

    Some(out)
}

fn requirement_name(line: &str) -> Option<String> {
    let line = line.split('#').next()?.trim();

    if line.is_empty() || line.starts_with('-') {
        return None;
    }

    let end = line
        .find(|c: char| !(c.is_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(line.len());
    let name = &line[..end];

    (!name.is_empty()).then(|| name.to_owned())
}

fn pyproject_dependencies(text: &str) -> Option<Vec<(Registry, String)>> {
    let table = toml::from_str::<toml::Table>(text).ok()?;
    let mut out = Vec::new();
    let mut lists: Vec<&toml::Value> = Vec::new();

    if let Some(project) = table.get("project") {
        lists.extend(project.get("dependencies"));

        if let Some(optional) = project
            .get("optional-dependencies")
            .and_then(toml::Value::as_table)
        {
            lists.extend(optional.values());
        }
    }

    if let Some(groups) = table
        .get("dependency-groups")
        .and_then(toml::Value::as_table)
    {
        lists.extend(groups.values());
    }

    for list in lists {
        for entry in list
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(toml::Value::as_str)
        {
            if let Some(name) = requirement_name(entry) {
                out.push((Registry::Pypi, name));
            }
        }
    }

    if let Some(poetry) = table.get("tool").and_then(|tool| tool.get("poetry")) {
        for section in ["dependencies", "dev-dependencies"] {
            for name in poetry
                .get(section)
                .and_then(toml::Value::as_table)
                .into_iter()
                .flat_map(toml::map::Map::keys)
            {
                out.push((Registry::Pypi, name.clone()));
            }
        }
    }

    Some(out)
}

fn go_dependencies(text: &str) -> Vec<(Registry, String)> {
    let mut out = Vec::new();
    let mut in_block = false;

    for line in text.lines() {
        let line = line.split("//").next().unwrap_or("").trim();

        if line.starts_with("require (") || line.starts_with("require(") {
            in_block = true;
        } else if in_block && line == ")" {
            in_block = false;
        } else {
            let entry = if in_block {
                Some(line)
            } else {
                line.strip_prefix("require ")
            };

            if let Some(module) = entry.and_then(|entry| entry.split_whitespace().next()) {
                out.push((Registry::Go, module.to_owned()));
            }
        }
    }

    out
}

/// Whether `dependency` is `package` (a Go dependency also counts when it is under the module)
fn is_package(registry: Registry, dependency: &str, package: &str) -> bool {
    let normal = normalize(registry, dependency);

    normal == package
        || (registry == Registry::Go
            && normal
                .strip_prefix(package)
                .is_some_and(|rest| rest.starts_with('/')))
}

/// Check the rebuild's manifests against the original's packages
///
/// `manifests` are `(path, text)` pairs of every file in the build folder (non-manifests are
/// ignored)
#[must_use]
pub fn check<P: AsRef<str>, T: AsRef<str>>(
    packages: &BTreeSet<(Registry, String)>,
    manifests: &[(P, T)],
) -> DependencyReport {
    let mut report = DependencyReport {
        original_is_package: !packages.is_empty(),
        original_packages: packages.len(),
        ..DependencyReport::default()
    };

    for (path, text) in manifests {
        let (path, text): (&str, &str) = (path.as_ref(), text.as_ref());
        let file = path.rsplit('/').next().unwrap_or(path);

        if !MANIFESTS.contains(&file) && !is_requirements(file) {
            continue;
        }

        report.manifests.push(path.to_owned());

        let Some(found) = declared(path, text) else {
            report.unreadable.push(path.to_owned());

            continue;
        };

        for (registry, name) in found {
            report.dependencies_checked += 1;

            if packages
                .iter()
                .any(|(kind, package)| *kind == registry && is_package(registry, &name, package))
            {
                report.hits.push(DependencyHit {
                    manifest: path.to_owned(),
                    dependency: name,
                });
            }
        }
    }

    report.manifests.sort();
    report.unreadable.sort();
    report.hits.sort_by(|a, b| {
        a.manifest
            .cmp(&b.manifest)
            .then_with(|| a.dependency.cmp(&b.dependency))
    });

    report
}

#[cfg(test)]
mod tests {
    use super::{check, original_packages};

    fn manifests(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files
            .iter()
            .map(|(path, text)| ((*path).to_owned(), (*text).to_owned()))
            .collect()
    }

    fn source_with(files: &[(&str, &str)]) -> std::collections::BTreeSet<super::Package> {
        let dir = tempfile::tempdir().unwrap();

        for (name, text) in files {
            std::fs::write(dir.path().join(name), text).unwrap();
        }

        original_packages(dir.path())
    }

    #[test]
    fn package_names_come_from_the_root_manifests() {
        let packages = source_with(&[
            ("package.json", r#"{"name": "@acme/Gizmo"}"#),
            ("Cargo.toml", "[package]\nname = \"gizmo_core\"\n"),
            ("pyproject.toml", "[project]\nname = \"Gizmo.Py\"\n"),
            ("go.mod", "module example.com/acme/gizmo\n\ngo 1.22\n"),
        ]);

        assert_eq!(packages.len(), 4, "{packages:?}");
    }

    #[test]
    fn an_npm_dependency_on_the_original_fails() {
        let packages = source_with(&[("package.json", r#"{"name": "gizmo"}"#)]);
        let direct = check(
            &packages,
            &manifests(&[(
                "package.json",
                r#"{"dependencies": {"left-pad": "1", "Gizmo": "^2"}}"#,
            )]),
        );
        let alias = check(
            &packages,
            &manifests(&[(
                "web/package.json",
                r#"{"devDependencies": {"x": "npm:gizmo@1.0.0"}}"#,
            )]),
        );
        let clean = check(
            &packages,
            &manifests(&[("package.json", r#"{"dependencies": {"gizmo-lite": "1"}}"#)]),
        );

        assert!(!direct.passed());
        assert_eq!(direct.hits[0].manifest, "package.json");
        assert!(!alias.passed());
        assert!(clean.passed());
        assert_eq!(clean.dependencies_checked, 1);
    }

    #[test]
    fn cargo_dependencies_match_across_dashes_and_renames() {
        let packages = source_with(&[("Cargo.toml", "[package]\nname = \"gizmo-core\"\n")]);
        let manifest = "[dependencies]\nserde = \"1\"\ngizmo_core = \"0.3\"\n";
        let renamed = "[target.'cfg(unix)'.dependencies]\nx = { package = \"gizmo-core\", version = \"1\" }\n";
        let workspace = "[workspace.dependencies]\ngizmo-core = \"1\"\n";

        assert_eq!(
            check(&packages, &manifests(&[("Cargo.toml", manifest)]))
                .hits
                .len(),
            1
        );
        assert_eq!(
            check(&packages, &manifests(&[("crates/a/Cargo.toml", renamed)]))
                .hits
                .len(),
            1
        );
        assert_eq!(
            check(&packages, &manifests(&[("Cargo.toml", workspace)]))
                .hits
                .len(),
            1
        );
        assert!(
            check(
                &packages,
                &manifests(&[("Cargo.toml", "[dependencies]\nserde = \"1\"\n")])
            )
            .passed()
        );
    }

    #[test]
    fn python_requirements_and_pyproject_match_loosely() {
        let packages = source_with(&[("pyproject.toml", "[project]\nname = \"gizmo-tool\"\n")]);
        let requirements = "# deps\nrequests>=2\nGizmo_Tool[extra]==1.0  # pinned\n-r other.txt\n";
        let pyproject = "[project]\ndependencies = [\"gizmo.tool>=1\", \"httpx\"]\n";

        assert_eq!(
            check(&packages, &manifests(&[("requirements.txt", requirements)]))
                .hits
                .len(),
            1
        );
        assert_eq!(
            check(&packages, &manifests(&[("pyproject.toml", pyproject)]))
                .hits
                .len(),
            1
        );
        assert!(
            check(
                &packages,
                &manifests(&[("requirements-dev.txt", "pytest\n")])
            )
            .passed()
        );
    }

    #[test]
    fn go_modules_match_by_prefix() {
        let packages = source_with(&[("go.mod", "module example.com/acme/gizmo\n")]);
        let block = "module example.com/me/mine\n\nrequire (\n\texample.com/acme/gizmo/v2 v2.1.0\n\tgolang.org/x/text v0.3.0 // indirect\n)\n";
        let single = "module m\n\nrequire example.com/acme/gizmo v1.0.0\n";
        let other = "module m\n\nrequire example.com/acme/gizmo-extras v1.0.0\n";

        assert_eq!(
            check(&packages, &manifests(&[("go.mod", block)]))
                .hits
                .len(),
            1
        );
        assert_eq!(
            check(&packages, &manifests(&[("go.mod", single)]))
                .hits
                .len(),
            1
        );
        assert!(check(&packages, &manifests(&[("go.mod", other)])).passed());
    }

    #[test]
    fn an_original_that_is_no_package_passes_and_says_so() {
        let report = check(
            &source_with(&[]),
            &manifests(&[("package.json", r#"{"dependencies": {"a": "1"}}"#)]),
        );

        assert!(report.passed());
        assert!(!report.original_is_package);
        assert_eq!(report.manifests, ["package.json"]);
    }

    #[test]
    fn workspace_members_are_packages_of_the_original() {
        let dir = tempfile::tempdir().unwrap();
        let put = |name: &str, text: &str| {
            let path = dir.path().join(name);

            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };

        put(
            "package.json",
            r#"{"name": "root-app", "workspaces": {"packages": ["packages/*", "apps/web"]}}"#,
        );
        put("packages/a/package.json", r#"{"name": "@o/a"}"#);
        put("packages/b/package.json", r#"{"name": "@o/b"}"#);
        put("apps/web/package.json", r#"{"name": "@o/web"}"#);
        put("elsewhere/package.json", r#"{"name": "@o/not-listed"}"#);
        put("pnpm-workspace.yaml", "packages:\n  - 'tools/**'\n");
        put("tools/x/y/package.json", r#"{"name": "@o/deep"}"#);
        put("Cargo.toml", "[workspace]\nmembers = [\"crates/*\"]\n");
        put("crates/one/Cargo.toml", "[package]\nname = \"one_crate\"\n");
        put(
            "go.work",
            "go 1.22\nuse (\n\t./svc/api\n\t./svc/web\n)\nuse ./lib\n",
        );
        put("svc/api/go.mod", "module example.com/o/api\n");
        put("lib/go.mod", "module example.com/o/lib\n");

        let found: Vec<String> = original_packages(dir.path())
            .into_iter()
            .map(|(_, name)| name)
            .collect();

        for name in [
            "root-app",
            "@o/a",
            "@o/b",
            "@o/web",
            "@o/deep",
            "one-crate",
            "example.com/o/api",
            "example.com/o/lib",
        ] {
            assert!(found.iter().any(|f| f == name), "{name} in {found:?}");
        }

        assert!(!found.iter().any(|f| f == "@o/not-listed"));
    }

    #[test]
    fn a_manifest_that_does_not_parse_is_reported() {
        let report = check(
            &source_with(&[("package.json", r#"{"name": "widget"}"#)]),
            &manifests(&[("package.json", "{ nope"), ("Cargo.toml", "[package")]),
        );

        assert_eq!(report.unreadable, ["Cargo.toml", "package.json"]);
        assert!(!report.passed());
    }
}
