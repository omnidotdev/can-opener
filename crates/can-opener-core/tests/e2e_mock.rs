//! End-to-end runs of the whole pipeline with scripted models, a fake sandbox, and a fake host
//!
//! Nothing here needs Docker, Chromium, the network, or an API key. Scout is replaced by a report
//! written by hand and the fixture copied into `study/source`; Study (repo flavor), Filter,
//! Build, Verify, and Audit run for real against the scripted models. The fixtures live in
//! `tests/fixtures/targets/`

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use can_opener_core::audit;
use can_opener_core::audit::leak::LeakKind;
use can_opener_core::license::LicenseKind;
use can_opener_core::model::mock::ScriptedProvider;
use can_opener_core::model::{ModelConfig, Reply};
use can_opener_core::run::{Run, RunOptions, RunState, Stage};
use can_opener_core::sandbox::ExecResult;
use can_opener_core::stages::audit as audit_stage;
use can_opener_core::stages::build::manifest::AppManifest;
use can_opener_core::stages::build::{
    BuildSandbox, SandboxFactory, approve_review, run as run_build,
};
use can_opener_core::stages::scout::{LicenseInfo, ScoutReport};
use can_opener_core::stages::spec::SECTIONS;
use can_opener_core::stages::stacks::{ResolvedStack, StackChoice};
use can_opener_core::stages::verify::host::{
    HostRequest, HostResponse, HostState, HttpRun, ImporterPlan, ImporterRun, RebuildHost,
};
use can_opener_core::stages::{filter, study, verify};
use can_opener_core::target::Target;
use can_opener_core::terms::{Acceptance, Attestation, AttestationKind, TERMS_VERSION};
use can_opener_core::{Error, Result};
use serde_json::{Value, json};

const CANARIES: [&str; 2] = ["CANARY-CODE-7f3a", "CANARY-TEXT-91bc"];

/// A fixture target and the scripted material that goes with it
struct Case {
    /// Folder under `tests/fixtures/targets/`
    fixture: &'static str,
    location: &'static str,
    /// The original's name, which the clean output must never carry
    name: &'static str,
    open_source: bool,
    features: &'static [(&'static str, &'static str, &'static str)],
    /// Files the scripted Build writes, as `(path, content)`
    app: &'static [(&'static str, &'static str)],
    service: bool,
}

const NOTES: Case = Case {
    fixture: "notes-web",
    location: "https://example.com/zorbo/quillpad",
    name: "Quillpad",
    open_source: false,
    features: &[
        (
            "F1",
            "Add a note",
            "a new note is stored and returned with an id",
        ),
        ("F2", "List notes", "every stored note appears in the list"),
        (
            "F3",
            "Search notes",
            "only notes whose title matches are listed",
        ),
        (
            "F4",
            "Export as CSV",
            "the export has a header row and one row per note",
        ),
    ],
    app: &[
        (
            "src/app.ts",
            "class Shelf {\n  private rows: string[][] = [];\n  push(title: string) {\n    \
             this.rows.push([String(this.rows.length + 1), title]);\n  }\n  dump() {\n    \
             let out = 'id;title\\n';\n    for (const r of this.rows) out += r.join(';') + '\\n';\n    \
             return out;\n  }\n}\n\
             const shelf = new Shelf();\n\
             export function route(path: string): number {\n  switch (path) {\n    \
             case '/health':\n      return 200;\n    case '/csv':\n      shelf.dump();\n      return 200;\n    \
             default:\n      return 404;\n  }\n}\n",
        ),
        ("tests/f1.test.ts", "test('F1 adds a note', () => {});\n"),
        ("tests/f2.test.ts", "test('F2 lists notes', () => {});\n"),
        ("tests/f3.test.ts", "test('F3 searches notes', () => {});\n"),
        ("tests/f4.test.ts", "test('F4 exports csv', () => {});\n"),
        (
            "can-opener.json",
            "{\"start_cmd\":\"bun src/app.ts\",\"port\":3000,\"health_path\":\"/health\"}\n",
        ),
    ],
    service: true,
};

const TALLY: Case = Case {
    fixture: "tally-repo",
    location: "https://example.com/zorbo/tallyfold",
    name: "Tallyfold",
    open_source: true,
    features: &[
        (
            "F1",
            "Group and count",
            "equal values are grouped with their counts",
        ),
        ("F2", "Add numbers", "an empty list adds up to zero"),
        (
            "F3",
            "Most common value",
            "an empty list has no most common value",
        ),
    ],
    app: &[
        (
            "src/index.ts",
            "export const grouped = <T>(xs: T[]) =>\n  xs.reduce((m, x) => m.set(x, (m.get(x) ?? 0) + 1), new Map<T, number>());\n\
             export const sumAll = (xs: number[]) => xs.reduce((a, b) => a + b, 0);\n\
             export const mostCommon = <T>(xs: T[]) =>\n  [...grouped(xs)].sort((a, b) => b[1] - a[1])[0]?.[0];\n",
        ),
        ("tests/f1.test.ts", "test('F1 groups', () => {});\n"),
        ("tests/f2.test.ts", "test('F2 sums', () => {});\n"),
        (
            "tests/f3.test.ts",
            "test('F3 picks the top value', () => {});\n",
        ),
    ],
    service: false,
};

/// What the scripted Build adds, or how a scripted stage misbehaves
#[derive(Clone, Copy, PartialEq, Eq)]
enum Variant {
    Clean,
    /// Filter copies a planted marker into the clean spec, every round
    LeakySpec,
    /// Build re-encodes the fixture icon into the rebuild
    CopiedIcon,
}

// Fixtures and the run

fn fixture_dir(case: &Case) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/targets")
        .join(case.fixture)
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();

    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        let target = to.join(entry.file_name());

        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

/// A run with Scout done: its report written by hand and the fixture standing in for the fetched
/// source
fn start(out: &Path, case: &Case) -> Run {
    let options = RunOptions {
        new_name: "gizmo".to_owned(),
        license: "Apache-2.0".to_owned(),
        stack: StackChoice::Profile {
            id: "typescript".to_owned(),
        },
        toggles: Vec::new(),
        sample_export: None,
        model: ModelConfig::default(),
        extra_forbidden_names: Vec::new(),
        canaries: CANARIES.map(str::to_owned).to_vec(),
        allowed_names: Vec::new(),
        allow_partial_leak_corpus: false,
        max_build_tokens: None,
        max_original_requests: None,
    };
    let acceptance = Acceptance {
        version: TERMS_VERSION.to_owned(),
        accepted_at: "2026-12-17T00:00:00Z".to_owned(),
    };
    let mut kinds = vec![Attestation::confirm(AttestationKind::Standard)];

    if case.open_source {
        kinds.push(Attestation::confirm(AttestationKind::OpenSourceTarget));
    }

    let state = RunState::new(
        Target::Repo {
            location: case.location.to_owned(),
        },
        options,
        kinds,
        &acceptance,
    );
    let mut run = Run::create_new(out, state).unwrap();
    let report = ScoutReport {
        license: LicenseInfo {
            id: case.open_source.then(|| "MIT".to_owned()),
            source: None,
            kind: if case.open_source {
                LicenseKind::OpenSource
            } else {
                LicenseKind::ProprietaryOrUnknown
            },
        },
        is_open_source: case.open_source,
        alternatives: Vec::new(),
        forks: Vec::new(),
        warnings: Vec::new(),
    };

    std::fs::write(
        run.dir(Stage::Scout).unwrap().join("report.json"),
        serde_json::to_vec(&report).unwrap(),
    )
    .unwrap();
    copy_tree(
        &fixture_dir(case),
        &run.dir(Stage::Study).unwrap().join("source"),
    );
    run.mark_done(Stage::Scout).unwrap();

    run
}

// Scripted models

fn write_section(id: usize, section: &str, content: &str) -> (String, String, Value) {
    (
        format!("w{id}"),
        "write_spec_section".to_owned(),
        json!({ "section": section, "mode": "replace", "content": content }),
    )
}

fn features_text(case: &Case) -> String {
    case.features
        .iter()
        .map(|(id, title, accept)| {
            format!(
                "## {id}: {title}\nWhat the feature does, in plain words.\nAcceptance: {accept}\n"
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The spec as one model writes it; the raw one still names the original
fn spec_writes(case: &Case, raw: bool, leak: bool) -> Vec<(String, String, Value)> {
    SECTIONS
        .iter()
        .enumerate()
        .map(|(i, section)| {
            let mut text = match *section {
                "10-features.md" => features_text(case),
                "00-overview.md" if raw => format!(
                    "A small program, known as {} in the wild, that people use every day.\n",
                    case.name
                ),
                _ => {
                    "Plain description of how this part behaves for a person using it.\n".to_owned()
                }
            };

            if leak && *section == "20-flows.md" {
                text.push_str("Copied line: ");
                text.push_str(CANARIES[1]);
                text.push('\n');
            }

            write_section(i, section, &text)
        })
        .collect()
}

fn study_script(case: &Case) -> Vec<Reply> {
    vec![
        Reply::tool_uses(spec_writes(case, true, false)),
        Reply::text("Raw spec written."),
    ]
}

fn read_raw() -> Vec<(String, String, Value)> {
    SECTIONS
        .iter()
        .enumerate()
        .map(|(i, section)| {
            (
                format!("r{i}"),
                "read_raw_section".to_owned(),
                json!({ "section": section }),
            )
        })
        .collect()
}

fn filter_script(case: &Case, variant: Variant) -> Vec<Reply> {
    let leaky = variant == Variant::LeakySpec;
    let mut calls = read_raw();

    calls.extend(spec_writes(case, false, leaky));

    let mut script = vec![Reply::tool_uses(calls), Reply::text("Rewritten.")];

    if leaky {
        // Three fix rounds, and the agent copies the marker again every time
        for round in 0..3 {
            script.push(Reply::tool_uses(
                spec_writes(case, false, true)
                    .into_iter()
                    .filter(|(_, _, input)| input["section"] == "20-flows.md")
                    .map(|(_, name, input)| (format!("fix{round}"), name, input))
                    .collect(),
            ));
            script.push(Reply::text("Fixed."));
        }
    }

    script
}

fn read_spec() -> Vec<(String, String, Value)> {
    SECTIONS
        .iter()
        .enumerate()
        .map(|(i, section)| {
            (
                format!("s{i}"),
                "read_spec_section".to_owned(),
                json!({ "section": section }),
            )
        })
        .collect()
}

fn build_script(case: &Case, variant: Variant) -> Vec<Reply> {
    let mut calls: Vec<(String, String, Value)> = case
        .app
        .iter()
        .enumerate()
        .map(|(i, (path, content))| {
            (
                format!("f{i}"),
                "write_file".to_owned(),
                json!({ "path": path, "content": content, "mode": "replace" }),
            )
        })
        .collect();

    calls.push((
        "install".to_owned(),
        "run".to_owned(),
        json!({ "command": "bun install" }),
    ));

    if variant == Variant::CopiedIcon {
        calls.push((
            "scaffold".to_owned(),
            "run".to_owned(),
            json!({ "command": "bun run scaffold" }),
        ));
    }

    vec![
        Reply::tool_uses(read_spec()),
        Reply::tool_uses(calls),
        Reply::text("Built it."),
    ]
}

fn verify_script(case: &Case) -> Vec<Reply> {
    let calls = case
        .features
        .iter()
        .map(|(id, title, _)| {
            let (method, path, status) = match *title {
                "Add a note" => ("POST", "/api/notes", 201),
                "Export as CSV" => ("GET", "/csv", 200),
                _ => ("GET", "/api/notes", 200),
            };

            (
                format!("sc-{id}"),
                "write_scenario".to_owned(),
                json!({
                    "id": format!("{id}-behaves"),
                    "feature": id,
                    "rebuild_only": method != "GET",
                    "steps": [{
                        "do": "http",
                        "method": method,
                        "path": path,
                        "body": if method == "POST" { json!({ "title": "x" }) } else { Value::Null },
                        "expect_status": status,
                    }],
                }),
            )
        })
        .collect();

    vec![Reply::tool_uses(calls), Reply::text("Scenarios written.")]
}

// Fake sandbox and host

struct FakeFactory {
    /// Re-encode the fixture icon into the build folder when the scaffold command runs
    copy_icon: Option<PathBuf>,
}

struct FakeSandbox {
    build: PathBuf,
    copy_icon: Option<PathBuf>,
}

#[async_trait::async_trait]
impl SandboxFactory for FakeFactory {
    async fn start(
        &self,
        _run_id: &str,
        _stack: &ResolvedStack,
        _spec_dir: &Path,
        build_dir: &Path,
    ) -> Result<Box<dyn BuildSandbox>> {
        Ok(Box::new(FakeSandbox {
            build: build_dir.to_path_buf(),
            copy_icon: self.copy_icon.clone(),
        }))
    }
}

#[async_trait::async_trait]
impl BuildSandbox for FakeSandbox {
    async fn exec(&self, command: &str, _timeout: Duration) -> Result<ExecResult> {
        if command.contains("scaffold")
            && let Some(icon) = &self.copy_icon
        {
            // A re-encoded, twice as large copy: not byte for byte the same, but the same picture
            let source = image::open(icon).unwrap();
            let bigger = source.resize_exact(128, 128, image::imageops::FilterType::Nearest);

            std::fs::create_dir_all(self.build.join("public")).unwrap();
            bigger.save(self.build.join("public/logo.png")).unwrap();
        }

        Ok(ExecResult {
            stdout: "F1 pass\nF2 pass\nF3 pass\nF4 pass\n".to_owned(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
            unsafe_entries: 0,
            work_bytes: 0,
            error: None,
        })
    }

    async fn teardown(&self) -> Result<()> {
        Ok(())
    }
}

/// A rebuild that answers every request as its scenario expects
struct FakeHost;

#[async_trait::async_trait]
impl RebuildHost for FakeHost {
    async fn run_http(
        &self,
        _manifest: &AppManifest,
        groups: &[Vec<HostRequest>],
    ) -> Result<HttpRun> {
        Ok(HttpRun {
            state: HostState::Ran,
            groups: groups
                .iter()
                .map(|group| {
                    group
                        .iter()
                        .map(|request| {
                            Some(HostResponse {
                                status: request.expect_status,
                                missing_keys: Vec::new(),
                                snippet: String::new(),
                                unsupported: false,
                            })
                        })
                        .collect()
                })
                .collect(),
            log: String::new(),
        })
    }

    async fn run_importer(
        &self,
        _manifest: &AppManifest,
        _plan: &ImporterPlan,
    ) -> Result<ImporterRun> {
        Err(Error::Config("no importer in this run".to_owned()))
    }

    async fn run_tests(&self, _command: &str) -> Result<ExecResult> {
        Ok(ExecResult {
            stdout: "F1 pass\nF2 pass\nF3 pass\nF4 pass\n".to_owned(),
            stderr: String::new(),
            exit_code: 0,
            timed_out: false,
            unsafe_entries: 0,
            work_bytes: 0,
            error: None,
        })
    }
}

// Driving the pipeline

struct Models {
    study: ScriptedProvider,
    filter: ScriptedProvider,
    build: ScriptedProvider,
    verify: ScriptedProvider,
}

fn models(case: &Case, variant: Variant) -> Models {
    Models {
        study: ScriptedProvider::new(study_script(case)),
        filter: ScriptedProvider::new(filter_script(case, variant)),
        build: ScriptedProvider::new(build_script(case, variant)),
        verify: ScriptedProvider::new(verify_script(case)),
    }
}

/// Run Study, Filter, Build, Verify, and Audit in order, stopping at the first failure
async fn drive(run: &mut Run, case: &Case, variant: Variant, models: &Models) -> Result<()> {
    study::run_repo(run, &models.study).await?;
    filter::run(run, &models.filter).await?;

    if filter::needs_review(run)? {
        approve_review(run, "Test Reviewer")?;
    }

    let icon = fixture_dir(case).join("public/icon.png");
    let factory = FakeFactory {
        copy_icon: (variant == Variant::CopiedIcon).then_some(icon),
    };

    run_build(run, &models.build, &factory).await?;

    let hosting = |_sandbox: Arc<dyn BuildSandbox>| -> Arc<dyn RebuildHost> { Arc::new(FakeHost) };

    verify::run_with(run, &models.verify, &factory, None, &hosting).await?;
    audit_stage::run(run)?;

    Ok(())
}

// Checks

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();

        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

/// Assert that no file under `dir` carries a marker or the original's name
fn assert_clean_tree(dir: &Path, case: &Case) {
    let mut files = Vec::new();

    walk(dir, &mut files);
    assert!(!files.is_empty(), "{} is empty", dir.display());

    for file in files {
        let Ok(text) = std::fs::read_to_string(&file) else {
            continue;
        };
        let lower = text.to_lowercase();

        for canary in CANARIES {
            assert!(!text.contains(canary), "{canary} in {}", file.display());
        }

        assert!(
            !lower.contains(&case.name.to_lowercase()),
            "{} in {}",
            case.name,
            file.display()
        );
    }
}

fn assert_clean_turns(provider: &ScriptedProvider, case: &Case) {
    let turns = provider.turns();

    assert!(!turns.is_empty());

    for turn in turns {
        let text = format!("{turn:?}").to_lowercase();

        for canary in CANARIES {
            assert!(!text.contains(&canary.to_lowercase()), "{canary} in a turn");
        }

        assert!(!text.contains(&case.name.to_lowercase()), "name in a turn");
    }
}

async fn clean_run(case: &Case) {
    let out = tempfile::tempdir().unwrap();
    let mut run = start(out.path(), case);
    let models = models(case, Variant::Clean);

    drive(&mut run, case, Variant::Clean, &models)
        .await
        .unwrap();

    assert_eq!(run.state.completed, Stage::ALL);

    audit::sign_off(&mut run, "Test Reviewer").unwrap();
    assert!(run.is_complete());

    // Nothing from the original crossed the wall or reached the rebuild
    let spec = run.dir(Stage::Filter).unwrap();
    let build = run.dir(Stage::Build).unwrap();

    assert_clean_tree(&spec, case);
    assert_clean_tree(&build, case);
    assert_clean_turns(&models.build, case);
    assert_clean_turns(&models.verify, case);

    // The raw spec did name the original, so the clean check above had something to catch
    let raw = std::fs::read_to_string(
        run.dir(Stage::Study)
            .unwrap()
            .join("raw-spec/00-overview.md"),
    )
    .unwrap();

    assert!(raw.contains(case.name));

    // The provenance report holds every section, and the rebuild carries its license files
    let report = std::fs::read_to_string(run.dir(Stage::Audit).unwrap().join("REPORT.md")).unwrap();

    for heading in [
        "# Provenance report",
        "## Target",
        "## Terms and attestations",
        "## What crossed the wall",
        "## Models and providers",
        "## Checks",
        "## Coverage",
        "## Behavior",
        "## Options",
        "## Prompt hashes",
        "## Artifacts",
    ] {
        assert!(report.contains(heading), "report lacks {heading}");
    }

    assert!(report.contains("Audit result: **Passed**"));

    for file in ["LICENSE", "NOTICE", "PROVENANCE.md"] {
        assert!(build.join(file).is_file(), "{file} is missing");
    }

    let license = std::fs::read_to_string(build.join("LICENSE")).unwrap();

    assert!(license.contains("Apache License"));
    assert!(
        std::fs::read_to_string(build.join("PROVENANCE.md"))
            .unwrap()
            .starts_with("# Provenance report")
    );

    // Verify ran its scenarios, and an app with a service had them checked
    let parity =
        std::fs::read_to_string(run.dir(Stage::Verify).unwrap().join("parity.json")).unwrap();

    assert!(parity.contains("headline"));

    if case.service {
        assert!(parity.contains("spec_only_pass"));
    }
}

#[tokio::test]
async fn clean_run_of_a_web_app_fixture_completes() {
    clean_run(&NOTES).await;
}

#[tokio::test]
async fn clean_run_of_an_open_source_library_fixture_completes() {
    clean_run(&TALLY).await;
}

#[tokio::test]
async fn a_marker_copied_into_the_spec_fails_filter_after_retries() {
    let out = tempfile::tempdir().unwrap();
    let mut run = start(out.path(), &TALLY);
    let models = models(&TALLY, Variant::LeakySpec);
    let error = drive(&mut run, &TALLY, Variant::LeakySpec, &models)
        .await
        .unwrap_err();

    let Error::Leak { findings, report } = error else {
        panic!("expected a leak error, got {error:?}");
    };

    assert!(findings.iter().any(|f| f.kind == LeakKind::Canary));
    assert!(!run.state.completed.contains(&Stage::Filter));
    assert!(!run.state.completed.contains(&Stage::Build));

    // One first pass and three fix rounds, each a reply and a closing text
    assert_eq!(models.filter.turns().len(), 8);

    let saved: Value = serde_json::from_slice(&std::fs::read(report).unwrap()).unwrap();

    assert_eq!(saved["rounds"], 3);
    assert_eq!(saved["findings"][0]["kind"], "canary");
    // Build never started
    assert!(models.build.turns().is_empty());
}

#[tokio::test]
async fn a_copied_icon_fails_the_audit() {
    let out = tempfile::tempdir().unwrap();
    let mut run = start(out.path(), &NOTES);
    let models = models(&NOTES, Variant::CopiedIcon);
    let error = drive(&mut run, &NOTES, Variant::CopiedIcon, &models)
        .await
        .unwrap_err();

    let Error::AuditFailed { report, failures } = error else {
        panic!("expected an audit failure, got {error:?}");
    };

    assert!(
        failures.iter().any(|f| f.starts_with("assets:")),
        "{failures:?}"
    );
    // Only the image check failed: the copy was re-encoded, so no file is byte for byte equal
    assert_eq!(failures.len(), 1, "{failures:?}");

    let text = std::fs::read_to_string(report).unwrap();

    assert!(text.contains("Audit result: **Failed**"));
    assert!(!run.state.completed.contains(&Stage::Audit));
    // A failed audit leaves no provenance file in the rebuild
    assert!(
        !run.dir(Stage::Build)
            .unwrap()
            .join("PROVENANCE.md")
            .exists()
    );
    assert!(
        run.dir(Stage::Build)
            .unwrap()
            .join("public/logo.png")
            .is_file()
    );
}
