use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};

use super::tools::{self, MAX_READ_BYTES, MAX_WRITE_BYTES};
use super::{
    BuildReport, BuildSandbox, SandboxFactory, approve_review, review_approved, run as run_build,
};
use crate::Error;
use crate::agent::{Tool, ToolOutput};
use crate::model::mock::ScriptedProvider;
use crate::model::{ModelConfig, Reply};
use crate::run::{Run, RunOptions, RunState, Stage, Toggle};
use crate::sandbox::ExecResult;
use crate::stages::spec::SECTIONS;
use crate::stages::stacks::{ResolvedStack, StackChoice};
use crate::target::Target;
use crate::terms::TERMS_VERSION;
use crate::{Result, stages::stacks::profile};

const LOCATION: &str = "https://example.com/zorbo/quillmark";
const CANARY: &str = "ZXQ-CANARY-7731";

const FEATURES: &str = "## F1: Create items\nMakes an item.\nAcceptance: an item exists\n\n\
                        ## F2: Share items\nShares an item.\nAcceptance: a link opens\n";

fn make_run(root: &Path) -> Run {
    Run {
        root: root.to_path_buf(),
        state: RunState {
            id: "20261217-153000-abcd".to_owned(),
            target: Target::Repo {
                location: LOCATION.to_owned(),
            },
            options: RunOptions {
                new_name: "gizmo".to_owned(),
                license: "Apache-2.0".to_owned(),
                stack: StackChoice::Profile {
                    id: "typescript".to_owned(),
                },
                toggles: vec![Toggle::NoTelemetry],
                sample_export: None,
                model: ModelConfig::default(),
                extra_forbidden_names: Vec::new(),
                canaries: vec![CANARY.to_owned()],
                allowed_names: Vec::new(),
                allow_partial_leak_corpus: false,
            },
            completed: vec![Stage::Scout, Stage::Study, Stage::Filter],
            terms_version: TERMS_VERSION.to_owned(),
            attestations: Vec::new(),
            created_at: "2026-12-17T15:30:00Z".to_owned(),
        },
    }
}

// A run with a filtered spec and a raw spec that holds the original's name and a canary
fn fixture(root: &Path) -> Run {
    let spec = root.join("spec");
    let raw = root.join("study/raw-spec");

    std::fs::create_dir_all(&spec).unwrap();
    std::fs::create_dir_all(&raw).unwrap();

    for name in SECTIONS {
        let clean = if name == "10-features.md" {
            FEATURES
        } else {
            "Neutral description of behavior.\n"
        };

        std::fs::write(spec.join(name), clean).unwrap();
        std::fs::write(
            raw.join(name),
            format!("quillmark raw {CANARY} from {LOCATION}\n"),
        )
        .unwrap();
    }

    make_run(root)
}

#[derive(Default)]
struct State {
    commands: Mutex<Vec<String>>,
    starts: AtomicUsize,
    torn: AtomicUsize,
    test_exit: Mutex<i32>,
    stdout: Mutex<String>,
    unsafe_entries: AtomicUsize,
}

struct FakeFactory(Arc<State>);

struct FakeSandbox(Arc<State>);

#[async_trait::async_trait]
impl SandboxFactory for FakeFactory {
    async fn start(
        &self,
        _run_id: &str,
        _stack: &ResolvedStack,
        _spec_dir: &Path,
        _build_dir: &Path,
    ) -> Result<Box<dyn BuildSandbox>> {
        self.0.starts.fetch_add(1, Ordering::SeqCst);

        Ok(Box::new(FakeSandbox(Arc::clone(&self.0))))
    }
}

#[async_trait::async_trait]
impl BuildSandbox for FakeSandbox {
    async fn exec(&self, command: &str, _timeout: Duration) -> Result<ExecResult> {
        self.0.commands.lock().unwrap().push(command.to_owned());

        let is_tests = command == profile("typescript").unwrap().test_cmd;

        Ok(ExecResult {
            stdout: self.0.stdout.lock().unwrap().clone(),
            stderr: String::new(),
            exit_code: if is_tests {
                *self.0.test_exit.lock().unwrap()
            } else {
                0
            },
            timed_out: false,
            unsafe_entries: self.0.unsafe_entries.load(Ordering::SeqCst),
            work_bytes: 0,
            error: None,
        })
    }

    async fn teardown(&self) -> Result<()> {
        self.0.torn.fetch_add(1, Ordering::SeqCst);

        Ok(())
    }
}

fn read_all() -> Reply {
    Reply::tool_uses(
        SECTIONS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                (
                    format!("r{i}"),
                    "read_spec_section".to_owned(),
                    json!({ "section": name }),
                )
            })
            .collect(),
    )
}

fn write(id: &str, path: &str, content: &str) -> (String, String, Value) {
    (
        id.to_owned(),
        "write_file".to_owned(),
        json!({ "path": path, "content": content, "mode": "replace" }),
    )
}

fn happy_script() -> Vec<Reply> {
    vec![
        read_all(),
        Reply::tool_uses(vec![
            write("w1", "src/app.ts", "export const app = 1;\n"),
            write(
                "w2",
                "tests/f1.test.ts",
                "test('F1 creates items', () => {});\n",
            ),
            (
                "x1".to_owned(),
                "run".to_owned(),
                json!({ "command": "bun install" }),
            ),
        ]),
        Reply::text("Built it."),
    ]
}

fn report(root: &Path) -> BuildReport {
    serde_json::from_slice(&std::fs::read(root.join("build-report.json")).unwrap()).unwrap()
}

#[tokio::test]
async fn builds_with_post_files_and_a_report() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let state = Arc::new(State::default());
    let provider = ScriptedProvider::new(happy_script());

    *state.stdout.lock().unwrap() = "installed ok".to_owned();

    let outcome = run_build(&mut run, &provider, &FakeFactory(Arc::clone(&state)))
        .await
        .unwrap();

    assert!(outcome.tests_passed);
    assert_eq!(outcome.missing_feature_tests, ["F2"]);
    assert!(run.state.completed.contains(&Stage::Build));

    let build = dir.path().join("build");

    for file in ["LICENSE", "NOTICE", "README.md", "src/app.ts"] {
        assert!(build.join(file).is_file(), "{file}");
    }

    assert!(!build.join("build-report.json").exists());

    let saved = report(dir.path());

    assert!(saved.tests.passed);
    assert_eq!(saved.missing_feature_tests, ["F2"]);
    assert_eq!(saved.features, 2);
    assert!(saved.files >= 4);
    assert_eq!(saved.toggles, [Toggle::NoTelemetry]);
    assert!(saved.post_files.contains(&"LICENSE".to_owned()));
    assert_ne!(saved.stack_summary, "");

    let commands = state.commands.lock().unwrap().clone();

    assert_eq!(commands.first().map(String::as_str), Some("bun install"));
    assert_eq!(commands.last().map(String::as_str), Some("bun test"));
    assert_eq!(state.torn.load(Ordering::SeqCst), 1);

    // The run tool's result reached the agent
    let turns = provider.turns();
    let last = format!("{:?}", turns.last().unwrap().messages);

    assert!(last.contains("installed ok"));
    assert!(last.contains("exit code: 0"));
}

#[tokio::test]
async fn failing_tests_are_recorded_and_do_not_block() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let state = Arc::new(State::default());

    *state.test_exit.lock().unwrap() = 1;
    state.unsafe_entries.store(3, Ordering::SeqCst);

    let outcome = run_build(
        &mut run,
        &ScriptedProvider::new(happy_script()),
        &FakeFactory(state),
    )
    .await
    .unwrap();

    assert!(!outcome.tests_passed);
    assert!(run.state.completed.contains(&Stage::Build));

    let saved = report(dir.path());

    assert!(!saved.tests.passed);
    assert_eq!(saved.tests.exit_code, 1);
    assert_eq!(saved.unsafe_entries, 3);
}

#[tokio::test]
async fn the_wall_keeps_the_original_out_of_every_turn() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let provider = ScriptedProvider::new(happy_script());

    run_build(
        &mut run,
        &provider,
        &FakeFactory(Arc::new(State::default())),
    )
    .await
    .unwrap();

    let turns = provider.turns();

    assert!(!turns.is_empty());

    for turn in turns {
        let everything = format!("{turn:?}").to_lowercase();

        for secret in [CANARY, "quillmark", "zorbo", "example.com", "raw-spec"] {
            assert!(
                !everything.contains(&secret.to_lowercase()),
                "turn leaked {secret}"
            );
        }

        assert!(everything.contains("gizmo"));
        assert!(everything.contains("no-telemetry"));
    }
}

#[tokio::test]
async fn teardown_runs_when_the_agent_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let state = Arc::new(State::default());

    let err = run_build(
        &mut run,
        &ScriptedProvider::new(Vec::new()),
        &FakeFactory(Arc::clone(&state)),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, Error::Config(_)), "{err}");
    assert_eq!(state.starts.load(Ordering::SeqCst), 1);
    assert_eq!(state.torn.load(Ordering::SeqCst), 1);
    assert!(!run.state.completed.contains(&Stage::Build));
}

#[tokio::test]
async fn review_must_be_approved_first() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let state = Arc::new(State::default());
    let provider = ScriptedProvider::new(happy_script());
    let notes = run.filter_dir().unwrap().join("REVIEW.md");

    std::fs::write(&notes, "# Items to review\n\n- features: something odd\n").unwrap();

    let err = run_build(&mut run, &provider, &FakeFactory(Arc::clone(&state)))
        .await
        .unwrap_err();

    assert!(matches!(err, Error::Stage { .. }), "{err}");
    assert!(err.to_string().contains("approve"));
    assert!(provider.turns().is_empty());
    assert_eq!(state.starts.load(Ordering::SeqCst), 0);

    assert!(approve_review(&run, "  ").is_err());
    approve_review(&run, "Reviewer").unwrap();
    assert!(review_approved(&run.filter_dir().unwrap()));

    // Changed notes need a new approval
    std::fs::write(&notes, "- another item\n").unwrap();
    assert!(!review_approved(&run.filter_dir().unwrap()));

    approve_review(&run, "Reviewer").unwrap();
    run_build(&mut run, &provider, &FakeFactory(state))
        .await
        .unwrap();
}

#[tokio::test]
async fn filter_must_be_done() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());

    run.state.completed.retain(|stage| *stage != Stage::Filter);

    let err = run_build(
        &mut run,
        &ScriptedProvider::new(Vec::new()),
        &FakeFactory(Arc::new(State::default())),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, Error::Stage { .. }));
}

fn leaky_script(rounds: &[&str]) -> Vec<Reply> {
    let mut script = vec![
        read_all(),
        Reply::tool_uses(vec![write(
            "w1",
            "src/app.ts",
            "// ported from QuillMark\nexport const app = 1;\n",
        )]),
        Reply::text("Built it."),
    ];

    for (i, content) in rounds.iter().enumerate() {
        script.push(Reply::tool_use(
            format!("f{i}"),
            "write_file",
            json!({ "path": "src/app.ts", "content": content, "mode": "replace" }),
        ));
        script.push(Reply::text("Fixed."));
    }

    script
}

#[tokio::test]
async fn a_name_in_the_output_triggers_a_fix_round() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let provider = ScriptedProvider::new(leaky_script(&["export const app = 1;\n"]));
    let outcome = run_build(
        &mut run,
        &provider,
        &FakeFactory(Arc::new(State::default())),
    )
    .await
    .unwrap();

    assert_eq!(outcome.leak_rounds, 1);
    assert_eq!(report(dir.path()).leak_rounds, 1);

    // The fix task is redacted
    let turns = provider.turns();
    let task = format!("{:?}", turns[3].messages.last().unwrap());

    assert!(task.contains("[name]"), "{task}");
    assert!(!task.to_lowercase().contains("quillmark"));
}

#[tokio::test]
async fn a_persistent_leak_fails_the_stage() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let state = Arc::new(State::default());
    let still = "// QuillMark again\n";
    let err = run_build(
        &mut run,
        &ScriptedProvider::new(leaky_script(&[still, still])),
        &FakeFactory(Arc::clone(&state)),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, Error::Stage { .. }), "{err}");
    assert!(!err.to_string().to_lowercase().contains("quillmark"));
    assert!(!run.state.completed.contains(&Stage::Build));
    assert_eq!(state.torn.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_rerun_clears_the_build_and_later_stages() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = fixture(dir.path());
    let state = Arc::new(State::default());

    run_build(
        &mut run,
        &ScriptedProvider::new(happy_script()),
        &FakeFactory(Arc::clone(&state)),
    )
    .await
    .unwrap();

    std::fs::write(dir.path().join("build/stale.txt"), "old").unwrap();
    run.mark_done(Stage::Verify).unwrap();

    run_build(
        &mut run,
        &ScriptedProvider::new(happy_script()),
        &FakeFactory(state),
    )
    .await
    .unwrap();

    assert!(!dir.path().join("build/stale.txt").exists());
    assert!(dir.path().join("build/src/app.ts").exists());
    assert!(run.state.completed.contains(&Stage::Build));
    assert!(!run.state.completed.contains(&Stage::Verify));
}

fn tool_set(dir: &Path) -> (Vec<Box<dyn Tool>>, std::path::PathBuf) {
    let build = dir.join("build");
    let spec = dir.join("spec");

    std::fs::create_dir_all(&build).unwrap();
    std::fs::create_dir_all(&spec).unwrap();
    std::fs::write(spec.join("00-overview.md"), "Overview text.\n").unwrap();

    let sandbox: Arc<dyn BuildSandbox> = Arc::new(FakeSandbox(Arc::new(State::default())));

    (
        tools::tools(spec, build.clone(), sandbox, Arc::new(AtomicUsize::new(0))),
        build,
    )
}

async fn call(set: &[Box<dyn Tool>], name: &str, input: Value) -> ToolOutput {
    set.iter()
        .find(|tool| tool.spec().name == name)
        .unwrap()
        .call(input)
        .await
}

fn is_error(output: &ToolOutput) -> bool {
    matches!(output, ToolOutput::Error(_))
}

fn put(path: &str, content: &str, mode: &str) -> Value {
    json!({ "path": path, "content": content, "mode": mode })
}

#[tokio::test]
async fn tools_refuse_traversal_absolute_nul_and_owned_files() {
    let dir = tempfile::tempdir().unwrap();
    let (set, build) = tool_set(dir.path());

    for path in [
        "../x",
        "a/../../x",
        "/etc/passwd",
        "a\0b",
        "LICENSE",
        "notice.md",
        "License.txt",
    ] {
        let out = call(&set, "write_file", put(path, "x", "replace")).await;

        assert!(is_error(&out), "{path}: {out:?}");
    }

    assert!(is_error(
        &call(
            &set,
            "read_file",
            json!({ "path": "../spec/00-overview.md" })
        )
        .await
    ));
    assert!(is_error(
        &call(&set, "list_files", json!({ "path": ".." })).await
    ));
    assert!(!dir.path().join("x").exists());
    assert!(!build.join("LICENSE").exists());

    // A nested file with that name is the agent's own
    let out = call(&set, "write_file", put("docs/LICENSE", "x", "replace")).await;

    assert!(!is_error(&out), "{out:?}");
}

#[cfg(unix)]
#[tokio::test]
async fn tools_refuse_symlinks_anywhere_on_the_path() {
    let dir = tempfile::tempdir().unwrap();
    let (set, build) = tool_set(dir.path());
    let outside = dir.path().join("outside");

    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "secret").unwrap();
    std::os::unix::fs::symlink(&outside, build.join("link")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret.txt"), build.join("file")).unwrap();

    for (tool, input) in [
        ("read_file", json!({ "path": "link/secret.txt" })),
        ("read_file", json!({ "path": "file" })),
        ("list_files", json!({ "path": "link" })),
        ("write_file", put("link/new.txt", "x", "replace")),
        ("write_file", put("file", "x", "append")),
    ] {
        let out = call(&set, tool, input).await;

        assert!(is_error(&out), "{tool}: {out:?}");
    }

    assert!(!outside.join("new.txt").exists());
    assert_eq!(
        std::fs::read_to_string(outside.join("secret.txt")).unwrap(),
        "secret"
    );
}

#[tokio::test]
async fn write_modes_and_caps() {
    let dir = tempfile::tempdir().unwrap();
    let (set, build) = tool_set(dir.path());

    call(&set, "write_file", put("a/b.txt", "one", "replace")).await;
    call(&set, "write_file", put("a/b.txt", "two", "append")).await;
    assert_eq!(
        std::fs::read_to_string(build.join("a/b.txt")).unwrap(),
        "onetwo"
    );

    call(&set, "write_file", put("a/b.txt", "three", "replace")).await;
    assert_eq!(
        std::fs::read_to_string(build.join("a/b.txt")).unwrap(),
        "three"
    );

    let big = "x".repeat(MAX_WRITE_BYTES + 1);

    assert!(is_error(
        &call(&set, "write_file", put("big.txt", &big, "replace")).await
    ));

    let half = "x".repeat(MAX_WRITE_BYTES / 2 + 1);

    assert!(!is_error(
        &call(&set, "write_file", put("half.txt", &half, "replace")).await
    ));
    assert!(is_error(
        &call(&set, "write_file", put("half.txt", &half, "append")).await
    ));
    assert!(is_error(
        &call(&set, "write_file", put("half.txt", "x", "other")).await
    ));

    let long = "y".repeat(MAX_READ_BYTES + 10);

    std::fs::write(build.join("long.txt"), &long).unwrap();

    let ToolOutput::Text(text) = call(&set, "read_file", json!({ "path": "long.txt" })).await
    else {
        panic!("expected text");
    };

    assert!(text.starts_with("yyy") && text.contains("[cut at"));
    assert!(text.len() < MAX_READ_BYTES + 50);

    let ToolOutput::Text(listing) = call(&set, "list_files", json!({ "path": "." })).await else {
        panic!("expected text");
    };

    assert!(listing.contains("dir\t") && listing.contains("long.txt"));

    let ToolOutput::Text(section) = call(
        &set,
        "read_spec_section",
        json!({ "section": "00-overview.md" }),
    )
    .await
    else {
        panic!("expected text");
    };

    assert_eq!(section, "Overview text.\n");
    assert!(is_error(
        &call(&set, "read_spec_section", json!({ "section": "../x" })).await
    ));
}

#[test]
fn every_tool_schema_is_strict() {
    let dir = tempfile::tempdir().unwrap();
    let (set, _) = tool_set(dir.path());

    assert_eq!(set.len(), 5);

    for tool in set {
        assert_eq!(tool.spec().schema["additionalProperties"], false);
    }
}
