//! Study stage: read the original and write a raw behavior spec
//!
//! The Study agent describes behavior in its own words into `<run>/study/raw-spec/`. Filter, a
//! separate agent, rewrites that raw spec into `<run>/spec/` and removes anything copied, so the
//! builder only ever sees the filtered spec

pub mod browser;
pub mod repo_tools;
pub mod stack_detect;
pub mod web_fingerprint;
pub mod web_robots;
pub mod web_tools;

use crate::model::{Effort, Provider, Usage};
use crate::run::{Run, Stage};
use crate::stages::spec::Spec;
use crate::{Error, Result};

/// Where the Scout stage put the fetched source, relative to the study folder
const SOURCE_DIR: &str = "source";

/// Where the agent writes the raw spec, relative to the study folder
const RAW_SPEC_DIR: &str = "raw-spec";

/// Most sections that may stay empty before the stage fails
const MAX_MISSING: usize = 3;

const STACK_SECTION: &str = "05-stack.md";

const SYSTEM_PROMPT: &str = include_str!("prompts/study_repo.md");

const TASK: &str = "Study the original in the source directory and write every spec section.";

/// What the Study stage produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StudyOutcome {
    /// Features found in the raw spec
    pub features: usize,
    /// Sections left empty
    pub missing: Vec<String>,
    /// Model usage summed over the stage
    pub usage: Usage,
}

/// Study a repository target
///
/// Needs `<run>/study/source` from Scout. Detects the stack, writes `study/stack.json`, seeds
/// `study/raw-spec/05-stack.md` with the detected table (the agent's notes for that section are
/// appended after it), runs the Study agent, and checks the raw spec. Marks [`Stage::Study`] done
/// on success
///
/// # Errors
///
/// Returns [`Error::Stage`] when there is no source folder, the raw spec has no features, or more
/// than three sections are empty, and any provider or I/O error
pub async fn run_repo(run: &mut Run, provider: &dyn Provider) -> Result<StudyOutcome> {
    let study = run.dir(Stage::Study)?;
    let source = study.join(SOURCE_DIR);

    if !source.is_dir() {
        return Err(stage_error(
            "no source folder; run Scout on a repository target first",
        ));
    }

    let facts = stack_detect::detect(&source)?;

    crate::util::write_json_atomic(&study.join("stack.json"), &facts)?;

    // A rerun starts from a clean raw spec so stale sections cannot pass the checks
    let raw_spec = study.join(RAW_SPEC_DIR);

    match std::fs::remove_dir_all(&raw_spec) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    std::fs::create_dir_all(&raw_spec)?;

    let table = stack_detect::render_markdown(&facts);

    crate::util::write_bytes_atomic(&raw_spec.join(STACK_SECTION), table.as_bytes())?;

    let agent = crate::agent::Agent::new(
        Stage::Study,
        provider,
        SYSTEM_PROMPT.to_owned(),
        repo_tools::repo_tools(source, raw_spec.clone()),
        Effort::High,
        run.transcripts_dir()?,
    )?;
    let outcome = agent.run(TASK).await?;

    let mut spec = Spec::read(&raw_spec)?;

    keep_stack_table(&mut spec, &table);
    spec.write(&raw_spec)?;

    let features = spec.features().len();
    let missing: Vec<String> = spec
        .missing_sections()
        .into_iter()
        .map(str::to_owned)
        .collect();

    if features == 0 {
        return Err(stage_error("the raw spec has no features"));
    }

    if missing.len() > MAX_MISSING {
        return Err(stage_error(format!(
            "too many empty spec sections: {}",
            missing.join(", ")
        )));
    }

    run.mark_done(Stage::Study)?;

    Ok(StudyOutcome {
        features,
        missing,
        usage: outcome.usage,
    })
}

/// Study a web target
///
/// # Errors
///
/// Always returns [`Error::Stage`]; web study is not implemented yet
// Async to match `run_repo` so callers need not change when web study lands
#[allow(clippy::unused_async)]
pub async fn run_web(_run: &mut Run, _provider: &dyn Provider) -> Result<StudyOutcome> {
    Err(stage_error("web study not implemented yet"))
}

/// Make sure the stack section starts with the detected table, keeping any notes the agent wrote
fn keep_stack_table(spec: &mut Spec, table: &str) {
    let section = spec.sections.entry(STACK_SECTION.to_owned()).or_default();

    if section.trim().is_empty() {
        table.clone_into(section);
    } else if !section.contains(table.trim()) {
        *section = format!("{table}\n{section}");
    }
}

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: Stage::Study.name(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use serde_json::{Value, json};

    use super::{run_repo, run_web};
    use crate::Error;
    use crate::model::ModelConfig;
    use crate::model::Reply;
    use crate::model::mock::ScriptedProvider;
    use crate::run::{Run, RunOptions, RunState, Stage};
    use crate::stages::spec::{SECTIONS, Spec};
    use crate::stages::stacks::StackChoice;
    use crate::target::Target;
    use crate::terms::TERMS_VERSION;

    fn make_run(root: &Path) -> Run {
        Run {
            root: root.to_path_buf(),
            state: RunState {
                id: "20261217-153000-abcd".to_owned(),
                target: Target::Repo {
                    location: "https://example.com/acme/widget".to_owned(),
                },
                options: RunOptions {
                    new_name: "gizmo".to_owned(),
                    license: "Apache-2.0".to_owned(),
                    stack: StackChoice::Mirror,
                    toggles: Vec::new(),
                    sample_export: None,
                    model: ModelConfig::default(),
                },
                completed: Vec::new(),
                terms_version: TERMS_VERSION.to_owned(),
                attestations: Vec::new(),
                created_at: "2026-12-17T15:30:00Z".to_owned(),
            },
        }
    }

    fn with_source(root: &Path) {
        let source = root.join("study/source");

        std::fs::create_dir_all(source.join("src")).unwrap();
        std::fs::write(
            source.join("package.json"),
            r#"{"dependencies":{"express":"4"}}"#,
        )
        .unwrap();
        std::fs::write(source.join("src/app.js"), "console.log('hi')\n").unwrap();
    }

    fn write_call(id: &str, section: &str, content: &str) -> (String, String, Value) {
        (
            id.to_owned(),
            "write_spec_section".to_owned(),
            json!({ "section": section, "content": content }),
        )
    }

    fn full_script(features: &str) -> Vec<Reply> {
        let mut writes: Vec<(String, String, Value)> = SECTIONS
            .iter()
            .enumerate()
            .filter(|(_, name)| **name != "05-stack.md" && **name != "10-features.md")
            .map(|(index, name)| write_call(&format!("w{index}"), name, "Described behavior.\n"))
            .collect();

        writes.push(write_call("wf", "10-features.md", features));

        vec![
            Reply::tool_uses(vec![
                (
                    "a".to_owned(),
                    "list_dir".to_owned(),
                    json!({ "path": "." }),
                ),
                (
                    "b".to_owned(),
                    "read_file".to_owned(),
                    json!({ "path": "package.json" }),
                ),
            ]),
            Reply::tool_uses(writes),
            Reply::text("Wrote all sections."),
        ]
    }

    #[tokio::test]
    async fn writes_the_raw_spec_and_marks_study_done() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let provider = ScriptedProvider::new(full_script(
            "## F1: Serve pages\nBehavior.\nAcceptance: a page loads\n\n## F2: Save notes\nAcceptance: saved\n",
        ));
        let outcome = run_repo(&mut run, &provider).await.unwrap();

        assert_eq!(outcome.features, 2);
        assert_eq!(outcome.missing.len(), 0);
        assert!(run.state.completed.contains(&Stage::Study));

        let raw = dir.path().join("study/raw-spec");

        for name in SECTIONS {
            assert!(raw.join(name).is_file(), "{name}");
        }

        let stack = std::fs::read_to_string(raw.join("05-stack.md")).unwrap();

        assert!(stack.contains("Express"), "{stack}");
        assert_eq!(Spec::read(&raw).unwrap().features().len(), 2);

        let facts: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("study/stack.json")).unwrap())
                .unwrap();

        assert!(
            facts
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["value"] == "Express")
        );
        assert!(dir.path().join("transcripts/study.jsonl").is_file());
        assert!(dir.path().join("transcripts/study.full.jsonl").is_file());

        // The agent saw the study prompt and the repo tools
        let turn = &provider.turns()[0];

        assert!(turn.system.contains("never see"));
        assert_eq!(
            turn.tools
                .iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>(),
            ["grep", "list_dir", "read_file", "write_spec_section"]
        );
    }

    #[tokio::test]
    async fn agent_notes_are_kept_after_the_detected_table() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let mut script = full_script("## F1: Serve pages\nAcceptance: ok\n");

        script.insert(
            1,
            Reply::tool_use(
                "n",
                "write_spec_section",
                json!({ "section": "05-stack.md", "content": "Notes: a single process.\n" }),
            ),
        );

        run_repo(&mut run, &ScriptedProvider::new(script))
            .await
            .unwrap();

        let stack = std::fs::read_to_string(dir.path().join("study/raw-spec/05-stack.md")).unwrap();

        assert!(stack.starts_with("# Stack of the original"));
        assert!(stack.contains("Express"));
        assert!(stack.ends_with("Notes: a single process.\n"));
    }

    #[tokio::test]
    async fn no_features_is_a_stage_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let provider = ScriptedProvider::new(full_script("There is nothing here.\n"));
        let err = run_repo(&mut run, &provider).await.unwrap_err();

        assert!(matches!(
            err,
            Error::Stage { stage: "study", ref reason } if reason.contains("no features")
        ));
        assert!(!run.state.completed.contains(&Stage::Study));
    }

    #[tokio::test]
    async fn too_many_empty_sections_is_a_stage_error() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let provider = ScriptedProvider::new(vec![
            Reply::tool_use(
                "f",
                "write_spec_section",
                json!({ "section": "10-features.md", "content": "## F1: One\nAcceptance: ok\n" }),
            ),
            Reply::text("done"),
        ]);
        let err = run_repo(&mut run, &provider).await.unwrap_err();

        assert!(matches!(
            err,
            Error::Stage { stage: "study", ref reason } if reason.contains("too many empty")
        ));
    }

    #[tokio::test]
    async fn missing_source_and_web_stub_are_stage_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());
        let provider = ScriptedProvider::new(Vec::new());

        assert!(matches!(
            run_repo(&mut run, &provider).await.unwrap_err(),
            Error::Stage { stage: "study", ref reason } if reason.contains("no source")
        ));
        assert!(matches!(
            run_web(&mut run, &provider).await.unwrap_err(),
            Error::Stage { stage: "study", ref reason } if reason == "web study not implemented yet"
        ));
    }
}
