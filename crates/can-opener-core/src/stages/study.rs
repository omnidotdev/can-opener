//! Study stage: read the original and write a raw behavior spec
//!
//! The Study agent describes behavior in its own words into `<run>/study/raw-spec/`. Filter, a
//! separate agent, rewrites that raw spec into `<run>/spec/` and removes anything copied, so the
//! builder only ever sees the filtered spec

pub mod browser;
pub mod page_log;
pub mod repo_tools;
pub mod stack_detect;
pub mod web_fingerprint;
pub mod web_robots;
pub mod web_tools;

use crate::model::{Effort, Provider, Usage};
use crate::run::{Run, Stage};
use crate::stages::spec::Spec;
use crate::target::Target;
use crate::{Error, Result};

/// Where the Scout stage put the fetched source, relative to the study folder
const SOURCE_DIR: &str = "source";

/// Where the agent writes the raw spec, relative to the study folder
const RAW_SPEC_DIR: &str = "raw-spec";

/// Most sections that may stay empty before the stage fails
const MAX_MISSING: usize = 3;

/// Share of features, in percent, that may lack acceptance criteria before the stage fails
const MAX_NO_ACCEPTANCE_PERCENT: usize = 20;

const STACK_SECTION: &str = "05-stack.md";

/// Tokens (input, output, and cache) the Study agent may use in one stage run
pub const STUDY_TOKEN_BUDGET: u64 = 8_000_000;

const SYSTEM_PROMPT: &str = include_str!("prompts/study_repo.md");

const FOLDER_SYSTEM_PROMPT: &str = include_str!("prompts/study_folder.md");

const WEB_SYSTEM_PROMPT: &str = include_str!("prompts/study_web.md");

/// Where saved images go, relative to the study folder
const ASSETS_DIR: &str = "assets";

/// Where the text of visited pages goes, relative to the study folder
const PAGES_DIR: &str = "pages";

const TASK: &str = "Study the original in the source directory and write every spec section.";

/// What the Study stage produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StudyOutcome {
    /// Features found in the raw spec
    pub features: usize,
    /// Sections left empty
    pub missing: Vec<String>,
    /// Non-fatal problems found in the raw spec, such as features without acceptance criteria
    pub warnings: Vec<String>,
    /// Model usage summed over the stage
    pub usage: Usage,
}

/// Study a repository or folder target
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
    run.require_attested()?;
    run.invalidate_from(Stage::Study)?;

    let study = run.dir(Stage::Study)?;
    let source = study.join(SOURCE_DIR);

    if !source.is_dir() {
        return Err(stage_error(
            "no source folder; run Scout on a repository target first",
        ));
    }

    let facts = stack_detect::detect(&source)?;
    let table = stack_detect::render_markdown(&facts);
    let raw_spec = seed_raw_spec(&study, &facts, &table)?;

    let (prompt, tools) = if matches!(run.state.target, Target::Folder { .. }) {
        (
            FOLDER_SYSTEM_PROMPT,
            repo_tools::folder_tools(source, raw_spec.clone()),
        )
    } else {
        (
            SYSTEM_PROMPT,
            repo_tools::repo_tools(source, raw_spec.clone()),
        )
    };
    let agent = crate::agent::Agent::new(
        Stage::Study,
        provider,
        prompt.to_owned(),
        tools,
        Effort::High,
        run.transcripts_dir()?,
    )?
    .with_token_budget(STUDY_TOKEN_BUDGET);
    let outcome = agent.run(TASK).await?;

    finish(run, &raw_spec, &table, outcome.usage)
}

/// Write `stack.json` and a clean raw spec seeded with the stack table
fn seed_raw_spec(
    study: &std::path::Path,
    facts: &[stack_detect::StackFact],
    table: &str,
) -> Result<std::path::PathBuf> {
    crate::util::write_json_atomic(&study.join("stack.json"), &facts)?;

    // A rerun starts from a clean raw spec so stale sections cannot pass the checks
    let raw_spec = study.join(RAW_SPEC_DIR);

    match std::fs::remove_dir_all(&raw_spec) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(err.into()),
    }

    std::fs::create_dir_all(&raw_spec)?;
    crate::util::write_bytes_atomic(&raw_spec.join(STACK_SECTION), table.as_bytes())?;

    Ok(raw_spec)
}

/// Check the raw spec the agent wrote and mark Study done
fn finish(
    run: &mut Run,
    raw_spec: &std::path::Path,
    table: &str,
    usage: Usage,
) -> Result<StudyOutcome> {
    let mut spec = Spec::read(raw_spec)?;

    keep_stack_table(&mut spec, table);
    spec.write(raw_spec)?;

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

    let duplicates = spec.duplicate_feature_ids();

    if !duplicates.is_empty() {
        return Err(stage_error(format!(
            "duplicate feature ids: {}",
            duplicates.join(", ")
        )));
    }

    let lacking: Vec<String> = spec
        .features()
        .into_iter()
        .filter(|feature| feature.body.is_empty() || !feature.has_acceptance)
        .map(|feature| feature.id)
        .collect();
    let mut warnings = Vec::new();

    if !lacking.is_empty() {
        let message = format!(
            "{} of {features} features have no acceptance criteria: {}",
            lacking.len(),
            lacking.join(", ")
        );

        if lacking.len() * 100 > features * MAX_NO_ACCEPTANCE_PERCENT {
            return Err(stage_error(message));
        }

        warnings.push(message);
    }

    run.mark_done(Stage::Study)?;

    Ok(StudyOutcome {
        features,
        missing,
        warnings,
        usage,
    })
}

/// Study a web target
///
/// Launches headless Chromium (logged out, fresh profile, confined to the target's registrable
/// domain), fingerprints the stack, runs the Study agent with the browser tools, and checks the
/// raw spec like [`run_repo`]. Images met on the way are saved to `study/assets` for Audit. The
/// browser is always closed
///
/// # Errors
///
/// Returns [`Error::Config`] when Chromium or Chrome is missing, [`Error::Stage`] when the target
/// is not a web app, robots.txt closes the start page, the raw spec has no features, or more than
/// three sections are empty, and any provider or I/O error
pub async fn run_web(run: &mut Run, provider: &dyn Provider) -> Result<StudyOutcome> {
    run.require_attested()?;

    let (start, guard) = web_target(run)?;

    guard.check_host(&start).await.map_err(stage_error)?;

    let assets = run.dir(Stage::Study)?.join(ASSETS_DIR);
    let robots = web_robots::RobotsCache::new(web_robots::http_client(&guard)?);

    require_open_to_robots(&robots, &start).await?;

    let session =
        browser::ChromiumSession::launch(std::sync::Arc::new(guard), robots.clone(), assets)
            .await?;

    // Dropping the session on cancellation or panic kills the browser, and `close` ends it on
    // every normal path, including an agent error
    run_web_shared(run, provider, std::sync::Arc::new(session), &start, robots).await
}

/// [`run_web`] with the browser supplied, closing it when done
///
/// # Errors
///
/// Same as [`run_web`], minus the launch error
pub async fn run_web_with(
    run: &mut Run,
    provider: &dyn Provider,
    session: std::sync::Arc<dyn browser::BrowserSession>,
    start: &url::Url,
) -> Result<StudyOutcome> {
    run.require_attested()?;

    let guard = web_tools::NavGuard::new(start)
        .ok_or_else(|| stage_error("the web target URL has no host"))?;
    let robots = web_robots::RobotsCache::new(web_robots::http_client(&guard)?);

    run_web_shared(run, provider, session, start, robots).await
}

async fn run_web_shared(
    run: &mut Run,
    provider: &dyn Provider,
    session: std::sync::Arc<dyn browser::BrowserSession>,
    start: &url::Url,
    robots: web_robots::RobotsCache,
) -> Result<StudyOutcome> {
    let result = study_web(run, provider, &session, start, robots).await;

    session.close().await;

    result
}

fn web_target(run: &Run) -> Result<(url::Url, web_tools::NavGuard)> {
    let Target::Web { url } = &run.state.target else {
        return Err(stage_error("the target is not a web app"));
    };
    let start = url::Url::parse(url).map_err(|_| stage_error("the web target URL is invalid"))?;
    let guard = web_tools::NavGuard::new(&start)
        .ok_or_else(|| stage_error("the web target URL has no host or carries credentials"))?;

    Ok((start, guard))
}

/// Whether robots.txt closes `url` to automated tools, or cannot be read
///
/// Costs no model request. A host the navigation rules refuse is not contacted and answers
/// `false`, so Study reports the real reason
///
/// # Errors
///
/// Returns [`Error::Http`] when the HTTP client cannot be built
pub async fn closed_to_robots(url: &str) -> Result<bool> {
    let Ok(start) = url::Url::parse(url) else {
        return Ok(false);
    };
    let Some(guard) = web_tools::NavGuard::new(&start) else {
        return Ok(false);
    };

    if guard.check_host(&start).await.is_err() {
        return Ok(false);
    }

    let robots = web_robots::RobotsCache::new(web_robots::http_client(&guard)?);

    Ok(!robots.allows(&start).await)
}

/// Refuse a site whose robots.txt closes the start page, before any model request is paid for
async fn require_open_to_robots(robots: &web_robots::RobotsCache, start: &url::Url) -> Result<()> {
    if robots.allows(start).await {
        return Ok(());
    }

    Err(stage_error(format!(
        "{} closes this page to automated tools in robots.txt, or its robots.txt could not be read, \
         so it cannot be studied from its URL. Nothing was sent to a model. Put screenshots, help pages, and your own notes in a \
         folder and run `can open ./folder --original-name <NAME> --name <NAME>` instead",
        start.host_str().unwrap_or("The site")
    )))
}

async fn study_web(
    run: &mut Run,
    provider: &dyn Provider,
    session: &std::sync::Arc<dyn browser::BrowserSession>,
    start: &url::Url,
    robots: web_robots::RobotsCache,
) -> Result<StudyOutcome> {
    require_open_to_robots(&robots, start).await?;
    run.invalidate_from(Stage::Study)?;

    let study = run.dir(Stage::Study)?;
    let guard = web_tools::NavGuard::new(start)
        .ok_or_else(|| stage_error("the web target URL has no host"))?;
    let client = web_robots::http_client(&guard)?;
    let facts = web_fingerprint::fingerprint(&client, &robots, start).await?;
    let table = web_fingerprint::render_markdown(&facts);
    let raw_spec = seed_raw_spec(&study, &facts, &table)?;
    // Filter's leak checks need the page text the agent saw
    let session: std::sync::Arc<dyn browser::BrowserSession> = std::sync::Arc::new(
        page_log::PageLog::new(std::sync::Arc::clone(session), study.join(PAGES_DIR))?,
    );
    let tools = web_tools::web_tools(session, start, robots, raw_spec.clone())
        .ok_or_else(|| stage_error("the web target URL has no host"))?;
    let agent = crate::agent::Agent::new(
        Stage::Study,
        provider,
        WEB_SYSTEM_PROMPT.to_owned(),
        tools,
        Effort::High,
        run.transcripts_dir()?,
    )?
    .with_token_budget(STUDY_TOKEN_BUDGET);
    let outcome = agent
        .run(&format!(
            "Study the original web app starting at {start} and write every spec section."
        ))
        .await?;

    finish(run, &raw_spec, &table, outcome.usage)
}

/// Make sure the stack section starts with the detected table, keeping any notes the agent wrote
fn keep_stack_table(spec: &mut Spec, table: &str) {
    let section = spec.sections.entry(STACK_SECTION.to_owned()).or_default();

    if section.trim().is_empty() {
        table.clone_into(section);
    } else if !section.contains(table.trim()) && !has_table(section, table) {
        *section = format!("{table}\n{section}");
    }
}

/// Whether `section` already carries the detected table, even if the agent reformatted it
fn has_table(section: &str, table: &str) -> bool {
    table
        .lines()
        .find(|line| line.starts_with("| Component"))
        .is_some_and(|header| section.contains(header))
}

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: Stage::Study.name(),
        reason: reason.into(),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::Path;

    use std::sync::Arc;

    use serde_json::{Value, json};
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{run_repo, run_web, run_web_with};
    use crate::Error;
    use crate::model::ModelConfig;
    use crate::model::Reply;
    use crate::model::mock::ScriptedProvider;
    use crate::run::{Run, RunOptions, RunState, Stage};
    use crate::stages::spec::{SECTIONS, Spec};
    use crate::stages::stacks::StackChoice;
    use crate::stages::study::browser::fake::{FakePage, FakeSession, link};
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
                    extra_forbidden_names: Vec::new(),
                    canaries: Vec::new(),
                    allowed_names: Vec::new(),
                    allow_partial_leak_corpus: false,
                    max_build_tokens: None,
                    max_original_requests: None,
                },
                completed: Vec::new(),
                terms_version: TERMS_VERSION.to_owned(),
                terms_accepted_at: String::new(),
                attestations: vec![crate::terms::Attestation::confirm(
                    crate::terms::AttestationKind::Standard,
                )],
                created_at: "2026-12-17T15:30:00Z".to_owned(),
                sign_off: None,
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
            json!({ "section": section, "mode": "replace", "content": content }),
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
    async fn a_folder_target_gets_its_own_prompt_and_can_view_images() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());
        run.state.target = Target::Folder {
            location: dir.path().display().to_string(),
            name: "Acme Draw".to_owned(),
        };

        let provider =
            ScriptedProvider::new(full_script("## F1: Draw\nBehavior.\nAcceptance: drawn\n"));

        run_repo(&mut run, &provider).await.unwrap();

        let turn = &provider.turns()[0];

        assert!(turn.system.contains("You do not have the original itself"));
        assert!(turn.system.contains("never see"));
        assert!(turn.tools.iter().any(|tool| tool.name == "view_image"));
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
                json!({ "section": "05-stack.md", "mode": "replace", "content": "Notes: a single process.\n" }),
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
                json!({ "section": "10-features.md", "mode": "replace", "content": "## F1: One\nAcceptance: ok\n" }),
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
    async fn missing_source_and_non_web_target_are_stage_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());
        let provider = ScriptedProvider::new(Vec::new());

        assert!(matches!(
            run_repo(&mut run, &provider).await.unwrap_err(),
            Error::Stage { stage: "study", ref reason } if reason.contains("no source")
        ));
        assert!(matches!(
            run_web(&mut run, &provider).await.unwrap_err(),
            Error::Stage { stage: "study", ref reason } if reason.contains("not a web app")
        ));
    }

    async fn web_site() -> MockServer {
        let server = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&server)
            .await;
        Mock::given(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("server", "caddy")
                    .set_body_string("<script src=\"/_next/static/a.js\"></script>"),
            )
            .mount(&server)
            .await;

        server
    }

    fn web_run(root: &Path, url: &str) -> Run {
        let mut run = make_run(root);

        run.state.target = Target::Web {
            url: url.to_owned(),
        };

        run
    }

    fn web_session(base: &str) -> Arc<FakeSession> {
        Arc::new(FakeSession::new(vec![(
            &format!("{base}/"),
            FakePage {
                title: "Home".to_owned(),
                text: "A tool for notes".to_owned(),
                elements: vec![link(0, "Pricing", &format!("{base}/pricing"))],
                ..FakePage::default()
            },
        )]))
    }

    fn web_script(base: &str, features: &str) -> Vec<Reply> {
        let mut script = full_script(features);

        script[0] = Reply::tool_uses(vec![
            (
                "a".to_owned(),
                "navigate".to_owned(),
                json!({ "url": format!("{base}/") }),
            ),
            ("b".to_owned(), "read_page".to_owned(), json!({})),
            ("c".to_owned(), "network_log".to_owned(), json!({})),
        ]);

        script
    }

    #[tokio::test]
    async fn a_site_closed_to_robots_stops_before_any_model_request() {
        let server = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("User-agent: *\nDisallow: /\n"),
            )
            .mount(&server)
            .await;

        let base = server.uri();
        let dir = tempfile::tempdir().unwrap();
        let mut run = web_run(dir.path(), &base);
        let session = web_session(&base);
        // An empty script fails on the first model request with a different error
        let provider = ScriptedProvider::new(Vec::new());
        let start = url::Url::parse(&base).unwrap();
        let err = run_web_with(&mut run, &provider, session.clone(), &start)
            .await
            .unwrap_err();

        assert!(
            matches!(err, Error::Stage { stage: "study", ref reason } if reason.contains("robots.txt")),
            "{err}"
        );
        assert_eq!(session.loads().len(), 0);
        assert_eq!(session.closed(), 1);
    }

    #[tokio::test]
    async fn web_study_writes_the_raw_spec_and_closes_the_browser() {
        let server = web_site().await;
        let base = server.uri();
        let dir = tempfile::tempdir().unwrap();
        let mut run = web_run(dir.path(), &base);
        let session = web_session(&base);
        let provider = ScriptedProvider::new(web_script(
            &base,
            "## F1: Take notes\nAcceptance: a note saves\n",
        ));
        let start = url::Url::parse(&base).unwrap();
        let outcome = run_web_with(&mut run, &provider, session.clone(), &start)
            .await
            .unwrap();

        assert_eq!(outcome.features, 1);
        assert!(run.state.completed.contains(&Stage::Study));
        assert_eq!(session.closed(), 1);
        assert_eq!(session.loads(), [format!("{base}/")]);

        let page = std::fs::read_to_string(dir.path().join("study/pages/1.txt")).unwrap();

        assert!(page.contains("A tool for notes"));
        assert!(page.contains("Pricing"));

        let facts: Value =
            serde_json::from_slice(&std::fs::read(dir.path().join("study/stack.json")).unwrap())
                .unwrap();

        assert!(
            facts
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["value"] == "Next.js")
        );

        let stack = std::fs::read_to_string(dir.path().join("study/raw-spec/05-stack.md")).unwrap();

        assert!(stack.contains("Next.js"));
        assert!(stack.contains("response headers"));

        for name in SECTIONS {
            assert!(
                dir.path().join("study/raw-spec").join(name).is_file(),
                "{name}"
            );
        }

        let turn = &provider.turns()[0];

        assert!(turn.system.contains("headless browser"));
        assert!(turn.system.contains("the original"));
        assert_eq!(
            turn.tools
                .iter()
                .map(|t| t.name.as_str())
                .collect::<Vec<_>>(),
            [
                "click",
                "navigate",
                "network_log",
                "read_page",
                "screenshot",
                "type_text",
                "write_spec_section"
            ]
        );
        assert!(turn.messages[0].to_string().contains(&format!(
            "Study the original web app starting at {base}/ and write every spec section."
        )));
    }

    #[tokio::test]
    async fn web_study_closes_the_browser_on_failure() {
        let server = web_site().await;
        let base = server.uri();
        let dir = tempfile::tempdir().unwrap();
        let mut run = web_run(dir.path(), &base);
        let session = web_session(&base);
        let provider = ScriptedProvider::new(web_script(&base, "Nothing to list.\n"));
        let start = url::Url::parse(&base).unwrap();
        let err = run_web_with(&mut run, &provider, session.clone(), &start)
            .await
            .unwrap_err();

        assert!(matches!(
            err,
            Error::Stage { stage: "study", ref reason } if reason.contains("no features")
        ));
        assert_eq!(session.closed(), 1);
        assert!(!run.state.completed.contains(&Stage::Study));
    }
    #[tokio::test]
    async fn a_few_features_without_acceptance_only_warn() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let mut features = String::new();

        for index in 1..=10 {
            let _ = write!(features, "## F{index}: Item\nAcceptance: ok\n\n");
        }

        features.push_str("## F11: Bare\ntext only\n");

        let provider = ScriptedProvider::new(full_script(&features));
        let outcome = run_repo(&mut run, &provider).await.unwrap();

        assert_eq!(outcome.warnings.len(), 1);
        assert!(outcome.warnings[0].contains("F11"));
    }

    #[tokio::test]
    async fn too_many_features_without_acceptance_fail_naming_ids() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let provider = ScriptedProvider::new(full_script(
            "## F1: A\nAcceptance: ok\n## F2: B\nno criteria\n## F3: C\n",
        ));
        let err = run_repo(&mut run, &provider).await.unwrap_err();

        assert!(matches!(
            err,
            Error::Stage { stage: "study", ref reason }
                if reason.contains("F2, F3") && reason.contains("acceptance")
        ));
        assert!(!run.state.completed.contains(&Stage::Study));
    }

    #[tokio::test]
    async fn duplicate_feature_ids_fail_naming_ids() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let provider = ScriptedProvider::new(full_script(
            "## F1: A\nAcceptance: ok\n## F2: B\nAcceptance: ok\n## F2: Again\nAcceptance: ok\n",
        ));
        let err = run_repo(&mut run, &provider).await.unwrap_err();

        assert!(matches!(
            err,
            Error::Stage { stage: "study", ref reason }
                if reason.contains("duplicate") && reason.contains("F2")
        ));
    }

    #[tokio::test]
    async fn an_invalid_section_name_is_reported_to_the_agent_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = make_run(dir.path());

        with_source(dir.path());

        let mut script = full_script("## F1: Serve pages\nAcceptance: ok\n");

        script.insert(
            1,
            Reply::tool_use(
                "bad",
                "write_spec_section",
                json!({ "section": "../evil.md", "mode": "replace", "content": "x" }),
            ),
        );

        let provider = ScriptedProvider::new(script);

        run_repo(&mut run, &provider).await.unwrap();

        assert!(!dir.path().join("study/evil.md").exists());
        assert!(!dir.path().join("study/raw-spec/evil.md").exists());

        let turns = provider.turns();
        let seen: String = turns
            .last()
            .unwrap()
            .messages
            .iter()
            .map(ToString::to_string)
            .collect();

        // The schema enum or the tool itself rejects it; either way the model sees an error
        assert!(seen.contains("\"is_error\":true"), "{seen}");
    }

    #[test]
    fn a_reformatted_stack_table_is_not_duplicated() {
        let table = "# Stack of the original\n\nDetected.\n\n| Component | Value | Confidence | Evidence |\n| --- | --- | --- | --- |\n| a | b | 0.90 | c |\n";
        let mut spec = Spec::default();

        spec.sections.insert(
            "05-stack.md".to_owned(),
            "| Component | Value | Confidence | Evidence |\n| a | b |\n".to_owned(),
        );
        super::keep_stack_table(&mut spec, table);

        assert_eq!(
            spec.sections["05-stack.md"].matches("| Component").count(),
            1
        );
    }
}
