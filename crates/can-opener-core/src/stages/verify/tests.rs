use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use wiremock::matchers::path;
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::host::{
    HostRequest, HostResponse, HostState, HttpRun, ImporterPlan, ImporterRun, RebuildHost,
};
use super::http::{HttpClient, HttpRequest, HttpResponse};
use super::importer::{ImporterReport, ImporterStatus, judge};
use super::rebuild::map_tests;
use super::{OriginalSide, Outcome, Parity, run_with};
use crate::Error;
use crate::model::mock::ScriptedProvider;
use crate::model::{ModelConfig, Reply, Usage};
use crate::run::{Run, RunOptions, RunState, Stage};
use crate::sandbox::ExecResult;
use crate::stages::build::manifest::AppManifest;
use crate::stages::build::{BuildReport, BuildSandbox, SandboxFactory, TestsReport};
use crate::stages::scenario::{Scenario, Step};
use crate::stages::spec::SECTIONS;
use crate::stages::stacks::{ResolvedStack, StackChoice, profile};
use crate::stages::study::browser::BrowserSession;
use crate::stages::study::browser::fake::{FakePage, FakeSession, link};
use crate::target::Target;
use crate::terms::TERMS_VERSION;
use crate::util::write_json_atomic;

const FEATURES: &str = "## F1: Items\nItems.\nAcceptance: items work\n\n\
                        ## F2: Pages\nPages.\nAcceptance: pages work\n";
const ORIGINAL_BODY: &str = "ORIGINAL-SECRET-BODY {\"id\":1}";
const ORIGINAL_PAGE: &str = "ORIGINAL-PAGE-TEXT";
const MANIFEST: &str = r#"{"start_cmd":"bun src/app.ts","port":3000,"health_path":"/health"}"#;

fn options(sample: Option<PathBuf>, max_tokens: Option<u64>) -> RunOptions {
    RunOptions {
        new_name: "gizmo".to_owned(),
        license: "Apache-2.0".to_owned(),
        stack: StackChoice::Profile {
            id: "typescript".to_owned(),
        },
        toggles: Vec::new(),
        sample_export: sample,
        model: ModelConfig::default(),
        extra_forbidden_names: Vec::new(),
        canaries: vec!["ZXQ-CANARY-7731".to_owned()],
        allowed_names: Vec::new(),
        allow_partial_leak_corpus: false,
        max_build_tokens: max_tokens,
        max_original_requests: None,
    }
}

struct Fixture {
    dir: tempfile::TempDir,
    run: Run,
}

fn fixture(target: Target, manifest: Option<&str>) -> Fixture {
    fixture_with(target, manifest, None, None, vec![Stage::Build])
}

fn fixture_with(
    target: Target,
    manifest: Option<&str>,
    sample: Option<PathBuf>,
    max_tokens: Option<u64>,
    done: Vec<Stage>,
) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    for sub in ["spec", "build", "stack"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }

    for name in SECTIONS {
        let text = if name == "10-features.md" {
            FEATURES
        } else {
            "Neutral description of behavior.\n"
        };

        std::fs::write(root.join("spec").join(name), text).unwrap();
    }

    if let Some(manifest) = manifest {
        std::fs::write(root.join("build/can-opener.json"), manifest).unwrap();
    }

    let p = profile("typescript").unwrap();
    let stack = ResolvedStack {
        summary: "TypeScript".to_owned(),
        image: p.image.to_owned(),
        test_cmd: p.test_cmd.to_owned(),
        registries: p.registries.iter().map(|r| (*r).to_owned()).collect(),
        languages: Vec::new(),
        guidance: "Use it.".to_owned(),
        notes: Vec::new(),
    };

    write_json_atomic(&root.join("stack/resolved.json"), &stack).unwrap();
    write_json_atomic(&root.join("build-report.json"), &report(Usage::default())).unwrap();

    let mut completed = vec![Stage::Scout, Stage::Study, Stage::Filter];

    completed.extend(done);

    crate::stages::scout::write_test_report(root, false);

    let run = Run {
        root: root.to_path_buf(),
        state: RunState {
            id: "20261217-153000-abcd".to_owned(),
            target,
            options: options(sample, max_tokens),
            completed,
            terms_version: TERMS_VERSION.to_owned(),
            terms_accepted_at: String::new(),
            attestations: vec![crate::terms::Attestation::confirm(
                crate::terms::AttestationKind::Standard,
            )],
            created_at: "2026-12-17T15:30:00Z".to_owned(),
            sign_off: None,
        },
    };

    Fixture { dir, run }
}

fn report(usage: Usage) -> BuildReport {
    BuildReport {
        tests: TestsReport {
            command: "bun test".to_owned(),
            passed: true,
            exit_code: 0,
            timed_out: false,
        },
        missing_feature_tests: Vec::new(),
        features: 2,
        files: 1,
        unsafe_entries: 0,
        unsafe_scan: None,
        toggles: Vec::new(),
        stack_summary: "TypeScript".to_owned(),
        leak_rounds: 0,
        post_files: Vec::new(),
        usage,
        flagged_commands: Vec::new(),
        warnings: Vec::new(),
    }
}

fn web() -> Target {
    Target::Web {
        url: "https://zorbo.net".to_owned(),
    }
}

fn repo() -> Target {
    Target::Repo {
        location: "https://example.com/zorbo/quillmark".to_owned(),
    }
}

// Sandbox and factory fakes

#[derive(Default)]
struct SandboxLog {
    commands: Mutex<Vec<String>>,
    starts: AtomicUsize,
    torn: AtomicUsize,
    sample_starts: Mutex<Vec<(PathBuf, Vec<String>)>>,
    work_starts: Mutex<Vec<PathBuf>>,
}

struct FakeFactory(Arc<SandboxLog>);

struct FakeSandbox(Arc<SandboxLog>);

#[async_trait::async_trait]
impl SandboxFactory for FakeFactory {
    async fn start(
        &self,
        _run_id: &str,
        _stack: &ResolvedStack,
        _spec_dir: &Path,
        _build_dir: &Path,
    ) -> crate::Result<Box<dyn BuildSandbox>> {
        self.0.starts.fetch_add(1, Ordering::SeqCst);

        Ok(Box::new(FakeSandbox(Arc::clone(&self.0))))
    }

    async fn start_with_sample(
        &self,
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
        sample_dir: &Path,
    ) -> crate::Result<Box<dyn BuildSandbox>> {
        let mut names: Vec<String> = std::fs::read_dir(sample_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();

        names.sort();
        self.0
            .sample_starts
            .lock()
            .unwrap()
            .push((sample_dir.to_path_buf(), names));
        self.0
            .work_starts
            .lock()
            .unwrap()
            .push(build_dir.to_path_buf());

        // What an importer does: it leaves the user's data in the folder mounted at /work
        std::fs::write(build_dir.join("imported-user-data.db"), "PRIVATE-ROWS").unwrap();

        self.start(run_id, stack, spec_dir, build_dir).await
    }
}

#[async_trait::async_trait]
impl BuildSandbox for FakeSandbox {
    async fn exec(&self, command: &str, _timeout: Duration) -> crate::Result<ExecResult> {
        self.0.commands.lock().unwrap().push(command.to_owned());

        Ok(exec_result(0, "", ""))
    }

    async fn teardown(&self) -> crate::Result<()> {
        self.0.torn.fetch_add(1, Ordering::SeqCst);

        Ok(())
    }
}

fn exec_result(code: i32, stdout: &str, stderr: &str) -> ExecResult {
    ExecResult {
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
        exit_code: code,
        timed_out: false,
        unsafe_entries: 0,
        work_bytes: 0,
        error: None,
    }
}

// The rebuild host: fails the first `fail_calls` HTTP runs, then passes

struct FakeHost {
    fail_calls: usize,
    calls: AtomicUsize,
    state: HostState,
    importer: Mutex<Option<ImporterRun>>,
    tests: Mutex<Option<ExecResult>>,
}

impl FakeHost {
    fn new(fail_calls: usize) -> Arc<Self> {
        Arc::new(Self {
            fail_calls,
            calls: AtomicUsize::new(0),
            state: HostState::Ran,
            importer: Mutex::new(None),
            tests: Mutex::new(None),
        })
    }
}

#[async_trait::async_trait]
impl RebuildHost for FakeHost {
    async fn run_http(
        &self,
        _manifest: &AppManifest,
        groups: &[Vec<HostRequest>],
    ) -> crate::Result<HttpRun> {
        let call = self.calls.fetch_add(1, Ordering::SeqCst) + 1;
        let failing = call <= self.fail_calls;

        Ok(HttpRun {
            state: self.state,
            groups: groups
                .iter()
                .map(|group| {
                    group
                        .iter()
                        .map(|request| {
                            Some(if failing {
                                HostResponse {
                                    status: 500,
                                    missing_keys: Vec::new(),
                                    snippet: format!("rebuild says 500 on {}", request.path),
                                    unsupported: false,
                                }
                            } else {
                                HostResponse {
                                    status: request.expect_status,
                                    missing_keys: Vec::new(),
                                    snippet: String::new(),
                                    unsupported: false,
                                }
                            })
                        })
                        .collect()
                })
                .collect(),
            log: "app log line".to_owned(),
        })
    }

    async fn run_importer(
        &self,
        _manifest: &AppManifest,
        _plan: &ImporterPlan,
    ) -> crate::Result<ImporterRun> {
        Ok(self
            .importer
            .lock()
            .unwrap()
            .clone()
            .expect("importer scripted"))
    }

    async fn run_tests(&self, _command: &str) -> crate::Result<ExecResult> {
        Ok(self
            .tests
            .lock()
            .unwrap()
            .clone()
            .unwrap_or_else(|| exec_result(0, "", "")))
    }
}

// The original: a fake HTTP client behind real guards, robots from a local server

#[derive(Default)]
struct FakeHttp {
    routes: HashMap<String, (u16, String)>,
    calls: Mutex<Vec<(String, String)>>,
}

impl FakeHttp {
    fn serving(routes: &[(&str, u16, &str)]) -> Arc<Self> {
        Arc::new(Self {
            routes: routes
                .iter()
                .map(|(p, s, b)| ((*p).to_owned(), (*s, (*b).to_owned())))
                .collect(),
            calls: Mutex::new(Vec::new()),
        })
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait::async_trait]
impl HttpClient for FakeHttp {
    async fn send(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        self.calls
            .lock()
            .unwrap()
            .push((request.method.clone(), request.url.path().to_owned()));

        self.routes
            .get(request.url.path())
            .map(|(status, body)| HttpResponse {
                status: *status,
                body: body.clone(),
            })
            .ok_or_else(|| "the connection failed".to_owned())
    }
}

async fn robots_server() -> MockServer {
    let server = MockServer::start().await;

    Mock::given(path("/robots.txt"))
        .respond_with(
            ResponseTemplate::new(200).set_body_string("User-agent: *\nDisallow: /private\n"),
        )
        .mount(&server)
        .await;

    server
}

fn original(
    server: &MockServer,
    http: &Arc<FakeHttp>,
    browser: Option<Arc<dyn BrowserSession>>,
) -> OriginalSide {
    let base = url::Url::parse(&server.uri()).unwrap();
    let robots = crate::stages::study::web_robots::RobotsCache::new(
        crate::stages::study::web_robots::http_client(
            &crate::stages::study::web_tools::NavGuard::new(&base).unwrap(),
        )
        .unwrap(),
    );

    OriginalSide::new(
        base,
        Arc::clone(http) as Arc<dyn HttpClient>,
        browser,
        robots,
    )
    .unwrap()
    .with_interval(Duration::ZERO)
}

// Scenario scripts

fn step_http(method: &str, p: &str, status: u16, keys: &[&str]) -> Value {
    json!({ "do": "http", "method": method, "path": p, "expect_status": status,
            "expect_keys": keys })
}

fn write_call(n: usize, scenario: &Value) -> (String, String, Value) {
    (
        format!("w{n}"),
        "write_scenario".to_owned(),
        scenario.clone(),
    )
}

fn scenario_json(id: &str, feature: &str, rebuild_only: bool, steps: &[Value]) -> Value {
    json!({ "id": id, "feature": feature, "rebuild_only": rebuild_only, "steps": steps })
}

fn generation(scenarios: &[Value]) -> Vec<Reply> {
    vec![
        Reply::tool_uses(
            scenarios
                .iter()
                .enumerate()
                .map(|(n, s)| write_call(n, s))
                .collect(),
        ),
        Reply::text("done"),
    ]
}

fn parity(root: &Path) -> Parity {
    serde_json::from_slice(&std::fs::read(root.join("verify/parity.json")).unwrap()).unwrap()
}

fn importer_report(root: &Path) -> ImporterReport {
    serde_json::from_slice(&std::fs::read(root.join("verify/importer.json")).unwrap()).unwrap()
}

fn hosting(
    host: &Arc<FakeHost>,
) -> impl Fn(Arc<dyn BuildSandbox>) -> Arc<dyn RebuildHost> + Send + Sync + use<> {
    let host = Arc::clone(host);

    move |_sandbox| Arc::clone(&host) as Arc<dyn RebuildHost>
}

fn row<'a>(parity: &'a Parity, id: &str) -> &'a super::ScenarioResult {
    parity.scenarios.iter().find(|r| r.id == id).unwrap()
}

#[tokio::test]
async fn parity_counts_matches_and_leaves_out_what_cannot_be_checked() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/items", 200, ORIGINAL_BODY), ("/items/1", 404, "gone")]);
    let mut fx = fixture(web(), Some(MANIFEST));
    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &["id"])],
        ),
        scenario_json(
            "F1-create",
            "F1",
            true,
            &[step_http("POST", "/items", 201, &[])],
        ),
        scenario_json(
            "F2-view",
            "F2",
            false,
            &[step_http("GET", "/items/1", 200, &[])],
        ),
        scenario_json(
            "F2-page",
            "F2",
            false,
            &[json!({ "do": "visit", "path": "/items" })],
        ),
    ]));
    let host = FakeHost::new(0);
    let factory = FakeFactory(Arc::default());
    let side = original(&server, &http, None);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &factory,
        Some(&side),
        &hosting(&host),
    )
    .await
    .unwrap();

    // list passes on both, create is skipped on the original by policy, view fails on the
    // original (404), and page steps cannot run on the rebuild so that one is not checked
    assert_eq!(outcome.headline.matched, 2);
    assert_eq!(outcome.headline.total, 3);
    assert_eq!(outcome.headline.compared_match, 1);
    assert_eq!(outcome.headline.spec_only_pass, 1);
    assert_eq!(outcome.headline.unchecked, 1);
    assert_eq!(
        outcome.headline.text,
        "1 of 3 checked behaviors match the original; 1 follow the spec only; 1 not checkable"
    );
    assert_eq!(outcome.fix_rounds, 0);

    let saved = parity(fx.dir.path());

    assert_eq!(saved.headline, outcome.headline);
    assert_eq!(row(&saved, "F1-list").original, Outcome::Pass);
    assert_eq!(row(&saved, "F1-create").original, Outcome::Skipped);
    assert_eq!(row(&saved, "F1-create").rebuild, Outcome::Pass);
    assert_eq!(row(&saved, "F2-view").original, Outcome::Fail);
    assert_eq!(row(&saved, "F2-view").rebuild, Outcome::Pass);
    assert_eq!(row(&saved, "F2-page").rebuild, Outcome::Skipped);
    assert!(
        row(&saved, "F2-page")
            .reason
            .as_ref()
            .unwrap()
            .contains("publishes no port")
    );
    assert!(fx.run.state.completed.contains(&Stage::Verify));
    assert_eq!(
        importer_report(fx.dir.path()).status,
        ImporterStatus::Skipped
    );
}

#[tokio::test]
async fn the_original_only_sees_get_requests_on_read_only_scenarios() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/items", 200, "{}")]);
    let mut fx = fixture(web(), Some(MANIFEST));
    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F1-create",
            "F1",
            true,
            &[step_http("GET", "/items", 200, &[])],
        ),
        // Not flagged, but it deletes: still never sent to the original
        scenario_json(
            "F2-remove",
            "F2",
            false,
            &[
                step_http("GET", "/items", 200, &[]),
                step_http("DELETE", "/items", 204, &[]),
            ],
        ),
    ]));
    let host = FakeHost::new(0);
    let side = original(&server, &http, None);

    run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        Some(&side),
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(http.calls(), [("GET".to_owned(), "/items".to_owned())]);

    let saved = parity(fx.dir.path());

    assert_eq!(row(&saved, "F1-create").original, Outcome::Skipped);
    assert!(
        row(&saved, "F1-create")
            .reason
            .as_ref()
            .unwrap()
            .contains("rebuild-only")
    );
    assert!(
        row(&saved, "F2-remove")
            .reason
            .as_ref()
            .unwrap()
            .contains("DELETE")
    );
}

fn scenario(id: &str, steps: Vec<Step>) -> Scenario {
    Scenario {
        id: id.to_owned(),
        feature: "F1".to_owned(),
        rebuild_only: false,
        steps,
    }
}

fn get(p: &str) -> Step {
    Step::Http {
        method: "GET".to_owned(),
        path: p.to_owned(),
        body: None,
        expect_status: 200,
        expect_keys: Vec::new(),
    }
}

#[tokio::test]
async fn guards_refuse_blocked_paths_and_robots_on_the_original() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/account/settings", 200, "x"), ("/private/data", 200, "x")]);
    let side = original(&server, &http, None);

    // A blocked path word (login, account, billing, ...)
    let blocked = side
        .run(&scenario("F1-a", vec![get("/account/settings")]))
        .await;

    assert_eq!(blocked.outcome, Outcome::Skipped);
    assert!(blocked.reason.unwrap().contains("blocked"));

    // robots.txt
    let robots = side
        .run(&scenario("F1-b", vec![get("/private/data")]))
        .await;

    assert_eq!(robots.outcome, Outcome::Skipped);
    assert!(robots.reason.unwrap().contains("robots.txt"));

    // Nothing was requested for either
    assert_eq!(http.calls().len(), 0);
}

#[tokio::test]
async fn original_requests_are_paced() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/a", 200, "x")]);
    let base = url::Url::parse(&server.uri()).unwrap();
    let robots = crate::stages::study::web_robots::RobotsCache::new(
        crate::stages::study::web_robots::http_client(
            &crate::stages::study::web_tools::NavGuard::new(&base).unwrap(),
        )
        .unwrap(),
    );
    let side = OriginalSide::new(base, Arc::clone(&http) as Arc<dyn HttpClient>, None, robots)
        .unwrap()
        .with_interval(Duration::from_millis(200));
    let started = std::time::Instant::now();
    let result = side
        .run(&scenario("F1-a", vec![get("/a"), get("/a"), get("/a")]))
        .await;

    assert_eq!(result.outcome, Outcome::Pass);
    assert!(
        started.elapsed() >= Duration::from_millis(380),
        "{:?}",
        started.elapsed()
    );
}

#[tokio::test]
async fn browser_steps_run_on_the_original_under_the_guards() {
    let server = robots_server().await;
    let base = server.uri();
    let http = FakeHttp::serving(&[]);
    let session = Arc::new(FakeSession::new(vec![
        (
            &format!("{base}/items"),
            FakePage {
                title: "Items".to_owned(),
                text: "Your items are listed".to_owned(),
                elements: vec![link(0, "Open billing", &format!("{base}/billing"))],
                ..FakePage::default()
            },
        ),
        (&format!("{base}/billing"), FakePage::default()),
    ]));
    let side = original(
        &server,
        &http,
        Some(Arc::clone(&session) as Arc<dyn BrowserSession>),
    );
    let page = side
        .run(&scenario(
            "F1-a",
            vec![
                Step::Visit {
                    path: "/items".to_owned(),
                },
                Step::ExpectText {
                    contains: "ITEMS ARE LISTED".to_owned(),
                },
            ],
        ))
        .await;

    assert_eq!(page.outcome, Outcome::Pass, "{:?}", page.reason);

    let wrong = side
        .run(&scenario(
            "F1-b",
            vec![
                Step::Visit {
                    path: "/items".to_owned(),
                },
                Step::ExpectText {
                    contains: "nothing like this".to_owned(),
                },
            ],
        ))
        .await;

    assert_eq!(wrong.outcome, Outcome::Fail);

    // A click that would open a blocked page is refused before it happens
    let refused = side
        .run(&scenario(
            "F1-c",
            vec![
                Step::Visit {
                    path: "/items".to_owned(),
                },
                Step::Click {
                    text: "open billing".to_owned(),
                },
            ],
        ))
        .await;

    assert_eq!(refused.outcome, Outcome::Skipped);
    assert_eq!(session.clicked().len(), 0);

    // Without a browser, page steps are skipped with a reason
    let none = original(&server, &http, None)
        .run(&scenario(
            "F1-d",
            vec![Step::Visit {
                path: "/items".to_owned(),
            }],
        ))
        .await;

    assert_eq!(none.outcome, Outcome::Skipped);
    assert!(none.reason.unwrap().contains("no browser"));
}

#[tokio::test]
async fn fix_rounds_never_carry_the_originals_responses() {
    let server = robots_server().await;
    let base = server.uri();
    let http = FakeHttp::serving(&[("/items", 200, ORIGINAL_BODY)]);
    let session = Arc::new(FakeSession::new(vec![(
        &format!("{base}/items"),
        FakePage {
            title: "Items".to_owned(),
            text: ORIGINAL_PAGE.to_owned(),
            ..FakePage::default()
        },
    )]));
    let mut fx = fixture(web(), Some(MANIFEST));
    let mut replies = generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &["id"])],
        ),
        scenario_json(
            "F2-page",
            "F2",
            false,
            &[
                json!({ "do": "visit", "path": "/items" }),
                json!({ "do": "expect_text", "contains": "PAGE-TEXT" }),
            ],
        ),
        scenario_json(
            "F2-api",
            "F2",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
    ]);

    // Three fix rounds; a fourth would exhaust the script and fail the test
    replies.extend([
        Reply::text("fixed 1"),
        Reply::text("fixed 2"),
        Reply::text("fixed 3"),
    ]);

    let provider = ScriptedProvider::new(replies);
    let host = FakeHost::new(usize::MAX);
    let log = Arc::new(SandboxLog::default());
    let side = original(&server, &http, Some(session as Arc<dyn BrowserSession>));
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::clone(&log)),
        Some(&side),
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(outcome.fix_rounds, 3);
    assert_eq!(host.calls.load(Ordering::SeqCst), 4);
    assert_eq!(
        outcome.headline.text,
        "0 of 2 checked behaviors match the original; 1 not checkable"
    );

    // The original answered the page and the API, and none of it reached any model turn
    assert!(http.calls().len() >= 2);

    let everything = format!("{:?}", provider.turns());

    assert!(!everything.contains("ORIGINAL-SECRET-BODY"));
    assert!(!everything.contains(ORIGINAL_PAGE));

    // The fix task states the rebuild's own failure, from the scenario and the rebuild's output
    let first_fix = format!("{:?}", provider.turns()[2].messages);

    assert!(first_fix.contains("Scenario F1-list (feature F1) failed at step 1"));
    assert!(first_fix.contains("expected status 200, got 500"));
    assert!(first_fix.contains("rebuild says 500 on /items"));
    assert!(first_fix.contains("app log line"));

    // The post-checks ran once at the end: the tests, then the post files
    let commands = log.commands.lock().unwrap().clone();

    assert!(commands.iter().any(|c| c == "bun test"));
    assert!(fx.dir.path().join("build/LICENSE").is_file());
    assert_eq!(log.torn.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_fix_that_works_ends_the_loop_and_updates_the_report() {
    let mut fx = fixture(repo(), Some(MANIFEST));
    let mut replies = generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]);

    replies.push(Reply::text("fixed"));

    let provider = ScriptedProvider::new(replies);
    let host = FakeHost::new(1);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(outcome.fix_rounds, 1);
    assert_eq!(
        outcome.headline.text,
        "0 of 4 checked behaviors match the original; 4 follow the spec only"
    );

    let saved: BuildReport =
        serde_json::from_slice(&std::fs::read(fx.dir.path().join("build-report.json")).unwrap())
            .unwrap();

    assert!(saved.post_files.contains(&"LICENSE".to_owned()));

    // Repo targets map the tests to features, and the original is not run
    let parity = parity(fx.dir.path());

    assert_eq!(row(&parity, "tests-F1").rebuild, Outcome::Pass);
    assert_eq!(row(&parity, "F1-list").original, Outcome::Skipped);
    assert!(
        row(&parity, "F1-list")
            .reason
            .as_ref()
            .unwrap()
            .contains("not supported")
    );
}

#[tokio::test]
async fn a_spent_token_budget_skips_the_fix_loop() {
    let mut fx = fixture_with(web(), Some(MANIFEST), None, Some(100), vec![Stage::Build]);

    write_json_atomic(
        &fx.dir.path().join("build-report.json"),
        &report(Usage {
            input_tokens: 60,
            output_tokens: 40,
            ..Usage::default()
        }),
    )
    .unwrap();

    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]));
    let host = FakeHost::new(usize::MAX);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(outcome.fix_rounds, 0);
    assert_eq!(host.calls.load(Ordering::SeqCst), 1);
    assert!(parity(fx.dir.path()).notes[0].contains("budget"));
}

#[tokio::test]
async fn a_web_rebuild_without_a_manifest_fails_and_is_sent_back() {
    let mut fx = fixture(web(), None);
    let mut replies = generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]);

    replies.extend((0..3).map(|_| Reply::text("tried")));

    let provider = ScriptedProvider::new(replies);
    let host = FakeHost::new(0);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(outcome.fix_rounds, 3);
    assert_eq!(host.calls.load(Ordering::SeqCst), 0);
    assert!(format!("{:?}", provider.turns()[2].messages).contains("can-opener.json is missing"));
}

#[tokio::test]
async fn an_app_that_does_not_start_is_a_failure() {
    let mut fx = fixture(web(), Some(MANIFEST));
    let provider = ScriptedProvider::new({
        let mut replies = generation(&[
            scenario_json(
                "F1-list",
                "F1",
                false,
                &[step_http("GET", "/items", 200, &[])],
            ),
            scenario_json(
                "F2-list",
                "F2",
                false,
                &[step_http("GET", "/pages", 200, &[])],
            ),
        ]);

        replies.extend((0..3).map(|_| Reply::text("tried")));
        replies
    });
    let host = Arc::new(FakeHost {
        fail_calls: 0,
        calls: AtomicUsize::new(0),
        state: HostState::Down,
        importer: Mutex::new(None),
        tests: Mutex::new(None),
    });
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(
        outcome.headline.text,
        "0 of 2 checked behaviors match the original"
    );
    assert!(
        row(&parity(fx.dir.path()), "F1-list")
            .reason
            .as_ref()
            .unwrap()
            .contains("did not answer /health")
    );
}

#[tokio::test]
async fn verify_needs_build_and_a_usable_sample() {
    let provider = ScriptedProvider::new(Vec::new());
    let host = FakeHost::new(0);
    let mut early = fixture_with(web(), Some(MANIFEST), None, None, Vec::new());
    let err = run_with(
        &mut early.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap_err();

    assert!(matches!(err, Error::Stage { reason, .. } if reason.contains("Build is not done")));

    let mut missing = fixture_with(
        web(),
        Some(MANIFEST),
        Some(PathBuf::from("/nonexistent/sample")),
        None,
        vec![Stage::Build],
    );
    let err = run_with(
        &mut missing.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap_err();

    assert!(
        matches!(err, Error::Stage { reason, .. } if reason.contains("sample export does not exist"))
    );
}

#[tokio::test]
async fn a_rerun_clears_the_old_results() {
    let mut fx = fixture_with(
        web(),
        Some(MANIFEST),
        None,
        None,
        vec![Stage::Build, Stage::Verify, Stage::Audit],
    );

    std::fs::create_dir_all(fx.dir.path().join("verify/scenarios")).unwrap();
    std::fs::write(fx.dir.path().join("verify/scenarios/F9-stale.json"), "{}").unwrap();
    std::fs::write(fx.dir.path().join("verify/old.txt"), "old").unwrap();

    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]));
    let host = FakeHost::new(0);

    run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert!(
        !fx.dir
            .path()
            .join("verify/scenarios/F9-stale.json")
            .exists()
    );
    assert!(!fx.dir.path().join("verify/old.txt").exists());
    assert!(fx.run.state.completed.contains(&Stage::Verify));
    // Audit comes after Verify, so a rerun makes it stale
    assert!(!fx.run.state.completed.contains(&Stage::Audit));
}

// Importer

fn sample_dir() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();

    std::fs::write(dir.path().join("export.csv"), "a,b\n1,2\n").unwrap();

    dir
}

fn importer_run(exit: i32, out: &str, count_http: Option<(u16, &str)>) -> ImporterRun {
    ImporterRun {
        state: HostState::Ran,
        importer_exit: Some(exit),
        importer_out: out.to_owned(),
        count_exit: None,
        count_out: String::new(),
        count_http: count_http.map(|(c, b)| (c, b.to_owned())),
    }
}

const IMPORTER_MANIFEST: &str = r#"{"start_cmd":"bun src/app.ts","port":3000,"health_path":"/health","importer_cmd":"bun importer/run.ts","count_path":"/count"}"#;

async fn run_importer_case(
    manifest: Option<&str>,
    sample: Option<&Path>,
    ran: Option<ImporterRun>,
) -> (ImporterReport, Arc<SandboxLog>, Fixture) {
    let mut fx = fixture_with(
        repo(),
        manifest,
        sample.map(Path::to_path_buf),
        None,
        vec![Stage::Build],
    );
    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]));
    let host = FakeHost::new(0);

    *host.importer.lock().unwrap() = ran;

    let log = Arc::new(SandboxLog::default());

    run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::clone(&log)),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    let saved = importer_report(fx.dir.path());

    (saved, log, fx)
}

#[tokio::test]
async fn importer_without_a_sample_is_skipped() {
    let (saved, log, _fx) = run_importer_case(Some(IMPORTER_MANIFEST), None, None).await;

    assert_eq!(saved.status, ImporterStatus::Skipped);
    assert!(log.sample_starts.lock().unwrap().is_empty());
}

#[tokio::test]
async fn importer_with_a_sample_mounts_a_copy_and_compares_counts() {
    let sample = sample_dir();
    let (saved, log, _fx) = run_importer_case(
        Some(IMPORTER_MANIFEST),
        Some(sample.path()),
        Some(importer_run(
            0,
            "loading\nimported: 3",
            Some((200, r#"{"count": 3}"#)),
        )),
    )
    .await;

    assert_eq!(saved.status, ImporterStatus::Verified);
    assert_eq!(saved.imported, Some(3));
    assert_eq!(saved.stored, Some(3));

    // One sandbox for the scenarios and fixes, a separate one with a copy of the sample
    let starts = log.sample_starts.lock().unwrap().clone();

    assert_eq!(starts.len(), 1);
    assert_ne!(starts[0].0, sample.path());
    assert_eq!(starts[0].1, ["export.csv"]);
    assert_eq!(log.starts.load(Ordering::SeqCst), 2);
    assert_eq!(log.torn.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn importer_missing_is_recorded_without_starting_a_sandbox() {
    let sample = sample_dir();

    for manifest in [Some(MANIFEST), None] {
        let (saved, log, _fx) = run_importer_case(manifest, Some(sample.path()), None).await;

        assert_eq!(saved.status, ImporterStatus::ImporterMissing);
        assert!(log.sample_starts.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn a_failing_importer_is_recorded() {
    let sample = sample_dir();
    let (saved, _log, _fx) = run_importer_case(
        Some(IMPORTER_MANIFEST),
        Some(sample.path()),
        Some(importer_run(2, "boom", None)),
    )
    .await;

    assert_eq!(saved.status, ImporterStatus::Failed);
    assert_eq!(saved.importer_exit, Some(2));
}

#[tokio::test]
async fn a_sample_with_a_symlink_is_refused() {
    let sample = sample_dir();
    let outside = tempfile::tempdir().unwrap();

    #[cfg(unix)]
    std::os::unix::fs::symlink(outside.path(), sample.path().join("link")).unwrap();

    let mut fx = fixture_with(
        web(),
        Some(IMPORTER_MANIFEST),
        Some(sample.path().to_path_buf()),
        None,
        vec![Stage::Build],
    );
    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]));
    let host = FakeHost::new(0);
    let result = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await;

    #[cfg(unix)]
    assert!(matches!(result, Err(Error::Stage { reason, .. }) if reason.contains("symlink")));
    #[cfg(not(unix))]
    let _ = result;
}

fn manifest(count_cmd: bool) -> AppManifest {
    AppManifest {
        start_cmd: "x".to_owned(),
        port: 1,
        health_path: "/".to_owned(),
        importer_cmd: Some("y".to_owned()),
        count_cmd: count_cmd.then(|| "z".to_owned()),
        count_path: None,
        health_timeout_secs: None,
    }
}

#[test]
fn judging_an_importer_run() {
    // Count command agrees
    let mut ran = importer_run(0, "imported: 5\n", None);

    ran.count_exit = Some(0);
    ran.count_out = "noise\n5\n".to_owned();

    assert_eq!(
        judge(&ran, &manifest(true)).status,
        ImporterStatus::Verified
    );

    // Count command disagrees
    ran.count_out = "4".to_owned();

    let mismatch = judge(&ran, &manifest(true));

    assert_eq!(mismatch.status, ImporterStatus::CountMismatch);
    assert!(mismatch.reason.unwrap().contains("5 records"));

    // No way to count
    assert_eq!(
        judge(&importer_run(0, "imported: 5", None), &manifest(false)).status,
        ImporterStatus::Unverified
    );

    // Missing dependencies cannot be fetched with no network, so the check is not possible
    let offline = judge(
        &importer_run(1, "Error: Cannot find module 'csv-parse'", None),
        &manifest(true),
    );

    assert_eq!(offline.status, ImporterStatus::Unverified);
    assert!(offline.reason.unwrap().contains("no network"));
    assert_eq!(
        judge(&importer_run(1, "boom", None), &manifest(true)).status,
        ImporterStatus::Failed
    );

    // No `imported:` line
    let silent = judge(
        &importer_run(0, "done", Some((200, r#"{"count":1}"#))),
        &manifest(false),
    );

    assert_eq!(silent.status, ImporterStatus::Unverified);
    assert!(silent.reason.unwrap().contains("imported:"));

    // App down, curl missing
    let mut down = importer_run(0, "", None);

    down.state = HostState::Down;

    assert_eq!(
        judge(&down, &manifest(false)).status,
        ImporterStatus::Failed
    );

    down.state = HostState::NoCurl;

    assert_eq!(
        judge(&down, &manifest(false)).status,
        ImporterStatus::Unverified
    );
}

// Repo test mapping

#[test]
fn test_output_maps_to_features() {
    let features = vec![
        "F1".to_owned(),
        "F2".to_owned(),
        "F3".to_owned(),
        "F4".to_owned(),
    ];
    let output = "ok F1 creates items\nnot ok F2 lists items\n";
    let mapped = map_tests(
        &exec_result(1, output, "FAIL F4_rejects bad input"),
        &features,
        &["F3".to_owned()],
    );
    let by: HashMap<_, _> = mapped
        .iter()
        .map(|(id, side)| (id.as_str(), side))
        .collect();

    assert_eq!(by["F1"].outcome, Outcome::Pass);
    assert_eq!(by["F2"].outcome, Outcome::Fail);
    assert_eq!(by["F3"].outcome, Outcome::Skipped);
    assert_eq!(by["F4"].outcome, Outcome::Fail);
    assert!(
        by["F2"]
            .failure
            .as_ref()
            .unwrap()
            .output
            .contains("not ok F2")
    );

    // A passing run passes every feature that has a test
    let all = map_tests(&exec_result(0, "", ""), &features, &["F3".to_owned()]);

    assert_eq!(
        all.iter()
            .filter(|(_, s)| s.outcome == Outcome::Pass)
            .count(),
        3
    );

    // A failing run with no word on a feature that has tests counts against it
    let unclear = map_tests(&exec_result(1, "something broke", ""), &features[..1], &[]);

    assert_eq!(unclear[0].1.outcome, Outcome::Fail);
}

// Read-only original

fn submit_button(index: usize, text: &str) -> crate::stages::study::browser::ElementInfo {
    crate::stages::study::browser::ElementInfo {
        ref_id: format!("e{index}"),
        tag: "button".to_owned(),
        text: text.to_owned(),
        is_submit: true,
        submit_like: true,
        ..crate::stages::study::browser::ElementInfo::default()
    }
}

#[tokio::test]
async fn a_submit_like_click_is_refused_on_the_original_without_a_password() {
    let server = robots_server().await;
    let base = server.uri();
    let http = FakeHttp::serving(&[]);
    let session = Arc::new(FakeSession::new(vec![(
        &format!("{base}/items"),
        FakePage {
            title: "Items".to_owned(),
            text: "Items".to_owned(),
            elements: vec![
                submit_button(0, "Save changes"),
                link(1, "Run it", "javascript:void(0)"),
                link(2, "Nowhere", ""),
            ],
            ..FakePage::default()
        },
    )]));
    let side = original(
        &server,
        &http,
        Some(Arc::clone(&session) as Arc<dyn BrowserSession>),
    );

    for text in ["save changes", "run it", "nowhere"] {
        let result = side
            .run(&scenario(
                "F1-a",
                vec![
                    Step::Visit {
                        path: "/items".to_owned(),
                    },
                    Step::Click {
                        text: text.to_owned(),
                    },
                ],
            ))
            .await;

        assert_eq!(result.outcome, Outcome::Skipped, "{text}: {result:?}");
        assert!(result.reason.unwrap().contains("never written to"));
    }

    assert_eq!(session.clicked().len(), 0);
}

#[tokio::test]
async fn fill_steps_never_reach_the_original() {
    let server = robots_server().await;
    let base = server.uri();
    let http = FakeHttp::serving(&[]);
    let session = Arc::new(FakeSession::new(vec![(
        &format!("{base}/items"),
        FakePage {
            title: "Items".to_owned(),
            elements: vec![crate::stages::study::browser::fake::input(
                0, "text", "name", "Name",
            )],
            ..FakePage::default()
        },
    )]));
    let side = original(
        &server,
        &http,
        Some(Arc::clone(&session) as Arc<dyn BrowserSession>),
    );

    // A scenario with a fill is rebuild-only: it is skipped before it opens a page
    let result = side
        .run(&scenario(
            "F1-a",
            vec![
                Step::Visit {
                    path: "/items".to_owned(),
                },
                Step::Fill {
                    label: "Name".to_owned(),
                    value: "x".to_owned(),
                },
            ],
        ))
        .await;

    assert_eq!(result.outcome, Outcome::Skipped);
    assert!(result.reason.unwrap().contains("fills in a field"));
    assert_eq!(session.loads().len(), 0);

    // And the step itself refuses, should one ever reach it
    side.step(&Step::Visit {
        path: "/items".to_owned(),
    })
    .await;

    let stepped = side
        .step(&Step::Fill {
            label: "Name".to_owned(),
            value: "x".to_owned(),
        })
        .await;

    assert!(matches!(stepped, super::original::Stepped::Refused(_)));
    assert_eq!(session.typed().len(), 0);
}

#[tokio::test]
async fn the_original_reports_a_redirect_and_sends_no_body_on_a_get() {
    let server = MockServer::start().await;

    Mock::given(path("/old"))
        .respond_with(ResponseTemplate::new(302).insert_header("location", "/new"))
        .mount(&server)
        .await;
    Mock::given(path("/new"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;
    Mock::given(path("/echo"))
        .respond_with(ResponseTemplate::new(200))
        .mount(&server)
        .await;

    let client = super::http::ReqwestHttp::new().unwrap();
    let url = |p: &str| url::Url::parse(&format!("{}{p}", server.uri())).unwrap();
    let redirected = client
        .send(&HttpRequest {
            method: "GET".to_owned(),
            url: url("/old"),
            body: None,
        })
        .await
        .unwrap();

    assert_eq!(redirected.status, 302);

    client
        .send(&HttpRequest {
            method: "GET".to_owned(),
            url: url("/echo"),
            body: Some(json!({ "a": 1 })),
        })
        .await
        .unwrap();

    let received = server.received_requests().await.unwrap();

    assert!(received.iter().all(|r| r.url.path() != "/new"));
    assert_eq!(
        received
            .iter()
            .find(|r| r.url.path() == "/echo")
            .unwrap()
            .body
            .len(),
        0
    );
}

#[tokio::test]
async fn a_get_with_a_body_runs_without_it_and_says_so() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/items", 200, "{}")]);
    let side = original(&server, &http, None);
    let mut with_body = get("/items");

    if let Step::Http { body, .. } = &mut with_body {
        *body = Some(json!({ "a": 1 }));
    }

    let scenario = scenario("F1-a", vec![with_body]);
    let result = side.run(&scenario).await;

    assert_eq!(result.outcome, Outcome::Pass);
    assert!(result.reason.unwrap().contains("body was not sent"));
    assert!(scenario.dropped_body_note().is_some());
}

#[tokio::test]
async fn the_request_budget_stops_the_original() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/a", 200, "x")]);
    let side = original(&server, &http, None).with_max_requests(2);
    let result = side
        .run(&scenario("F1-a", vec![get("/a"), get("/a"), get("/a")]))
        .await;

    assert_eq!(result.outcome, Outcome::Skipped);
    assert!(result.reason.unwrap().contains("budget of 2 requests"));
    assert_eq!(http.calls().len(), 2);

    // Later scenarios are skipped without a request
    let later = side.run(&scenario("F1-b", vec![get("/a")])).await;

    assert_eq!(later.outcome, Outcome::Skipped);
    assert_eq!(http.calls().len(), 2);
}

#[tokio::test]
async fn the_run_option_sets_the_request_budget() {
    let mut fx = fixture(web(), Some(MANIFEST));

    fx.run.state.options.max_original_requests = Some(7);

    let options = serde_json::to_string(&fx.run.state.options).unwrap();

    assert!(options.contains("\"max_original_requests\":7"));
    assert_eq!(super::original::MAX_ORIGINAL_REQUESTS, 150);
}

// Fix loop

#[tokio::test]
async fn a_budget_stop_takes_the_results_again() {
    let mut fx = fixture_with(web(), Some(MANIFEST), None, Some(500), vec![Stage::Build]);
    let mut replies = generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]);
    let mut spent = Reply::text("partial work");

    spent.usage = Usage {
        input_tokens: 900,
        output_tokens: 100,
        ..Usage::default()
    };
    replies.push(spent);

    let provider = ScriptedProvider::new(replies);
    // The first run fails, the build was changed before the budget ran out, the second passes
    let host = FakeHost::new(1);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(host.calls.load(Ordering::SeqCst), 2);
    assert_eq!(outcome.fix_rounds, 1);
    assert_eq!(outcome.headline.matched, 2);

    let saved = parity(fx.dir.path());

    assert!(saved.notes[0].contains("ran out"));
    assert_eq!(row(&saved, "F1-list").rebuild, Outcome::Pass);
}

#[tokio::test]
async fn a_fix_round_that_ends_early_is_a_note_and_verify_continues() {
    let mut fx = fixture(web(), Some(MANIFEST));
    let mut replies = generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]);

    replies.push(Reply::refusal("policy", "no"));

    let provider = ScriptedProvider::new(replies);
    let host = FakeHost::new(usize::MAX);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        None,
        &hosting(&host),
    )
    .await
    .unwrap();

    assert_eq!(outcome.fix_rounds, 1);
    assert!(fx.run.state.completed.contains(&Stage::Verify));

    let saved = parity(fx.dir.path());

    assert!(saved.notes[0].contains("ended early"));
    assert_eq!(row(&saved, "F1-list").rebuild, Outcome::Fail);
}

#[tokio::test]
async fn scenarios_that_fail_on_the_original_are_not_fix_tasks() {
    let server = robots_server().await;
    // No routes: both scenarios fail on the original
    let http = FakeHttp::serving(&[]);
    let mut fx = fixture(web(), Some(MANIFEST));
    let provider = ScriptedProvider::new(generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-list",
            "F2",
            false,
            &[step_http("GET", "/pages", 200, &[])],
        ),
    ]));
    let host = FakeHost::new(usize::MAX);
    let side = original(&server, &http, None);
    let outcome = run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        Some(&side),
        &hosting(&host),
    )
    .await
    .unwrap();

    // No fix round, so no model turn beyond the scenario writer's
    assert_eq!(outcome.fix_rounds, 0);
    assert_eq!(host.calls.load(Ordering::SeqCst), 1);

    let saved = parity(fx.dir.path());

    assert!(row(&saved, "F1-list").excluded_from_fix);
    assert_eq!(row(&saved, "F1-list").original, Outcome::Fail);
    assert_eq!(row(&saved, "F1-list").rebuild, Outcome::Fail);
}

struct BrokenBrowser;

#[async_trait::async_trait]
impl BrowserSession for BrokenBrowser {
    async fn goto(&self, _url: &str) -> Result<crate::stages::study::browser::Loaded, String> {
        Err("ORIGINAL-BROWSER-ERROR net::ERR_TUNNEL".to_owned())
    }

    async fn current_url(&self) -> Option<String> {
        None
    }

    async fn snapshot(&self) -> Result<crate::stages::study::browser::PageSnapshot, String> {
        Err("ORIGINAL-BROWSER-ERROR".to_owned())
    }

    async fn element(
        &self,
        _element_ref: &str,
    ) -> Result<crate::stages::study::browser::ElementInfo, String> {
        Err("ORIGINAL-BROWSER-ERROR".to_owned())
    }

    async fn click(&self, _element_ref: &str) -> Result<String, String> {
        Err("ORIGINAL-BROWSER-ERROR".to_owned())
    }

    async fn type_text(&self, _element_ref: &str, _text: &str) -> Result<(), String> {
        Err("ORIGINAL-BROWSER-ERROR".to_owned())
    }

    async fn screenshot(&self) -> Result<Vec<u8>, String> {
        Err("ORIGINAL-BROWSER-ERROR".to_owned())
    }

    async fn drain_network(&self) -> Vec<crate::stages::study::browser::NetRecord> {
        Vec::new()
    }

    async fn back(&self) -> Result<(), String> {
        Err("ORIGINAL-BROWSER-ERROR".to_owned())
    }

    async fn close(&self) {}
}

#[tokio::test]
async fn the_originals_browser_errors_stay_out_of_every_model_turn() {
    let server = robots_server().await;
    let http = FakeHttp::serving(&[("/items", 200, "{}")]);
    let mut fx = fixture(web(), Some(MANIFEST));
    let mut replies = generation(&[
        scenario_json(
            "F1-list",
            "F1",
            false,
            &[step_http("GET", "/items", 200, &[])],
        ),
        scenario_json(
            "F2-page",
            "F2",
            false,
            &[json!({ "do": "visit", "path": "/items" })],
        ),
    ]);

    replies.extend((0..3).map(|_| Reply::text("tried")));

    let provider = ScriptedProvider::new(replies);
    let host = FakeHost::new(usize::MAX);
    let side = original(&server, &http, Some(Arc::new(BrokenBrowser)));

    run_with(
        &mut fx.run,
        &provider,
        &FakeFactory(Arc::default()),
        Some(&side),
        &hosting(&host),
    )
    .await
    .unwrap();

    // The error is in the report, which no model reads, and in none of the turns
    let saved = parity(fx.dir.path());

    assert!(
        row(&saved, "F2-page")
            .reason
            .as_ref()
            .unwrap()
            .contains("ORIGINAL-BROWSER-ERROR")
    );
    assert!(provider.turns().len() > 3);
    assert!(!format!("{:?}", provider.turns()).contains("ORIGINAL-BROWSER-ERROR"));
}

#[test]
fn the_headline_counts_what_was_compared_and_what_was_not() {
    use super::headline_text;

    assert_eq!(
        headline_text(3, 5, 0, 0),
        "3 of 5 checked behaviors match the original"
    );
    assert_eq!(
        headline_text(2, 6, 3, 1),
        "2 of 6 checked behaviors match the original; 3 follow the spec only; 1 not checkable"
    );
    assert_eq!(
        headline_text(0, 4, 4, 0),
        "0 of 4 checked behaviors match the original; 4 follow the spec only"
    );
    assert_eq!(
        headline_text(0, 0, 0, 2),
        "0 of 0 checked behaviors match the original; 2 not checkable"
    );
}

// Importer and the build folder

#[tokio::test]
async fn the_importer_never_touches_the_real_build_folder() {
    let sample = sample_dir();
    let (saved, log, fx) = run_importer_case(
        Some(IMPORTER_MANIFEST),
        Some(sample.path()),
        Some(importer_run(
            0,
            "imported: 3",
            Some((200, r#"{"count": 3}"#)),
        )),
    )
    .await;

    assert_eq!(saved.status, ImporterStatus::Verified);

    // The sandbox with the sample got a copy, which wrote the user's data and was then deleted
    let work = log.work_starts.lock().unwrap().clone();
    let build = fx.dir.path().join("build");

    assert_eq!(work.len(), 1);
    assert_ne!(work[0], build);
    assert!(!work[0].exists());
    assert!(!fx.dir.path().join("verify/importer-work").exists());

    let mut names: Vec<String> = std::fs::read_dir(&build)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    names.sort();

    assert_eq!(names, ["can-opener.json"]);
}

#[test]
fn the_build_copy_skips_links_and_is_removed() {
    let build = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let dst = work.path().join("importer-work");

    std::fs::write(build.path().join("app.ts"), "x").unwrap();
    std::fs::create_dir(build.path().join("src")).unwrap();
    std::fs::write(build.path().join("src/a.ts"), "y").unwrap();
    std::fs::write(outside.path().join("secret"), "s").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path(), build.path().join("dirlink")).unwrap();
        std::os::unix::fs::symlink(outside.path().join("secret"), build.path().join("filelink"))
            .unwrap();
    }

    {
        let copy = super::importer::WorkCopy::make(build.path(), &dst).unwrap();

        assert!(copy.path().join("app.ts").is_file());
        assert!(copy.path().join("src/a.ts").is_file());
        assert!(!copy.path().join("dirlink").exists());
        assert!(!copy.path().join("filelink").exists());
        assert!(std::fs::symlink_metadata(copy.path().join("dirlink")).is_err());
    }

    assert!(!dst.exists());
}

#[cfg(unix)]
#[test]
fn only_a_file_or_a_folder_is_a_usable_sample() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("export.csv");
    let fifo = dir.path().join("pipe");

    std::fs::write(&file, "a").unwrap();

    assert!(super::importer::check_sample(&file).is_ok());
    assert!(super::importer::check_sample(dir.path()).is_ok());

    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .is_ok_and(|status| status.success());

    if made {
        let err = super::importer::check_sample(&fifo).unwrap_err();

        assert!(matches!(err, Error::Stage { reason, .. } if reason.contains("regular file")));
    }
}

#[test]
fn an_importer_that_times_out_is_reported_as_one() {
    let report = judge(&importer_run(124, "", None), &manifest(false));

    assert_eq!(report.status, ImporterStatus::Failed);
    assert!(report.reason.unwrap().contains("timed out"));
}

#[test]
fn the_health_timeout_defaults_and_is_capped() {
    let mut app = manifest(false);

    assert_eq!(app.health_secs(), 120);

    app.health_timeout_secs = Some(600);

    assert!(app.validate().is_ok());
    assert_eq!(app.health_secs(), 600);

    for bad in [0, 601] {
        app.health_timeout_secs = Some(bad);

        assert!(app.validate().is_err());
    }
}
