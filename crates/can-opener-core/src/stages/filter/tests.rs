use std::path::Path;

use serde_json::{Value, json};

use super::{LeakCheckReport, can_skip_review, needs_review, run};
use crate::Error;
use crate::audit::leak::{LeakKind, longest_common_run};
use crate::model::mock::ScriptedProvider;
use crate::model::{ModelConfig, Reply};
use crate::run::{Run, RunOptions, RunState, Stage};
use crate::stages::scout::ScoutReport;
use crate::stages::spec::{SECTIONS, Spec};
use crate::stages::stacks::StackChoice;
use crate::target::Target;
use crate::terms::TERMS_VERSION;

// Distinctive source text that the clean spec must never contain
const SOURCE_TEXT: &str = "zephyr quokka marmalade oscillates beneath violet lanterns whenever \
                           crimson walruses juggle seventeen porcelain umbrellas";

const RAW_FEATURES: &str = "## F1: Make things\nCreates a thing.\nAcceptance: a thing exists\n\n\
                            ## F2: Share things\nShares a thing.\nAcceptance: a link works\n";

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
            },
            completed: Vec::new(),
            terms_version: TERMS_VERSION.to_owned(),
            attestations: Vec::new(),
            created_at: "2026-12-17T15:30:00Z".to_owned(),
        },
    }
}

fn with_study(root: &Path) {
    let raw = root.join("study/raw-spec");
    let source = root.join("study/source");

    std::fs::create_dir_all(&raw).unwrap();
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(source.join("notes.txt"), SOURCE_TEXT).unwrap();

    for name in SECTIONS {
        let text = if name == "10-features.md" {
            RAW_FEATURES.to_owned()
        } else {
            "Raw description of behavior.\n".to_owned()
        };

        std::fs::write(raw.join(name), text).unwrap();
    }
}

fn write(id: &str, section: &str, mode: &str, content: &str) -> (String, String, Value) {
    (
        id.to_owned(),
        "write_spec_section".to_owned(),
        json!({ "section": section, "mode": mode, "content": content }),
    )
}

fn read_all() -> Reply {
    Reply::tool_uses(
        SECTIONS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                (
                    format!("r{i}"),
                    "read_raw_section".to_owned(),
                    json!({ "section": name }),
                )
            })
            .collect(),
    )
}

fn write_all(overview: &str, features: &str) -> Reply {
    Reply::tool_uses(
        SECTIONS
            .iter()
            .enumerate()
            .map(|(i, name)| {
                let content = match *name {
                    "00-overview.md" => overview,
                    "10-features.md" => features,
                    _ => "Neutral description.\n",
                };

                write(&format!("w{i}"), name, "replace", content)
            })
            .collect(),
    )
}

const CLEAN_FEATURES: &str = "## F1: Create items\nMakes an item.\nAcceptance: an item exists\n\n\
                              ## F2: Share items\nShares an item.\nAcceptance: a link opens\n";

fn clean_script() -> Vec<Reply> {
    vec![
        read_all(),
        write_all("A tool for items.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ]
}

fn leaking_overview() -> String {
    format!("Intro. {SOURCE_TEXT} Outro.\n")
}

fn fix(section: &str, content: &str) -> Vec<Reply> {
    vec![
        Reply::tool_use("f1", "write_spec_section", {
            json!({ "section": section, "mode": "replace", "content": content })
        }),
        Reply::text("Fixed."),
    ]
}

#[tokio::test]
async fn a_clean_first_pass_writes_the_spec_and_marks_filter_done() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(clean_script());
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.features, 2);
    assert_eq!(outcome.rounds, 0);
    assert!(!outcome.needs_review);
    assert!(run_.state.completed.contains(&Stage::Filter));

    let spec = Spec::read(&dir.path().join("spec")).unwrap();

    assert_eq!(spec.features().len(), 2);

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("spec/leak-check.json")).unwrap())
            .unwrap();

    assert_eq!(report.findings, []);
    assert_eq!(report.rounds, 0);
    assert!(!report.needs_review);
}

#[tokio::test]
async fn the_filter_agent_never_receives_source_text() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(clean_script());

    run(&mut run_, &provider).await.unwrap();

    let turns = provider.turns();

    assert!(!turns.is_empty());

    for turn in &turns {
        let body = json!({
            "system": turn.system,
            "tools": turn.tools.iter().map(|t| json!([t.name, t.description, t.schema])).collect::<Vec<_>>(),
            "messages": turn.messages,
        })
        .to_string();

        assert!(longest_common_run(SOURCE_TEXT, &body) < 12);
        assert!(!body.contains("zephyr"));
    }

    let names: Vec<&str> = turns[0].tools.iter().map(|t| t.name.as_str()).collect();

    assert_eq!(names, ["flag", "read_raw_section", "write_spec_section"]);
    assert!(turns[0].messages[0].to_string().contains("rewrite"));
}

#[tokio::test]
async fn findings_trigger_a_fix_round_in_the_same_conversation() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let mut script = vec![
        read_all(),
        write_all(&leaking_overview(), CLEAN_FEATURES),
        Reply::text("Done."),
    ];

    script.extend(fix("00-overview.md", "A tool for items, rewritten.\n"));

    let provider = ScriptedProvider::new(script);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.rounds, 1);
    assert!(run_.state.completed.contains(&Stage::Filter));

    let turns = provider.turns();
    let first_len = turns[0].messages.len();
    let retry = turns
        .iter()
        .find(|turn| {
            turn.messages
                .last()
                .unwrap()
                .to_string()
                .contains("Fix every")
        })
        .unwrap();
    let text = retry.messages.last().unwrap().to_string();

    assert!(text.contains("00-overview.md"));
    assert!(text.contains("text shared with the original"));
    // The retry continues the same history, which only grows
    assert!(retry.messages.len() > first_len);
    assert_eq!(retry.messages[0], turns[0].messages[0]);

    let spec = Spec::read(&dir.path().join("spec")).unwrap();

    assert!(!spec.sections["00-overview.md"].contains("zephyr"));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("spec/leak-check.json")).unwrap())
            .unwrap();

    assert_eq!(report.findings, []);
    assert_eq!(report.rounds, 1);
}

#[tokio::test]
async fn three_failing_fix_rounds_fail_the_stage() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let mut script = vec![
        read_all(),
        write_all(&leaking_overview(), CLEAN_FEATURES),
        Reply::text("Done."),
    ];

    for _ in 0..3 {
        script.extend(fix("00-overview.md", &leaking_overview()));
    }

    let provider = ScriptedProvider::new(script);
    let err = run(&mut run_, &provider).await.unwrap_err();

    let Error::Leak(findings) = err else {
        panic!("expected a leak error, got {err:?}");
    };

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, LeakKind::SharedText);
    assert!(!run_.state.completed.contains(&Stage::Filter));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("spec/leak-check.json")).unwrap())
            .unwrap();

    assert_eq!(report.findings, findings);
    assert_eq!(report.rounds, 3);
    // Read, write, and finish for the first pass, then a write and a finish per fix round
    assert_eq!(provider.turns().len(), 3 + 3 * 2);
}

#[tokio::test]
async fn names_and_canaries_are_caught() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    run_.state.options.canaries = vec!["canary-7f3a".to_owned()];
    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        write_all("Works like Widget does. canary-7f3a\n", CLEAN_FEATURES),
        Reply::text("Done."),
        Reply::text("Nothing to fix."),
        Reply::text("Still nothing."),
        Reply::text("Giving up."),
    ]);
    let err = run(&mut run_, &provider).await.unwrap_err();

    // The agent ends each turn without fixing, so the findings repeat until the rounds run out
    assert!(matches!(err, Error::Leak(_)), "{err:?}");

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("spec/leak-check.json")).unwrap())
            .unwrap();
    let kinds: Vec<LeakKind> = report.findings.iter().map(|f| f.kind).collect();

    assert!(kinds.contains(&LeakKind::Name));
    assert!(kinds.contains(&LeakKind::Canary));
}

#[tokio::test]
async fn a_missing_feature_id_fails() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        write_all(
            "A tool for items.\n",
            "## F1: Create items\nMakes an item.\nAcceptance: an item exists\n",
        ),
        Reply::text("Done."),
    ]);
    let err = run(&mut run_, &provider).await.unwrap_err();

    assert!(
        matches!(&err, Error::Stage { stage: "filter", reason } if reason.contains("F2")),
        "{err:?}"
    );
    assert!(!run_.state.completed.contains(&Stage::Filter));
}

#[tokio::test]
async fn lost_acceptance_criteria_and_empty_sections_fail() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        write_all(
            "A tool for items.\n",
            "## F1: Create items\nMakes an item.\n\n## F2: Share items\nShares.\nAcceptance: ok\n",
        ),
        Reply::text("Done."),
    ]);
    let err = run(&mut run_, &provider).await.unwrap_err();

    assert!(matches!(&err, Error::Stage { reason, .. } if reason.contains("acceptance")));

    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        Reply::tool_use(
            "w",
            "write_spec_section",
            json!({ "section": "10-features.md", "mode": "replace", "content": CLEAN_FEATURES }),
        ),
        Reply::text("Done."),
    ]);
    let err = run(&mut run_, &provider).await.unwrap_err();

    assert!(matches!(&err, Error::Stage { reason, .. } if reason.contains("missing sections")));
}

#[tokio::test]
async fn flags_set_needs_review() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        Reply::tool_use(
            "fl",
            "flag",
            json!({ "section": "60-ui.md", "item": "layout of the main screen", "reason": "may mirror the original" }),
        ),
        write_all("A tool for items.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ]);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert!(outcome.needs_review);
    assert!(needs_review(&run_).unwrap());

    let review = std::fs::read_to_string(dir.path().join("spec/REVIEW.md")).unwrap();

    assert!(review.contains("60-ui.md"));
    assert!(review.contains("layout of the main screen"));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("spec/leak-check.json")).unwrap())
            .unwrap();

    assert!(report.needs_review);
}

#[tokio::test]
async fn a_rerun_starts_from_an_empty_spec() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());
    std::fs::create_dir_all(dir.path().join("spec")).unwrap();
    std::fs::write(dir.path().join("spec/REVIEW.md"), "- stale\n").unwrap();
    std::fs::write(dir.path().join("spec/60-ui.md"), "stale ui\n").unwrap();

    let provider = ScriptedProvider::new(clean_script());
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert!(!outcome.needs_review);
    assert!(!dir.path().join("spec/REVIEW.md").exists());

    let spec = Spec::read(&dir.path().join("spec")).unwrap();

    assert_eq!(spec.sections["60-ui.md"], "Neutral description.\n");
}

#[tokio::test]
async fn no_raw_spec_is_a_stage_error() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());
    let provider = ScriptedProvider::new(Vec::new());
    let err = run(&mut run_, &provider).await.unwrap_err();

    assert!(matches!(
        err,
        Error::Stage {
            stage: "filter",
            ..
        }
    ));
    assert_eq!(provider.turns().len(), 0);
}

fn scout_report(root: &Path, open_source: bool) {
    let report = json!({
        "license": { "id": null, "source": null, "kind": "proprietary_or_unknown" },
        "is_open_source": open_source,
        "alternatives": [],
        "forks": [],
        "warnings": [],
    });

    std::fs::create_dir_all(root.join("scout")).unwrap();
    std::fs::write(root.join("scout/report.json"), report.to_string()).unwrap();
}

#[test]
fn open_source_targets_cannot_skip_review() {
    let dir = tempfile::tempdir().unwrap();
    let repo = make_run(dir.path());

    // Without a report the license is unknown, so a repository may not skip
    assert!(!can_skip_review(&repo));

    scout_report(dir.path(), true);
    assert!(!can_skip_review(&repo));

    scout_report(dir.path(), false);
    assert!(can_skip_review(&repo));

    let other = tempfile::tempdir().unwrap();
    let mut web = make_run(other.path());

    web.state.target = Target::Web {
        url: "https://example.com/".to_owned(),
    };

    assert!(can_skip_review(&web));
}

#[test]
fn scout_report_fixture_matches_the_real_type() {
    let dir = tempfile::tempdir().unwrap();

    scout_report(dir.path(), true);

    let bytes = std::fs::read(dir.path().join("scout/report.json")).unwrap();

    assert!(serde_json::from_slice::<ScoutReport>(&bytes).is_ok());
}
