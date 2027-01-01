use std::path::Path;

use serde_json::{Value, json};

use super::{LeakCheckReport, can_skip_review, needs_review, run, run_capped};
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
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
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

    assert_eq!(
        names,
        [
            "flag",
            "read_raw_section",
            "rewrite_review",
            "write_spec_section"
        ]
    );

    let writer = turns[0]
        .tools
        .iter()
        .find(|tool| tool.name == "write_spec_section")
        .unwrap();

    assert!(writer.description.contains("clean spec"));
    assert!(!writer.description.contains("raw spec"));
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
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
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

    let Error::Leak { findings, report } = err else {
        panic!("expected a leak error, got {err:?}");
    };

    assert_eq!(report, dir.path().join("filter/leak-check.json"));

    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].kind, LeakKind::SharedText);
    assert!(!run_.state.completed.contains(&Stage::Filter));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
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
    assert!(matches!(err, Error::Leak { .. }), "{err:?}");

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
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
        Reply::text("No change."),
        Reply::text("No change."),
        Reply::text("No change."),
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
        Reply::text("No change."),
        Reply::text("No change."),
        Reply::text("No change."),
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
        Reply::text("No change."),
        Reply::text("No change."),
        Reply::text("No change."),
    ]);
    let err = run(&mut run_, &provider).await.unwrap_err();

    assert!(matches!(&err, Error::Stage { reason, .. } if reason.contains("missing or empty")));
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

    let review = std::fs::read_to_string(dir.path().join("filter/REVIEW.md")).unwrap();

    assert!(review.contains("60-ui.md"));
    assert!(review.contains("layout of the main screen"));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert!(report.needs_review);
}

#[tokio::test]
async fn a_rerun_starts_from_an_empty_spec() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());
    std::fs::create_dir_all(dir.path().join("spec")).unwrap();
    std::fs::create_dir_all(dir.path().join("filter")).unwrap();
    std::fs::write(dir.path().join("filter/REVIEW.md"), "- stale\n").unwrap();
    std::fs::write(dir.path().join("spec/REVIEW.md"), "- stale\n").unwrap();
    std::fs::write(dir.path().join("spec/stray.txt"), "stray\n").unwrap();
    std::fs::write(dir.path().join("spec/60-ui.md"), "stale ui\n").unwrap();
    run_.mark_done(Stage::Filter).unwrap();

    let provider = ScriptedProvider::new(clean_script());
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert!(!outcome.needs_review);
    assert!(!dir.path().join("filter/REVIEW.md").exists());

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

fn scout_report(root: &Path, open_source: bool, kind: &str, id: Option<&str>, score: Option<f64>) {
    let alternatives: Vec<Value> = score
        .into_iter()
        .map(|score| {
            json!({
                "name": "other", "description": "", "website_url": "", "source_code_url": "",
                "licenses": ["MIT"], "score": score,
            })
        })
        .collect();
    let report = json!({
        "license": { "id": id, "source": id.map(|_| "LICENSE"), "kind": kind },
        "is_open_source": open_source,
        "alternatives": alternatives,
        "forks": [],
        "warnings": [],
    });

    std::fs::create_dir_all(root.join("scout")).unwrap();
    std::fs::write(root.join("scout/report.json"), report.to_string()).unwrap();
}

#[test]
fn skipping_review_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let repo = make_run(dir.path());

    // No report: the license is unknown
    assert!(!can_skip_review(&repo));

    // An unparsable report proves nothing
    std::fs::create_dir_all(dir.path().join("scout")).unwrap();
    std::fs::write(dir.path().join("scout/report.json"), "{ not json").unwrap();
    assert!(!can_skip_review(&repo));

    scout_report(dir.path(), true, "open_source", Some("MIT"), None);
    assert!(!can_skip_review(&repo));

    // An absent or unrecognized license is not a positive signal
    scout_report(dir.path(), false, "proprietary_or_unknown", None, None);
    assert!(!can_skip_review(&repo));

    scout_report(
        dir.path(),
        false,
        "proprietary_or_unknown",
        Some("LicenseRef-X"),
        None,
    );
    assert!(can_skip_review(&repo));

    scout_report(
        dir.path(),
        false,
        "source_available",
        Some("BUSL-1.1"),
        Some(0.4),
    );
    assert!(can_skip_review(&repo));

    // The same project exists as open source
    scout_report(
        dir.path(),
        false,
        "source_available",
        Some("BUSL-1.1"),
        Some(1.0),
    );
    assert!(!can_skip_review(&repo));

    let other = tempfile::tempdir().unwrap();
    let mut web = make_run(other.path());

    web.state.target = Target::Web {
        url: "https://example.com/".to_owned(),
    };

    // Web targets have no detected license, with or without a report
    assert!(!can_skip_review(&web));
    scout_report(other.path(), false, "proprietary_or_unknown", None, None);
    assert!(!can_skip_review(&web));
}

fn folder(root: &Path) -> Target {
    Target::Folder {
        location: root.display().to_string(),
        name: "Acme Draw".to_owned(),
    }
}

#[tokio::test]
async fn a_folder_with_screenshots_always_needs_review() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());
    std::fs::write(
        dir.path().join("study/source/main.png"),
        b"\x89PNG\r\n\x1a\n\0\0",
    )
    .unwrap();
    run_.state.target = folder(dir.path());

    let outcome = run(&mut run_, &ScriptedProvider::new(clean_script()))
        .await
        .unwrap();

    assert!(outcome.needs_review);
    assert!(needs_review(&run_).unwrap());

    let notes = std::fs::read_to_string(dir.path().join("filter/REVIEW.md")).unwrap();

    assert!(notes.contains("1 of the files you supplied"), "{notes}");

    // A detected closed license does not let a folder target skip the review
    scout_report(
        dir.path(),
        false,
        "source_available",
        Some("BUSL-1.1"),
        None,
    );
    assert!(!can_skip_review(&run_));
}

#[tokio::test]
async fn a_folder_of_text_is_compared_and_its_name_is_caught() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());
    run_.state.target = folder(dir.path());

    let outcome = run(&mut run_, &ScriptedProvider::new(clean_script()))
        .await
        .unwrap();

    assert!(!outcome.needs_review);

    let mut script = vec![
        read_all(),
        write_all("A tool like acme-draw.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ];

    for _ in 0..3 {
        script.extend(fix("00-overview.md", "Still AcmeDraw.\n"));
    }

    let error = run(&mut run_, &ScriptedProvider::new(script))
        .await
        .unwrap_err();

    assert!(matches!(error, Error::Leak { .. }), "{error:?}");
}

#[test]
fn scout_report_fixture_matches_the_real_type() {
    let dir = tempfile::tempdir().unwrap();

    scout_report(dir.path(), true, "open_source", Some("MIT"), Some(0.5));

    let bytes = std::fs::read(dir.path().join("scout/report.json")).unwrap();

    assert!(serde_json::from_slice::<ScoutReport>(&bytes).is_ok());
}

fn read_turn_bodies(provider: &ScriptedProvider) -> Vec<String> {
    provider
        .turns()
        .iter()
        .map(|turn| {
            json!({
                "system": turn.system,
                "tools": turn.tools.iter().map(|t| json!([t.name, t.description, t.schema])).collect::<Vec<_>>(),
                "messages": turn.messages,
            })
            .to_string()
        })
        .collect()
}

fn alnum_lower(text: &str) -> String {
    text.chars()
        .filter(|ch| ch.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[tokio::test]
async fn the_wall_keeps_names_and_source_out_of_every_provider_turn() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    run_.state.target = Target::Repo {
        location: "https://example.com/zorblax-owner/quillnib".to_owned(),
    };
    with_study(dir.path());

    let source = dir.path().join("study/source");
    let main = "quillnib prints sixteen amber lanterns before every sunrise while the zorblax \
                crew hums seventeen verses about copper kettles and sleepy harbor cats";

    std::fs::write(source.join("main.txt"), main).unwrap();
    std::fs::write(source.join("package.json"), r#"{"name":"quillnib-kit"}"#).unwrap();

    // The raw spec itself carries a forbidden name and a 12-token source run, which the agent
    // writes straight through before the checks send it back
    let planted = format!("Intro. {main} Outro. QuillnibClient\n");

    std::fs::write(dir.path().join("study/raw-spec/00-overview.md"), &planted).unwrap();

    let mut script = vec![
        read_all(),
        write_all(&planted, CLEAN_FEATURES),
        Reply::text("Done."),
    ];

    script.extend(fix("00-overview.md", "A tool for items, rewritten.\n"));

    let provider = ScriptedProvider::new(script);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.rounds, 1);

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert_eq!(report.findings, []);

    let final_spec = Spec::read(&dir.path().join("spec")).unwrap();

    for text in final_spec.sections.values() {
        let squashed = alnum_lower(text);

        assert!(!squashed.contains("quillnib") && !squashed.contains("zorblax"));
        assert!(longest_common_run(main, text) < 12);
    }

    let turns = provider.turns();

    assert!(turns.len() >= 4);

    let mut after_fix = 0;

    for turn in &turns {
        // The system prompt and tool definitions never hold a name or source text
        let fixed = json!({
            "system": turn.system,
            "tools": turn.tools.iter().map(|t| json!([t.name, t.description, t.schema])).collect::<Vec<_>>(),
        })
        .to_string();

        for name in ["quillnib", "zorblax"] {
            assert!(!alnum_lower(&fixed).contains(name), "{name} in the prompt");
        }

        // Source text that is not in the raw spec appears in no turn at all
        assert!(
            longest_common_run(
                SOURCE_TEXT,
                &serde_json::Value::Array(turn.messages.clone()).to_string()
            ) < 12
        );

        // From the fix task on, nothing issued carries the name or the run, only placeholders
        let Some(at) = turn
            .messages
            .iter()
            .position(|message| message.to_string().contains("Fix every"))
        else {
            continue;
        };

        after_fix += 1;

        let issued: String = turn.messages[at..]
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let squashed = alnum_lower(&issued);

        for name in ["quillnib", "zorblax", "zorblaxowner", "quillnibkit"] {
            assert!(!squashed.contains(name), "{name} after the fix task");
        }

        assert!(longest_common_run(main, &issued) < 12);
    }

    assert!(after_fix >= 2, "turns after the fix task: {after_fix}");

    let task = turns
        .iter()
        .flat_map(|turn| turn.messages.iter())
        .map(ToString::to_string)
        .find(|text| text.contains("Fix every"))
        .unwrap();

    assert!(task.contains("[name]"));
}

#[tokio::test]
async fn fix_tasks_quote_the_spec_and_never_the_study_material() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    run_.state.target = Target::Repo {
        location: "https://example.com/zorblax-owner/quillnib".to_owned(),
    };
    with_study(dir.path());

    let main = "quillnib prints sixteen amber lanterns before every sunrise while the zorblax \
                crew hums seventeen verses about copper kettles and sleepy harbor cats";

    std::fs::write(dir.path().join("study/source/main.txt"), main).unwrap();

    let mut script = vec![
        read_all(),
        write_all(&format!("Intro. {main} Outro. QuillNib\n"), CLEAN_FEATURES),
        Reply::text("Done."),
    ];

    script.extend(fix("00-overview.md", "A tool for items, rewritten.\n"));

    let provider = ScriptedProvider::new(script);

    run(&mut run_, &provider).await.unwrap();

    let turns = provider.turns();
    let task = turns
        .iter()
        .map(|turn| turn.messages.last().unwrap().to_string())
        .find(|text| text.contains("Fix every"))
        .expect("a fix round");

    assert!(task.contains("00-overview.md"));
    assert!(task.contains("text shared with the original"));
    assert!(task.contains("forbidden name"));
    assert!(task.contains("[name]"));
    assert!(longest_common_run(main, &task) < 12);

    let squashed = alnum_lower(&task);

    for name in ["quillnib", "zorblax"] {
        assert!(!squashed.contains(name), "{name} in the fix task");
    }
}

#[tokio::test]
async fn name_findings_show_a_placeholder_not_the_name() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let mut script = vec![
        read_all(),
        write_all("Works like Wid-get does.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ];

    script.extend(fix("00-overview.md", "Works like a sibling tool does.\n"));

    let provider = ScriptedProvider::new(script);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.rounds, 1);

    let turns = provider.turns();
    let task = turns
        .iter()
        .map(|turn| turn.messages.last().unwrap().to_string())
        .find(|text| text.contains("Fix every"))
        .unwrap();

    assert!(task.contains("[name]"));
    assert!(!alnum_lower(&task).contains("widget"));
}

#[tokio::test]
async fn a_review_leak_goes_back_for_a_rewrite() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        Reply::tool_use(
            "fl",
            "flag",
            json!({ "section": "60-ui.md", "item": "the Widget layout", "reason": "may mirror it" }),
        ),
        write_all("A tool for items.\n", CLEAN_FEATURES),
        Reply::text("Done."),
        Reply::tool_use(
            "rw",
            "rewrite_review",
            json!({ "content": "- 60-ui.md: the main layout (reason: may mirror the original)\n" }),
        ),
        Reply::text("Rewritten."),
    ]);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.rounds, 1);
    assert!(outcome.needs_review);

    let bodies = read_turn_bodies(&provider);
    let fix_task = bodies
        .iter()
        .find(|body| body.contains("Fix every"))
        .unwrap();

    assert!(fix_task.contains("REVIEW.md"));

    let review = std::fs::read_to_string(dir.path().join("filter/REVIEW.md")).unwrap();

    assert!(review.contains("main layout"));
    assert!(!review.contains("Widget"));
}

#[tokio::test]
async fn a_structural_problem_is_retried_and_then_passes() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let mut script = vec![
        read_all(),
        write_all(
            "A tool for items.\n",
            "## F1: Create items\nMakes an item.\nAcceptance: an item exists\n",
        ),
        Reply::text("Done."),
    ];

    script.extend(fix("10-features.md", CLEAN_FEATURES));

    let provider = ScriptedProvider::new(script);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.rounds, 1);
    assert_eq!(outcome.features, 2);
    assert!(run_.state.completed.contains(&Stage::Filter));

    let bodies = read_turn_bodies(&provider);

    assert!(
        bodies
            .iter()
            .any(|body| body.contains("lost feature ids: F2"))
    );
}

#[tokio::test]
async fn the_spec_folder_holds_only_the_nine_sections() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());
    run_.state.options.extra_forbidden_names = Vec::new();

    let provider = ScriptedProvider::new(vec![
        read_all(),
        Reply::tool_use(
            "fl",
            "flag",
            json!({ "section": "60-ui.md", "item": "the layout", "reason": "unsure" }),
        ),
        write_all("A tool for items.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ]);

    run(&mut run_, &provider).await.unwrap();

    let mut found: Vec<String> = std::fs::read_dir(dir.path().join("spec"))
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .collect();

    found.sort();

    assert_eq!(found, SECTIONS);
    assert!(dir.path().join("filter/REVIEW.md").exists());
    assert!(dir.path().join("filter/leak-check.json").exists());
}

#[tokio::test]
async fn the_size_cap_fails_the_stage_unless_allowed() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(clean_script());
    let err = run_capped(&mut run_, &provider, 10).await.unwrap_err();

    assert!(
        matches!(&err, Error::Stage { stage: "filter", reason } if reason.contains("size cap")),
        "{err:?}"
    );
    assert_eq!(provider.turns().len(), 0);
    assert!(!run_.state.completed.contains(&Stage::Filter));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert!(report.coverage.cap_reached);
    assert_eq!(report.coverage.skipped_cap, 1);
    assert!(!report.partial_corpus_allowed);

    run_.state.options.allow_partial_leak_corpus = true;

    let provider = ScriptedProvider::new(clean_script());

    run_capped(&mut run_, &provider, 10).await.unwrap();

    assert!(run_.state.completed.contains(&Stage::Filter));

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert!(report.partial_corpus_allowed);
    assert!(report.coverage.cap_reached);
    assert!(report.notes.iter().any(|note| note.contains("size cap")));
}

#[tokio::test]
async fn a_web_report_says_only_visible_text_is_compared() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    run_.state.target = Target::Web {
        url: "https://example.org/".to_owned(),
    };
    with_study(dir.path());
    std::fs::create_dir_all(dir.path().join("study/pages")).unwrap();
    std::fs::write(dir.path().join("study/pages/1.txt"), SOURCE_TEXT).unwrap();

    let provider = ScriptedProvider::new(clean_script());

    run(&mut run_, &provider).await.unwrap();

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert!(report.coverage.visible_text_only);
    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("visible page text"))
    );
}

#[tokio::test]
async fn a_failed_rerun_leaves_filter_not_completed() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    with_study(dir.path());

    let provider = ScriptedProvider::new(clean_script());

    run(&mut run_, &provider).await.unwrap();
    assert!(run_.state.completed.contains(&Stage::Filter));

    // The provider fails at once on the rerun
    let provider = ScriptedProvider::new(Vec::new());

    run(&mut run_, &provider).await.unwrap_err();
    assert!(!run_.state.completed.contains(&Stage::Filter));

    let saved: Value =
        serde_json::from_slice(&std::fs::read(dir.path().join("state.json")).unwrap()).unwrap();

    assert!(!saved["completed"].to_string().contains("filter"));

    // A missing raw spec on a rerun un-marks too
    let provider = ScriptedProvider::new(clean_script());

    run(&mut run_, &provider).await.unwrap();
    std::fs::remove_dir_all(dir.path().join("study/raw-spec")).unwrap();
    run(&mut run_, &ScriptedProvider::new(Vec::new()))
        .await
        .unwrap_err();
    assert!(!run_.state.completed.contains(&Stage::Filter));
}

#[tokio::test]
async fn a_generic_original_name_is_flagged_not_failed() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    run_.state.target = Target::Repo {
        location: "https://example.com/acmeco/notes".to_owned(),
    };
    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        write_all("Users keep notes in lists.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ]);
    let outcome = run(&mut run_, &provider).await.unwrap();

    assert_eq!(outcome.rounds, 0);
    assert!(outcome.needs_review);
    assert!(needs_review(&run_).unwrap());

    let review = std::fs::read_to_string(dir.path().join("filter/REVIEW.md")).unwrap();

    assert!(review.contains("Automated flags"));
    assert!(review.contains("00-overview.md"));

    // The same word is a hard finding for an exempt-free multi-word or distinctive name only
    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert_eq!(report.flags.len(), 1);
    assert_eq!(report.findings, []);
}

#[tokio::test]
async fn allowed_names_are_exempt_and_recorded() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    // The owner segment is exempt; the repo name `widget` stays forbidden
    run_.state.options.allowed_names = vec!["acme".to_owned()];
    with_study(dir.path());

    let provider = ScriptedProvider::new(vec![
        read_all(),
        write_all("Made by acme for items.\n", CLEAN_FEATURES),
        Reply::text("Done."),
    ]);

    assert_eq!(run(&mut run_, &provider).await.unwrap().rounds, 0);

    let report: LeakCheckReport =
        serde_json::from_slice(&std::fs::read(dir.path().join("filter/leak-check.json")).unwrap())
            .unwrap();

    assert!(
        report
            .notes
            .iter()
            .any(|note| note.contains("allowed_names") && note.contains("acme")),
        "{:?}",
        report.notes
    );
}

#[tokio::test]
async fn the_targets_own_names_cannot_be_exempted() {
    let dir = tempfile::tempdir().unwrap();
    let mut run_ = make_run(dir.path());

    run_.state.options.allowed_names = vec!["Widget".to_owned()];
    with_study(dir.path());

    // No model call is made: the run refuses before the agent starts
    let provider = ScriptedProvider::new(Vec::new());
    let error = run(&mut run_, &provider).await.unwrap_err();

    assert!(matches!(error, Error::Config(_)), "{error:?}");
    assert!(provider.turns().is_empty());
    assert!(!run_.state.completed.contains(&Stage::Filter));
}

#[tokio::test]
async fn the_flag_tool_caps_its_notes() {
    use crate::agent::{Tool, ToolOutput};

    let dir = tempfile::tempdir().unwrap();
    let tool = super::Flag {
        file: dir.path().join("REVIEW.md"),
        lock: std::sync::Arc::new(std::sync::Mutex::new(())),
    };
    let input = json!({ "section": "60-ui.md", "item": "x", "reason": "y" });

    for _ in 0..200 {
        assert!(matches!(
            tool.call(input.clone()).await,
            ToolOutput::Text(_)
        ));
    }

    assert!(matches!(tool.call(input).await, ToolOutput::Error(_)));
}
