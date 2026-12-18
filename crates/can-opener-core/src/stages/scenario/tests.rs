use std::path::Path;

use serde_json::{Value, json};

use super::{Scenario, Step, coverage_problems, generate, load_all, tools, validate};
use crate::Error;
use crate::agent::{Tool, ToolOutput};
use crate::model::Reply;
use crate::model::mock::ScriptedProvider;
use crate::stages::spec::SECTIONS;

const FEATURES: &str = "## F1: Create items\nMakes an item.\nAcceptance: an item exists\n\n\
                        ## F2: List items\nLists items.\nAcceptance: items are listed\n";

fn ids() -> Vec<String> {
    vec!["F1".to_owned(), "F2".to_owned()]
}

fn spec(dir: &Path) {
    for name in SECTIONS {
        let text = if name == "10-features.md" {
            FEATURES
        } else {
            "Neutral description.\n"
        };

        std::fs::write(dir.join(name), text).unwrap();
    }
}

fn http(method: &str, path: &str) -> Value {
    json!({ "do": "http", "method": method, "path": path, "expect_status": 200 })
}

fn scenario(id: &str, feature: &str, step: &Value) -> Value {
    json!({ "id": id, "feature": feature, "steps": [step] })
}

fn write_call(id: &str, input: &Value) -> (String, String, Value) {
    (id.to_owned(), "write_scenario".to_owned(), input.clone())
}

async fn call(tools: &[Box<dyn Tool>], name: &str, input: Value) -> ToolOutput {
    tools
        .iter()
        .find(|tool| tool.spec().name == name)
        .unwrap()
        .call(input)
        .await
}

fn error(output: ToolOutput) -> String {
    match output {
        ToolOutput::Error(message) => message,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn setup() -> (tempfile::TempDir, Vec<Box<dyn Tool>>) {
    let dir = tempfile::tempdir().unwrap();
    let spec_dir = dir.path().join("spec");
    let out = dir.path().join("scenarios");

    std::fs::create_dir_all(&spec_dir).unwrap();
    std::fs::create_dir_all(&out).unwrap();
    spec(&spec_dir);

    let tools = tools(spec_dir, out, ids());

    (dir, tools)
}

#[test]
fn the_format_round_trips_and_is_strict() {
    let value = json!({
        "id": "F1-create-item",
        "feature": "F1",
        "steps": [
            { "do": "http", "method": "POST", "path": "/items", "body": { "n": 1 },
              "expect_status": 201, "expect_keys": ["id"] },
            { "do": "visit", "path": "/items" },
            { "do": "click", "text": "Add" },
            { "do": "fill", "label": "Name", "value": "x" },
            { "do": "expect_text", "contains": "x" },
        ],
        "rebuild_only": true,
    });
    let parsed: Scenario = serde_json::from_value(value.clone()).unwrap();

    assert!(parsed.rebuild_only);
    assert_eq!(serde_json::to_value(&parsed).unwrap(), value);

    for bad in [
        json!({ "id": "F1-a", "feature": "F1", "steps": [], "extra": 1 }),
        json!({ "id": "F1-a", "feature": "F1", "steps": [{ "do": "teleport" }] }),
        json!({ "id": "F1-a", "feature": "F1", "steps": [
            { "do": "visit", "path": "/x", "surprise": true }] }),
        json!({ "id": "F1-a", "feature": "F1", "steps": [
            { "do": "http", "method": "GET", "path": "/x" }] }),
    ] {
        assert!(
            serde_json::from_value::<Scenario>(bad.clone()).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn http_steps_default_body_and_keys() {
    let step: Step =
        serde_json::from_value(http("GET", "/items")).expect("body and keys are optional");

    assert!(matches!(step, Step::Http { body: None, .. }));
}

#[test]
fn skips_on_the_original_follow_the_rules() {
    let get = |path: &str| serde_json::from_value::<Step>(http("GET", path)).unwrap();
    let post = serde_json::from_value::<Step>(http("POST", "/items")).unwrap();
    let make = |steps: Vec<Step>, rebuild_only: bool| Scenario {
        id: "F1-a".to_owned(),
        feature: "F1".to_owned(),
        rebuild_only,
        steps,
    };

    assert!(
        make(vec![get("/a")], false)
            .original_skip_reason()
            .is_none()
    );
    assert!(make(vec![get("/a")], true).original_skip_reason().is_some());
    assert!(
        make(vec![get("/a"), post], false)
            .original_skip_reason()
            .unwrap()
            .contains("step 2")
    );
    assert!(
        make(
            vec![Step::Visit {
                path: "/a".to_owned()
            }],
            false
        )
        .needs_browser()
    );
}

#[tokio::test]
async fn write_scenario_validates_every_field() {
    let (_dir, tools) = setup();
    let cases = [
        (
            scenario("F1-ok", "F9", &http("GET", "/a")),
            "not in the spec",
        ),
        (
            scenario("F2-wrong-prefix", "F1", &http("GET", "/a")),
            "must be the feature id",
        ),
        (
            scenario("F1-Upper", "F1", &http("GET", "/a")),
            "must be the feature id",
        ),
        (scenario("F1-a", "F1", &http("get", "/a")), "method"),
        (scenario("F1-a", "F1", &http("GET", "a")), "start with"),
        (
            scenario("F1-a", "F1", &http("GET", "https://elsewhere.test/a")),
            "start with",
        ),
        (
            scenario("F1-a", "F1", &http("GET", "//elsewhere.test/a")),
            "start with",
        ),
        (
            scenario("F1-a", "F1", &http("GET", "/login")),
            "blocked words not allowed",
        ),
        (scenario("F1-a", "F1", &http("GET", "/a b")), "whitespace"),
        (
            scenario(
                "F1-a",
                "F1",
                &json!({ "do": "http", "method": "GET", "path": "/a", "expect_status": 99 }),
            ),
            "expect_status",
        ),
        (
            scenario(
                "F1-a",
                "F1",
                &json!({ "do": "http", "method": "GET", "path": "/a", "expect_status": 200,
                         "expect_keys": ["a.b"] }),
            ),
            "expect_keys",
        ),
        (
            scenario(
                "F1-a",
                "F1",
                &json!({ "do": "http", "method": "POST", "path": "/a", "expect_status": 200,
                         "body": { "v": "x".repeat(3000) } }),
            ),
            "body",
        ),
        (
            scenario("F1-a", "F1", &json!({ "do": "click", "text": "  " })),
            "text",
        ),
        (
            json!({ "id": "F1-a", "feature": "F1", "steps": [] }),
            "1 to",
        ),
    ];

    for (input, needle) in cases {
        let message = error(call(&tools, "write_scenario", input.clone()).await);

        // The blocked-path message names the segment; accept either wording
        assert!(
            message.contains(needle)
                || (needle.starts_with("blocked") && message.contains("login")),
            "{input}: {message}"
        );
    }
}

#[tokio::test]
async fn ids_are_unique_and_listed() {
    let (dir, tools) = setup();
    let input = scenario("F1-create-item", "F1", &http("GET", "/items"));

    assert!(matches!(
        call(&tools, "write_scenario", input.clone()).await,
        ToolOutput::Text(_)
    ));
    assert!(error(call(&tools, "write_scenario", input).await).contains("exists already"));

    let ToolOutput::Text(listed) = call(&tools, "list_scenarios", json!({})).await else {
        panic!("list failed");
    };

    assert!(listed.contains("F1-create-item (F1, 1 steps)"));
    assert!(dir.path().join("scenarios/F1-create-item.json").is_file());
    assert_eq!(load_all(&dir.path().join("scenarios")).unwrap().len(), 1);
}

#[test]
fn coverage_checks_features_prefixes_and_duplicates() {
    let make = |id: &str, feature: &str| Scenario {
        id: id.to_owned(),
        feature: feature.to_owned(),
        rebuild_only: false,
        steps: vec![Step::Visit {
            path: "/".to_owned(),
        }],
    };

    assert_eq!(
        coverage_problems(&ids(), &[make("F1-a", "F1"), make("F2-a", "F2")]).len(),
        0
    );
    assert_eq!(
        coverage_problems(&ids(), &[make("F1-a", "F1")]),
        ["feature F2 has no scenario"]
    );

    let problems = coverage_problems(
        &ids(),
        &[make("F1-a", "F1"), make("F1-a", "F1"), make("F2-a", "F1")],
    );

    assert!(problems.iter().any(|p| p.contains("used twice")));
    assert!(problems.iter().any(|p| p.contains("not prefixed")));
    assert!(problems.iter().any(|p| p.contains("feature F2")));
    assert!(validate(&make("F1-a", "F1"), &ids()).is_ok());
}

#[tokio::test]
async fn generation_follows_up_until_every_feature_is_covered() {
    let dir = tempfile::tempdir().unwrap();
    let spec_dir = dir.path().join("spec");

    std::fs::create_dir_all(&spec_dir).unwrap();
    spec(&spec_dir);

    let provider = ScriptedProvider::new(vec![
        Reply::tool_uses(vec![write_call(
            "w1",
            &scenario("F1-create-item", "F1", &http("POST", "/items")),
        )]),
        Reply::text("done"),
        Reply::tool_uses(vec![write_call(
            "w2",
            &scenario("F2-list-items", "F2", &http("GET", "/items")),
        )]),
        Reply::text("done"),
    ]);
    let generated = generate(
        &provider,
        &spec_dir,
        &dir.path().join("scenarios"),
        dir.path().join("transcripts"),
    )
    .await
    .unwrap();

    assert_eq!(
        generated
            .scenarios
            .iter()
            .map(|s| s.id.as_str())
            .collect::<Vec<_>>(),
        ["F1-create-item", "F2-list-items"]
    );

    // The agent was told which feature was missing
    let turns = provider.turns();

    assert!(format!("{:?}", turns[2].messages).contains("feature F2 has no scenario"));
    // The scenario agent sees only the spec tools and the scenario tools
    let names: Vec<&str> = turns[0].tools.iter().map(|t| t.name.as_str()).collect();

    assert_eq!(
        names,
        ["list_scenarios", "read_spec_section", "write_scenario"]
    );
}

#[tokio::test]
async fn generation_fails_when_a_feature_stays_uncovered() {
    let dir = tempfile::tempdir().unwrap();
    let spec_dir = dir.path().join("spec");

    std::fs::create_dir_all(&spec_dir).unwrap();
    spec(&spec_dir);

    let provider = ScriptedProvider::new(vec![
        Reply::tool_uses(vec![write_call(
            "w1",
            &scenario("F1-create-item", "F1", &http("GET", "/items")),
        )]),
        Reply::text("done"),
        Reply::text("still done"),
        Reply::text("really done"),
    ]);
    let err = generate(
        &provider,
        &spec_dir,
        &dir.path().join("scenarios"),
        dir.path().join("transcripts"),
    )
    .await
    .unwrap_err();

    match err {
        Error::Stage { reason, .. } => assert!(reason.contains("feature F2 has no scenario")),
        other => panic!("{other:?}"),
    }
}
