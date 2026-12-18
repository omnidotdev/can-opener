//! CLI behavior without a model or the network

use std::path::{Path, PathBuf};
use std::process::Command as Process;

use assert_cmd::Command;
use can_opener_core::model::ModelConfig;
use can_opener_core::run::{Run, RunOptions, RunState, Stage};
use can_opener_core::stages::stacks::StackChoice;
use can_opener_core::target::Target;
use can_opener_core::terms::{Acceptance, TERMS_TEXT, TERMS_VERSION};
use predicates::prelude::*;

struct Env {
    _root: tempfile::TempDir,
    config: PathBuf,
    out: PathBuf,
    repo: PathBuf,
}

impl Env {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let repo = root.path().join("acmeflow");

        std::fs::create_dir_all(&repo).unwrap();
        std::fs::write(repo.join("main.txt"), "hello\n").unwrap();

        let git = |args: &[&str]| {
            let status = Process::new("git")
                .args(args)
                .current_dir(&repo)
                .status()
                .unwrap();

            assert!(status.success());
        };

        git(&["init", "-q"]);

        Self {
            config: root.path().join("config"),
            out: root.path().join("out"),
            repo,
            _root: root,
        }
    }

    fn cmd(&self) -> Command {
        let mut cmd = Command::cargo_bin("can-opener").unwrap();

        cmd.env("CAN_OPENER_CONFIG_DIR", &self.config)
            .env("CAN_OPENER_CACHE_DIR", self.config.join("cache"))
            // Nothing listens here, so the alternatives lookup fails fast and offline
            .env(
                "CAN_OPENER_ALTERNATIVES_URL",
                "http://127.0.0.1:9/alternatives.tar.gz",
            )
            .env("ANTHROPIC_API_KEY", "test-key")
            .env_remove("ANTHROPIC_AUTH_TOKEN")
            .arg("--out")
            .arg(&self.out);

        cmd
    }

    fn accept(&self) {
        self.cmd().args(["terms", "--accept"]).assert().success();
    }

    fn rebuild(&self, name: &str) -> Command {
        let mut cmd = self.cmd();

        cmd.args(["rebuild"]).arg(&self.repo).args(["--name", name]);
        cmd
    }
}

fn fixture_run(out: &Path) -> Run {
    let options = RunOptions {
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
    };
    let acceptance = Acceptance {
        version: TERMS_VERSION.to_owned(),
        accepted_at: "2026-12-17T00:00:00Z".to_owned(),
    };
    let state = RunState::new(
        Target::Repo {
            location: "https://github.com/acme/widget".to_owned(),
        },
        options,
        Vec::new(),
        &acceptance,
    );

    Run::create_new(out, state).unwrap()
}

#[test]
fn terms_prints_the_full_text() {
    let env = Env::new();

    env.cmd()
        .arg("terms")
        .assert()
        .success()
        .stdout(predicate::str::contains(TERMS_TEXT.trim()))
        .stdout(predicate::str::contains("Not accepted yet"));
}

#[test]
fn terms_accept_shows_the_text_and_records_it() {
    let env = Env::new();

    env.cmd()
        .args(["terms", "--accept"])
        .assert()
        .success()
        .stdout(predicate::str::contains(TERMS_TEXT.trim()))
        .stdout(predicate::str::contains("accepted"));

    assert!(env.config.join("acceptance.json").is_file());

    env.cmd()
        .arg("terms")
        .assert()
        .success()
        .stdout(predicate::str::contains("You accepted these terms"));
}

#[test]
fn commands_refuse_without_accepted_terms() {
    let env = Env::new();

    for args in [vec!["status"], vec!["resume"], vec!["scout", "x"]] {
        env.cmd()
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("can-opener terms --accept"));
    }

    env.rebuild("zenith")
        .arg("--yes")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("can-opener terms --accept"));
}

#[test]
fn name_is_required() {
    let env = Env::new();

    env.accept();
    env.cmd()
        .arg("rebuild")
        .arg(&env.repo)
        .assert()
        .failure()
        .stderr(predicate::str::contains("--name"));
}

#[test]
fn a_name_matching_the_original_is_rejected_in_any_form() {
    let env = Env::new();

    env.accept();

    for name in ["acmeflow", "AcmeFlow", "acme-flow", "ACME_FLOW"] {
        env.rebuild(name)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("too close to the original's name"));
    }

    assert!(!env.out.join(".can-opener").exists());
}

#[test]
fn unsupported_licenses_are_rejected() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .args(["--license", "Proprietary"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Unsupported license"));
}

#[test]
fn missing_credentials_get_login_guidance() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .env_remove("ANTHROPIC_API_KEY")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("ant auth login"))
        .stderr(predicate::str::contains("ANTHROPIC_API_KEY"));
}

#[test]
fn credentials_are_never_read_from_flags() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .args(["--api-key", "secret"])
        .assert()
        .failure()
        .stderr(predicate::str::contains("--api-key"));
}

#[test]
fn yes_does_not_skip_the_attestation() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .arg("--yes")
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "I have the right to study this target",
        ))
        .stderr(predicate::str::contains("--attest"));
}

#[test]
fn yes_review_is_refused_for_unknown_license_targets() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .args(["--yes-review", "--attest"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--yes-review is not allowed"));
}

#[test]
fn stop_after_scout_leaves_a_resumable_run() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .args(["--stop-after", "scout"])
        .assert()
        .success()
        .stdout(predicate::str::contains("License: not detected"))
        .stdout(predicate::str::contains("can-opener resume"));

    env.cmd()
        .arg("status")
        .assert()
        .success()
        .stdout(predicate::str::contains("zenith"))
        .stdout(predicate::str::contains("scout   done"))
        .stdout(predicate::str::contains("study   next"))
        .stdout(predicate::str::contains("Signed:  no"));
}

#[test]
fn scout_reports_the_license_without_a_run_folder() {
    let env = Env::new();

    env.accept();
    env.cmd()
        .arg("scout")
        .arg(&env.repo)
        .assert()
        .success()
        .stdout(predicate::str::contains("License: not detected"));

    assert!(!env.out.join(".can-opener").exists());
}

#[test]
fn status_and_resume_need_a_run() {
    let env = Env::new();

    env.accept();

    for command in ["status", "resume", "audit", "review"] {
        env.cmd()
            .arg(command)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("No runs found"));
    }
}

#[test]
fn status_shows_a_fixture_run() {
    let env = Env::new();

    env.accept();

    let mut run = fixture_run(&env.out);

    run.mark_done(Stage::Scout).unwrap();
    run.mark_done(Stage::Study).unwrap();

    env.cmd()
        .args(["status", &run.state.id])
        .assert()
        .success()
        .stdout(predicate::str::contains(run.state.id.as_str()))
        .stdout(predicate::str::contains("Parity:  not checked yet"))
        .stdout(predicate::str::contains("Audit:   not run yet"))
        .stdout(predicate::str::contains("filter  next"));
}

#[test]
fn review_pauses_without_a_name_then_approves_with_one() {
    let env = Env::new();

    env.accept();

    let mut run = fixture_run(&env.out);

    run.mark_done(Stage::Filter).unwrap();
    std::fs::write(
        run.filter_dir().unwrap().join("REVIEW.md"),
        "- check the pricing wording\n",
    )
    .unwrap();

    env.cmd()
        .args(["review", &run.state.id])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("check the pricing wording"))
        .stderr(predicate::str::contains("Review needed"));

    env.cmd()
        .args(["review", &run.state.id, "--name", "Pat Lee"])
        .assert()
        .success()
        .stdout(predicate::str::contains("approved by Pat Lee"));

    env.cmd()
        .args(["review", &run.state.id])
        .assert()
        .success()
        .stdout(predicate::str::contains("already approved"));
}

#[test]
fn sign_off_needs_a_name_and_a_passed_audit() {
    let env = Env::new();

    env.accept();

    let run = fixture_run(&env.out);

    env.cmd()
        .args(["sign-off", &run.state.id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--name"));

    env.cmd()
        .args(["sign-off", &run.state.id, "--name", "Pat Lee"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("audit has not passed"));
}

#[test]
fn audit_needs_verify_first() {
    let env = Env::new();

    env.accept();

    let run = fixture_run(&env.out);

    env.cmd()
        .args(["audit", &run.state.id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Verify is not done"));
}

#[test]
fn resume_stops_at_review_with_exit_two() {
    let env = Env::new();

    env.accept();

    let mut run = fixture_run(&env.out);

    for stage in [Stage::Scout, Stage::Study, Stage::Filter] {
        run.mark_done(stage).unwrap();
    }

    std::fs::write(run.filter_dir().unwrap().join("REVIEW.md"), "- item\n").unwrap();

    // Scout's report is missing, so `--yes-review` must be refused rather than trusted
    env.cmd()
        .args(["resume", &run.state.id, "--yes-review"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--yes-review is not allowed"));

    env.cmd()
        .args(["resume", &run.state.id])
        .assert()
        .code(2)
        .stderr(predicate::str::contains("can-opener review"));
}
