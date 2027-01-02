//! CLI behavior without a model or the network

use std::path::{Path, PathBuf};
use std::process::Command as Process;

use assert_cmd::Command;
use can_opener_core::license::LicenseKind;
use can_opener_core::model::ModelConfig;
use can_opener_core::run::{Run, RunOptions, RunState, Stage, Toggle};
use can_opener_core::stages::scout::{LicenseInfo, ScoutReport};
use can_opener_core::stages::stacks::StackChoice;
use can_opener_core::target::Target;
use can_opener_core::terms::{Acceptance, Attestation, AttestationKind, TERMS_TEXT, TERMS_VERSION};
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
        let mut cmd = Command::cargo_bin("can").unwrap();

        cmd.env("CAN_OPENER_CONFIG_DIR", &self.config)
            .env("CAN_OPENER_CACHE_DIR", self.config.join("cache"))
            // Nothing listens here, so the alternatives lookup fails fast and offline
            .env(
                "CAN_OPENER_ALTERNATIVES_URL",
                "http://127.0.0.1:9/alternatives.tar.gz",
            )
            .env("ANTHROPIC_API_KEY", "test-key")
            .env_remove("ANTHROPIC_AUTH_TOKEN")
            .env_remove("SYNAPSE_API_KEY")
            .arg("--out")
            .arg(&self.out);

        cmd
    }

    fn accept(&self) {
        self.cmd().args(["terms", "--accept"]).assert().success();
    }

    fn rebuild(&self, name: &str) -> Command {
        let mut cmd = self.cmd();

        cmd.args(["open"]).arg(&self.repo).args(["--name", name]);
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
        max_original_requests: None,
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

/// Write a Scout report for `run`: open source (MIT) or no license detected
fn write_scout(run: &Run, open_source: bool) {
    let report = ScoutReport {
        license: LicenseInfo {
            id: open_source.then(|| "MIT".to_owned()),
            source: None,
            kind: if open_source {
                LicenseKind::OpenSource
            } else {
                LicenseKind::ProprietaryOrUnknown
            },
        },
        is_open_source: open_source,
        alternatives: Vec::new(),
        forks: Vec::new(),
        warnings: Vec::new(),
    };

    std::fs::write(
        run.dir(Stage::Scout).unwrap().join("report.json"),
        serde_json::to_vec(&report).unwrap(),
    )
    .unwrap();
}

/// A run with Scout and Study done, a Scout report, and no attestations
fn studied_run(env: &Env, open_source: bool) -> Run {
    let mut run = fixture_run(&env.out);

    write_scout(&run, open_source);
    run.mark_done(Stage::Scout).unwrap();
    run.mark_done(Stage::Study).unwrap();

    run
}

fn attested(env: &Env, id: &str) -> Vec<AttestationKind> {
    Run::open(&env.out, id)
        .unwrap()
        .state
        .attestations
        .iter()
        .map(|attestation| attestation.kind)
        .collect()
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
fn a_closed_stdout_does_not_stop_a_command() {
    let env = Env::new();
    let (reader, writer) = std::io::pipe().unwrap();

    drop(reader);

    let status = Process::new(assert_cmd::cargo::cargo_bin("can"))
        .env("CAN_OPENER_CONFIG_DIR", &env.config)
        .args(["terms", "--accept"])
        .stdout(writer)
        .status()
        .unwrap();

    assert!(status.success());
    assert!(env.config.join("acceptance.json").is_file());
}

#[test]
fn commands_refuse_without_accepted_terms() {
    let env = Env::new();

    for args in [vec!["status"], vec!["resume"], vec!["scout", "x"]] {
        env.cmd()
            .args(args)
            .assert()
            .code(1)
            .stderr(predicate::str::contains("can terms --accept"));
    }

    env.rebuild("zenith")
        .arg("--yes")
        .assert()
        .code(1)
        .stderr(predicate::str::contains("can terms --accept"));
}

#[test]
fn name_is_required() {
    let env = Env::new();

    env.accept();
    env.cmd()
        .arg("open")
        .arg(&env.repo)
        .assert()
        .failure()
        .stderr(predicate::str::contains("--name"));
}

#[test]
fn a_name_matching_the_original_is_rejected_in_any_form() {
    let env = Env::new();

    env.accept();

    for name in [
        "acmeflow",
        "AcmeFlow",
        "acme-flow",
        "ACME_FLOW",
        "acmeflowfree",
        "acmeflow2",
        "AcmeFlowX",
        "ＡＣＭＥＦＬＯＷ",
        "acméflow",
    ] {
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
        .stderr(predicate::str::contains("ant auth login").not())
        .stderr(predicate::str::contains("SYNAPSE_API_KEY"))
        .stderr(predicate::str::contains("ANTHROPIC_API_KEY"))
        .stderr(predicate::str::contains("ANTHROPIC_AUTH_TOKEN"));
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
fn yes_review_is_refused_for_unknown_license_targets_at_the_review_gate() {
    let env = Env::new();

    env.accept();

    let mut run = studied_run(&env, false);

    run.mark_done(Stage::Filter).unwrap();
    run.record_attestation(Attestation::confirm(AttestationKind::Standard))
        .unwrap();
    std::fs::write(run.filter_dir().unwrap().join("REVIEW.md"), "- item\n").unwrap();

    env.cmd()
        .args(["resume", &run.state.id, "--yes-review"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("--yes-review is not allowed"));
}

#[test]
fn yes_review_is_only_checked_when_a_review_is_needed() {
    let env = Env::new();

    env.accept();

    let mut run = studied_run(&env, false);

    run.mark_done(Stage::Filter).unwrap();
    run.record_attestation(Attestation::confirm(AttestationKind::Standard))
        .unwrap();

    // The flag is judged only at the review gate, not before Study or Filter
    env.cmd()
        .args([
            "resume",
            &run.state.id,
            "--yes-review",
            "--stop-after",
            "filter",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("Stopped after filter"));
}

#[test]
fn resume_with_empty_attestations_asks_again() {
    let env = Env::new();

    env.accept();

    let run = studied_run(&env, false);

    env.cmd()
        .args(["resume", &run.state.id, "--stop-after", "study"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains(
            "I have the right to study this target",
        ))
        .stdout(predicate::str::contains(
            "license of this target is unknown",
        ))
        .stderr(predicate::str::contains("--attest"));

    assert_eq!(attested(&env, &run.state.id).len(), 0);

    env.cmd()
        .args(["resume", &run.state.id, "--stop-after", "study", "--attest"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Stopped after study"));

    assert_eq!(attested(&env, &run.state.id), [AttestationKind::Standard]);
}

#[test]
fn resume_with_a_deleted_scout_report_errors() {
    let env = Env::new();

    env.accept();

    let run = studied_run(&env, true);

    std::fs::remove_file(run.dir(Stage::Scout).unwrap().join("report.json")).unwrap();

    env.cmd()
        .args(["resume", &run.state.id, "--attest", "--attest-open-source"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("scout report"))
        .stderr(predicate::str::contains("can open"));

    assert_eq!(attested(&env, &run.state.id).len(), 0);
}

#[test]
fn open_source_targets_need_their_own_attestation() {
    let env = Env::new();

    env.accept();

    let run = studied_run(&env, true);

    env.cmd()
        .args(["resume", &run.state.id, "--stop-after", "study", "--attest"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("already open source"))
        .stderr(predicate::str::contains("--attest-open-source"));

    assert_eq!(attested(&env, &run.state.id), [AttestationKind::Standard]);

    env.cmd()
        .args([
            "resume",
            &run.state.id,
            "--stop-after",
            "study",
            "--attest-open-source",
        ])
        .assert()
        .success();

    assert_eq!(
        attested(&env, &run.state.id),
        [AttestationKind::Standard, AttestationKind::OpenSourceTarget]
    );
}

#[test]
fn base_urls_with_credentials_or_queries_are_rejected_without_echo() {
    let env = Env::new();

    env.accept();

    for url in [
        "https://user:hunter2@llm.example.com/v1",
        "https://llm.example.com/v1?key=hunter2",
    ] {
        env.rebuild("zenith")
            .args(["--provider", "synapse", "--base-url", url])
            .assert()
            .code(1)
            .stderr(predicate::str::contains("https://llm.example.com"))
            .stderr(predicate::str::contains("hunter2").not());
    }

    assert!(!env.out.join(".can-opener").exists());
}

fn toggles_of_latest(env: &Env) -> Vec<Toggle> {
    Run::latest(&env.out)
        .unwrap()
        .unwrap()
        .state
        .options
        .toggles
}

#[test]
fn toggles_default_to_all_three_and_none_opts_out() {
    let env = Env::new();

    env.accept();
    env.rebuild("zenith")
        .args(["--stop-after", "scout"])
        .assert()
        .success();

    assert_eq!(
        toggles_of_latest(&env),
        [Toggle::NoTelemetry, Toggle::Offline, Toggle::SelfHost]
    );

    std::fs::remove_dir_all(env.out.join(".can-opener")).unwrap();
    env.rebuild("zenith")
        .args(["--stop-after", "scout", "--toggle", "none"])
        .assert()
        .success();

    assert_eq!(toggles_of_latest(&env).len(), 0);

    std::fs::remove_dir_all(env.out.join(".can-opener")).unwrap();
    env.rebuild("zenith")
        .args(["--stop-after", "scout", "--toggle", "offline,offline"])
        .assert()
        .success();

    assert_eq!(toggles_of_latest(&env), [Toggle::Offline]);

    env.rebuild("zenith")
        .args(["--toggle", "none,offline"])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("cannot be combined"));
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
        .stdout(predicate::str::contains("can resume"));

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
        .code(4)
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

    let mut run = fixture_run(&env.out);

    run.record_attestation(Attestation::confirm(AttestationKind::Standard))
        .unwrap();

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

    let mut run = fixture_run(&env.out);

    run.record_attestation(Attestation::confirm(AttestationKind::Standard))
        .unwrap();

    env.cmd()
        .args(["audit", &run.state.id])
        .assert()
        .code(1)
        .stderr(predicate::str::contains("Verify is not done"));
}

#[test]
fn resume_stops_at_review_with_exit_four() {
    let env = Env::new();

    env.accept();

    let mut run = studied_run(&env, false);

    run.mark_done(Stage::Filter).unwrap();
    run.record_attestation(Attestation::confirm(AttestationKind::Standard))
        .unwrap();
    std::fs::write(run.filter_dir().unwrap().join("REVIEW.md"), "- item\n").unwrap();

    env.cmd()
        .args(["resume", &run.state.id])
        .assert()
        .code(4)
        .stderr(predicate::str::contains("can review"));
}

#[test]
fn usage_errors_keep_exit_code_two() {
    let env = Env::new();

    env.cmd().arg("--no-such-flag").assert().code(2);
}

/// A local site that closes itself to automated tools; the thread ends with the test process
fn closed_site() -> String {
    use std::io::{Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap().to_string();

    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let body = "User-agent: *\nDisallow: /\n";
            let _ = stream.read(&mut [0; 2048]);
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });

    address
}

#[test]
fn a_closed_site_is_rebuilt_from_a_material_folder() {
    let env = Env::new();

    env.accept();

    let site = closed_site();
    let open = |name: &str| {
        let mut cmd = env.cmd();

        cmd.args([
            "open",
            &site,
            "--original-name",
            "Acme Draw",
            "--name",
            name,
        ]);
        cmd
    };
    let folder = env.out.join("127.0.0.1-material");

    // A name carrying the original's is refused before the user collects anything
    open("acme-draw-clone")
        .assert()
        .failure()
        .stderr(predicate::str::contains("too close"));
    assert!(!folder.exists());

    // Exit 4: a person has to collect the material
    open("gizmo")
        .assert()
        .code(4)
        .stderr(predicate::str::contains("127.0.0.1-material"));
    assert!(folder.is_dir());
    assert!(!env.out.join(".can-opener").exists());

    // Hidden files the system adds are not material
    std::fs::write(folder.join(".DS_Store"), "x").unwrap();
    open("gizmo")
        .assert()
        .failure()
        .stderr(predicate::str::contains("Run the same command again"));

    // With material the same command starts a run and stops only at the attestation
    std::fs::write(folder.join("notes.md"), "The pen tool draws a line.").unwrap();
    open("gizmo")
        .assert()
        .failure()
        .stdout(predicate::str::contains("Run "))
        .stderr(predicate::str::contains("--attest"));

    let id = std::fs::read_dir(env.out.join(".can-opener/runs"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .file_name();
    let run = Run::open(&env.out, id.to_str().unwrap()).unwrap();

    assert!(
        matches!(run.state.target, Target::Folder { ref name, .. } if name == "Acme Draw"),
        "{:?}",
        run.state.target
    );
    // A local address is no brand, and rebuilds mention it all the time
    assert_eq!(run.state.options.extra_forbidden_names.len(), 0);
}

#[test]
fn the_agent_guide_names_only_real_commands_and_needs_no_terms() {
    let env = Env::new();
    let output = env
        .cmd()
        .arg("guide")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let guide = String::from_utf8(output).unwrap();

    assert!(guide.starts_with("---\nname: can-opener\n"), "{guide}");

    for command in [
        "open", "spec", "resume", "doctor", "scout", "status", "guide", "terms", "review",
        "sign-off",
    ] {
        assert!(guide.contains(&format!("can {command}")), "{command}");
        env.cmd().args([command, "--help"]).assert().success();
    }

    for flag in [
        "--yes",
        "--attest",
        "--attest-open-source",
        "--license",
        "--stack",
        "--stop-after",
        "--sign-off",
        "--original-name",
        "--name",
    ] {
        assert!(guide.contains(flag), "{flag}");
        env.cmd()
            .args(["open", "--help"])
            .assert()
            .success()
            .stdout(predicate::str::contains(flag));
    }
}

#[test]
fn status_json_reports_the_next_step() {
    let env = Env::new();

    env.accept();

    let run = fixture_run(&env.out);
    let output = env
        .cmd()
        .args(["status", "--json"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let status: serde_json::Value = serde_json::from_slice(&output).unwrap();

    assert_eq!(status["run"], run.state.id.as_str());
    assert_eq!(status["next_stage"], "scout");
    assert_eq!(
        status["next_command"],
        format!("can resume {}", run.state.id)
    );
    assert_eq!(status["completed"].as_array().unwrap().len(), 0);
    assert!(status["audit"].is_null());
}

#[test]
fn doctor_lists_what_is_missing_and_never_prints_a_key() {
    let env = Env::new();

    env.cmd()
        .arg("doctor")
        .env_remove("ANTHROPIC_API_KEY")
        .assert()
        .code(1)
        .stdout(
            predicate::str::contains("missing  Terms accepted")
                .and(predicate::str::contains("missing  Model key")),
        );

    env.accept();
    env.cmd().arg("doctor").assert().stdout(
        predicate::str::contains("ok       Terms accepted")
            .and(predicate::str::contains("ok       Model key"))
            .and(predicate::str::contains("test-key").not()),
    );
}
