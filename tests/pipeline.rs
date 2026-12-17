//! End-to-end pipeline tests against a throwaway private repository

use std::{fs, path::Path, process::Command};

use assert_cmd::Command as Bin;
use predicates::prelude::*;

// fake credentials, assembled at runtime so no whole key sits in the source
fn aws_key() -> String {
    ["AKIA", "QWERTYUIOPASDFGH"].concat()
}

fn db_password() -> String {
    ["Hk29", "xLq81Zt"].concat()
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Dev")
        .env("GIT_AUTHOR_EMAIL", "dev@corp.acme.com")
        .env("GIT_COMMITTER_NAME", "Dev")
        .env("GIT_COMMITTER_EMAIL", "dev@corp.acme.com")
        .output()
        .unwrap();
    let allowed_failure = args.first() == Some(&"rev-parse");
    assert!(
        allowed_failure || out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap()
}

/// Commit everything via plumbing so fixtures holding fake secrets never pass through hooks
fn commit_all(dir: &Path, message: &str) {
    git(dir, &["add", "-A"]);
    let tree = git(dir, &["write-tree"]);
    let parent = git(dir, &["rev-parse", "--verify", "--quiet", "HEAD"]);
    let mut args = vec!["commit-tree", tree.trim(), "-m", message];
    if !parent.trim().is_empty() {
        args.extend(["-p", parent.trim()]);
    }
    let commit = git(dir, &args);
    git(dir, &["update-ref", "HEAD", commit.trim()]);
}

fn write(dir: &Path, rel: &str, text: &str) {
    let path = dir.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
}

/// A private repo with a leaked key in an old commit and problems in HEAD
fn private_repo(dir: &Path) {
    git(dir, &["init", "--quiet", "--initial-branch=main"]);
    git(dir, &["config", "user.name", "Dev"]);
    git(dir, &["config", "user.email", "dev@corp.acme.com"]);
    git(dir, &["config", "commit.gpgsign", "false"]);

    write(
        dir,
        "Cargo.toml",
        "[package]\nname = \"acme\"\nversion = \"0.1.0\"\nedition = \"2024\"\ndescription = \"Acme service\"\nauthors = [\"Acme Labs\"]\n",
    );
    write(
        dir,
        "src/main.rs",
        &format!("const KEY: &str = \"{}\";\nfn main() {{}}\n", aws_key()),
    );
    commit_all(dir, "initial");

    // the key is removed from HEAD but still lives in the first commit
    write(
        dir,
        "src/main.rs",
        "fn main() {\n    println!(\"https://api.corp.acme.com\");\n}\n",
    );
    write(dir, ".env", &format!("DB_PASSWORD={}\n", db_password()));
    write(
        dir,
        "src/billing.rs",
        "// @proprietary\npub fn charge() {}\n",
    );
    write(
        dir,
        ".can-opener.toml",
        "[license]\nspdx = \"MIT\"\nholder = \"Acme Labs\"\n\n[sanitize]\ninternal_domains = [\"corp.acme.com\"]\n\n[community]\ncontact = \"oss@acme.dev\"\n\n[history]\nauthor_map = { \"@corp.acme.com\" = \"@acme.dev\" }\n",
    );
    commit_all(dir, "add billing");
}

fn can_opener() -> Bin {
    Bin::cargo_bin("can-opener").unwrap()
}

#[test]
fn check_fails_on_a_private_repo() {
    let dir = tempfile::tempdir().unwrap();
    private_repo(dir.path());

    can_opener()
        .args(["check", "--no-color", "-C"])
        .arg(dir.path())
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Readiness score"))
        .stdout(predicate::str::contains("aws-access-key-id"))
        .stdout(predicate::str::contains(aws_key()).not());

    let out = can_opener()
        .args(["check", "--json", "-C"])
        .arg(dir.path())
        .output()
        .unwrap();
    let report: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(report["score"].as_u64().unwrap() < 80);
    assert_eq!(report["passed"], false);
    assert_eq!(report["history_secrets"][0]["rule"], "aws-access-key-id");
}

#[test]
fn dry_run_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    private_repo(dir.path());
    let before = git(dir.path(), &["rev-parse", "HEAD"]);

    can_opener()
        .args(["open", "--dry-run", "--no-color", "-C"])
        .arg(dir.path())
        .assert()
        .success()
        .stdout(predicate::str::contains("+++ b/LICENSE"))
        .stdout(predicate::str::contains("would scrub 1 secret"))
        .stdout(predicate::str::contains("dry run, nothing written"));

    assert_eq!(git(dir.path(), &["rev-parse", "HEAD"]), before);
    assert!(dir.path().join(".env").exists());
    assert!(!dir.path().join("LICENSE").exists());
}

#[test]
fn open_produces_a_clean_copy() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("private");
    let public = dir.path().join("public");
    fs::create_dir(&source).unwrap();
    private_repo(&source);

    can_opener()
        .args(["open", "--yes", "--no-color", "-C"])
        .arg(&source)
        .arg("--output")
        .arg(&public)
        .assert()
        .success();

    // source untouched
    assert!(source.join(".env").exists());

    // tree is clean
    assert!(!public.join(".env").exists());
    assert!(public.join(".env.example").exists());
    assert!(!public.join("src/billing.rs").exists());
    assert!(
        fs::read_to_string(public.join("LICENSE"))
            .unwrap()
            .starts_with("MIT License")
    );
    assert!(public.join("CODE_OF_CONDUCT.md").exists());
    assert!(public.join(".github/workflows/ci.yml").exists());
    let main = fs::read_to_string(public.join("src/main.rs")).unwrap();
    assert!(main.starts_with("// SPDX-FileCopyrightText:"));
    assert!(main.contains("https://api.example.com"));

    // history is clean
    let log = git(&public, &["log", "--all", "-p", "--format=%an <%ae>%n%B"]);
    assert!(!log.contains(&aws_key()), "key survived in history");
    assert!(
        !log.contains(&db_password()),
        "env value survived in history"
    );
    assert!(
        !log.contains("corp.acme.com"),
        "internal domain survived in history"
    );
    assert!(log.contains("dev@acme.dev"));
    let paths = git(&public, &["log", "--all", "--format=", "--name-only"]);
    assert!(!paths.lines().any(|p| p == ".env" || p == "src/billing.rs"));
    assert!(!git(&public, &["remote"]).contains("origin"));

    // the config with internal domains stays local
    assert!(public.join(".can-opener.toml").exists());
    assert!(!git(&public, &["ls-files"]).contains(".can-opener.toml"));

    can_opener()
        .args(["check", "--min-score", "90", "-C"])
        .arg(&public)
        .assert()
        .success();
}

#[test]
fn fresh_history_squashes() {
    let dir = tempfile::tempdir().unwrap();
    let source = dir.path().join("private");
    let public = dir.path().join("public");
    fs::create_dir(&source).unwrap();
    private_repo(&source);
    let config = fs::read_to_string(source.join(".can-opener.toml")).unwrap();
    fs::write(
        source.join(".can-opener.toml"),
        config.replace("[history]\n", "[history]\nfresh = true\n"),
    )
    .unwrap();
    commit_all(&source, "fresh");

    can_opener()
        .args(["open", "--yes", "-C"])
        .arg(&source)
        .arg("--output")
        .arg(&public)
        .assert()
        .success();

    assert_eq!(git(&public, &["rev-list", "--all", "--count"]).trim(), "1");
    let log = git(&public, &["log", "--all", "-p"]);
    assert!(!log.contains(&aws_key()));
}

#[test]
fn history_requires_confirmation_without_a_terminal() {
    let dir = tempfile::tempdir().unwrap();
    private_repo(dir.path());
    can_opener()
        .args(["history", "-C"])
        .arg(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("--yes"));
}

#[test]
fn init_writes_a_valid_config() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "package.json",
        r#"{"name":"web","license":"MIT","author":"Acme"}"#,
    );
    can_opener()
        .args(["init", "--yes", "-C"])
        .arg(dir.path())
        .assert()
        .success();
    let text = fs::read_to_string(dir.path().join(".can-opener.toml")).unwrap();
    assert!(text.contains("spdx = \"MIT\""));
    assert!(text.contains("holder = \"Acme\""));

    can_opener()
        .args(["init", "--yes", "-C"])
        .arg(dir.path())
        .assert()
        .failure()
        .stderr(predicate::str::contains("already exists"));
}

#[test]
fn license_subcommand_switches_license() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"x\"\nlicense = \"MIT\"\nauthors = [\"Acme\"]\n",
    );
    write(dir.path(), "src/lib.rs", "pub fn x() {}\n");
    can_opener()
        .args(["license", "--spdx", "apache-2.0", "-C"])
        .arg(dir.path())
        .assert()
        .success();
    assert!(
        fs::read_to_string(dir.path().join("Cargo.toml"))
            .unwrap()
            .contains("license = \"Apache-2.0\"")
    );
    assert!(
        fs::read_to_string(dir.path().join("src/lib.rs"))
            .unwrap()
            .contains("SPDX-License-Identifier: Apache-2.0")
    );
}
