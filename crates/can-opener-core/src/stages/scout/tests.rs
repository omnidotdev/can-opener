#![allow(clippy::assert_is_empty)]

use std::io::Write as _;
use std::path::Path;

use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use super::alternatives::{self, Entry, PageInfo};
use super::{LicenseInfo, ScoutConfig, detect_license, run};
use crate::license::LicenseKind;
use crate::model::ModelConfig;
use crate::run::{Run, RunOptions, RunState, Stage};
use crate::stages::stacks::StackChoice;
use crate::target::Target;
use crate::{Error, terms::TERMS_VERSION};

fn make_run(root: &Path, target: Target) -> Run {
    Run {
        root: root.to_path_buf(),
        state: RunState {
            id: "20261217-153000-abcd".to_owned(),
            target,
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

fn repo(location: &str) -> Target {
    Target::Repo {
        location: location.to_owned(),
    }
}

/// Config that reaches nothing: lookups fail fast with a warning
fn offline(cache: &Path) -> ScoutConfig {
    ScoutConfig {
        alternatives_url: "http://127.0.0.1:9/dataset.tar.gz".to_owned(),
        github_api: "http://127.0.0.1:9".to_owned(),
        github_token: None,
        cache_dir: cache.to_path_buf(),
        now: time::OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap(),
    }
}

fn write(dir: &Path, name: &str, text: &str) {
    let file = dir.join(name);
    std::fs::create_dir_all(file.parent().unwrap()).unwrap();
    std::fs::write(file, text).unwrap();
}

const MIT_TEXT: &str = "MIT License\n\nCopyright (c) 2026 Acme\n\nPermission is hereby granted, free of charge, to any person obtaining a copy of this software\n";

fn tarball(files: &[(&str, &str)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, text) in files {
        let mut header = tar::Header::new_gnu();
        header.set_size(text.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder
            .append_data(&mut header, name, text.as_bytes())
            .unwrap();
    }
    let tar_bytes = builder.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_bytes).unwrap();
    gz.finish().unwrap()
}

fn dataset() -> Vec<u8> {
    tarball(&[
        ("data-master/README.md", "name: ignored\n"),
        ("data-master/tags/extra.yml", "name: Ignored\n"),
        (
            "data-master/software/widget.yml",
            "name: Widget\ndescription: A self-hosted widget manager.\nwebsite_url: https://widget.example.org\nsource_code_url: https://example.org/widget.git\nlicenses:\n  - MIT\nplatforms:\n  - Rust\ntags:\n  - Widgets\n",
        ),
        (
            "data-master/software/widgetry.yml",
            "name: Widgetry Studio\ndescription: Manage widgets and gadgets.\nlicenses:\n  - AGPL-3.0\ntags:\n  - Productivity\n",
        ),
        (
            "data-master/software/sprocket.yml",
            "name: Sprocket\ndescription: Track sprockets.\nlicenses:\n  - Apache-2.0\ntags:\n  - Inventory\n",
        ),
        ("data-master/software/broken.yml", "name: [unclosed\n"),
    ])
}

async fn dataset_server(body: Vec<u8>, expected_calls: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/dataset.tar.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(body))
        .expect(expected_calls)
        .mount(&server)
        .await;
    server
}

fn config_for(server: &MockServer, cache: &Path) -> ScoutConfig {
    ScoutConfig {
        alternatives_url: format!("{}/dataset.tar.gz", server.uri()),
        github_api: server.uri(),
        ..offline(cache)
    }
}

#[test]
fn mit_license_file_is_open_source() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "LICENSE", MIT_TEXT);

    let info = detect_license(dir.path());

    assert_eq!(
        info,
        LicenseInfo {
            id: Some("MIT".to_owned()),
            source: Some("LICENSE".to_owned()),
            kind: LicenseKind::OpenSource,
        }
    );
}

#[test]
fn cargo_manifest_supplies_apache() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[package]\nname = \"widget\"\nlicense = \"Apache-2.0\"\n",
    );

    let info = detect_license(dir.path());

    assert_eq!(info.id.as_deref(), Some("Apache-2.0"));
    assert_eq!(info.source.as_deref(), Some("Cargo.toml"));
    assert_eq!(info.kind, LicenseKind::OpenSource);
}

#[test]
fn workspace_inherited_cargo_license_is_resolved() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "Cargo.toml",
        "[workspace.package]\nlicense = \"MIT\"\n\n[package]\nname = \"widget\"\nlicense.workspace = true\n",
    );

    assert_eq!(detect_license(dir.path()).id.as_deref(), Some("MIT"));
}

#[test]
fn other_manifests_supply_licenses() {
    let cases = [
        ("package.json", "{\"license\": \"ISC\"}", "ISC"),
        ("package.json", "{\"license\": {\"type\": \"MIT\"}}", "MIT"),
        (
            "pyproject.toml",
            "[project]\nlicense = \"MPL-2.0\"\n",
            "MPL-2.0",
        ),
        (
            "pyproject.toml",
            "[project]\nlicense = {text = \"BSD-3-Clause\"}\n",
            "BSD-3-Clause",
        ),
        (
            "composer.json",
            "{\"license\": [\"MIT\", \"GPL-3.0\"]}",
            "MIT OR GPL-3.0",
        ),
    ];
    for (file, text, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), file, text);

        let info = detect_license(dir.path());

        assert_eq!(info.id.as_deref(), Some(expected), "{file}");
        assert_eq!(info.kind, LicenseKind::OpenSource, "{file}");
    }
}

#[test]
fn license_file_wins_over_manifest() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "LICENSE", MIT_TEXT);
    write(dir.path(), "package.json", "{\"license\": \"ISC\"}");

    assert_eq!(detect_license(dir.path()).id.as_deref(), Some("MIT"));
}

#[test]
fn proprietary_notice_is_not_open_source() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "LICENSE",
        "Copyright 2026 Acme Inc. All rights reserved.\n",
    );

    let info = detect_license(dir.path());

    assert_eq!(
        info,
        LicenseInfo {
            id: None,
            source: None,
            kind: LicenseKind::ProprietaryOrUnknown,
        }
    );
}

#[test]
fn business_source_license_is_source_available() {
    let dir = tempfile::tempdir().unwrap();
    write(
        dir.path(),
        "LICENSE.md",
        "Business Source License 1.1\n\nLicensor: Acme\n",
    );

    let info = detect_license(dir.path());

    assert_eq!(info.id.as_deref(), Some("BUSL-1.1"));
    assert_eq!(info.kind, LicenseKind::SourceAvailable);
}

#[tokio::test]
async fn local_copy_respects_gitignore_and_skips_git() {
    let src = tempfile::tempdir().unwrap();
    write(src.path(), ".git/config", "[core]\n");
    write(src.path(), ".gitignore", "ignored.txt\nbuild/\n");
    write(src.path(), "ignored.txt", "x");
    write(src.path(), "build/out.bin", "x");
    write(src.path(), "keep/a.txt", "a");
    write(src.path(), "LICENSE", MIT_TEXT);
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let run_dir = make_run(runs.path(), repo(src.path().to_str().unwrap()));

    let report = run(&run_dir, &offline(cache.path())).await.unwrap();

    let source = runs.path().join("study/source");
    assert!(source.join("keep/a.txt").is_file());
    assert!(source.join(".gitignore").is_file());
    assert!(!source.join(".git").exists());
    assert!(!source.join("ignored.txt").exists());
    assert!(!source.join("build").exists());
    assert!(report.is_open_source);
    assert_eq!(report.license.source.as_deref(), Some("LICENSE"));
}

#[tokio::test]
async fn existing_source_is_not_fetched_again() {
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    write(runs.path(), "study/source/LICENSE", MIT_TEXT);
    let run_dir = make_run(runs.path(), repo("/definitely/not/a/real/path"));

    let report = run(&run_dir, &offline(cache.path())).await.unwrap();

    assert!(report.is_open_source);
}

fn git_available() -> bool {
    std::process::Command::new("git")
        .arg("--version")
        .output()
        .is_ok_and(|out| out.status.success())
}

fn git(dir: &Path, args: &[&str]) {
    let status = std::process::Command::new("git")
        .args([
            "-c",
            "user.name=Acme",
            "-c",
            "user.email=dev@example.org",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .status()
        .unwrap();
    assert!(status.success(), "git {args:?} failed");
}

#[tokio::test]
async fn clones_a_file_url_repository() {
    if !git_available() {
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let bare = scratch.path().join("widget.git");
    let work = scratch.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    git(&bare, &["init", "--bare", "--quiet"]);
    git(&work, &["init", "--quiet"]);
    write(&work, "LICENSE", MIT_TEXT);
    git(&work, &["add", "."]);
    git(&work, &["commit", "--quiet", "-m", "init"]);
    git(
        &work,
        &[
            "push",
            "--quiet",
            bare.to_str().unwrap(),
            "HEAD:refs/heads/main",
        ],
    );
    git(&bare, &["symbolic-ref", "HEAD", "refs/heads/main"]);
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let run_dir = make_run(runs.path(), repo(&format!("file://{}", bare.display())));

    let report = run(&run_dir, &offline(cache.path())).await.unwrap();

    assert!(runs.path().join("study/source/LICENSE").is_file());
    assert_eq!(report.license.id.as_deref(), Some("MIT"));
}

#[tokio::test]
async fn clone_failure_is_a_stage_error() {
    if !git_available() {
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let missing = format!("file://{}/missing.git", base.path().display());
    let run_dir = make_run(runs.path(), repo(&missing));

    let err = run(&run_dir, &offline(cache.path())).await.unwrap_err();

    assert!(matches!(err, Error::Stage { stage: "scout", .. }), "{err}");
    assert!(!runs.path().join("study/source").exists());
}

#[test]
fn dataset_tarball_keeps_only_software_entries() {
    let entries = alternatives::parse_tarball(&dataset()).unwrap();

    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Sprocket", "Widget", "Widgetry Studio"]);
    let widget = &entries[1];
    assert_eq!(widget.licenses, ["MIT"]);
    assert_eq!(widget.tags, ["Widgets"]);
    assert_eq!(widget.website_url, "https://widget.example.org");
}

#[tokio::test]
async fn alternatives_rank_exact_name_first_and_land_in_report() {
    let server = dataset_server(dataset(), 1).await;
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let parent = tempfile::tempdir().unwrap();
    let named = parent.path().join("widget");
    write(&named, "LICENSE", "Copyright Acme. All rights reserved.\n");
    let run_dir = make_run(runs.path(), repo(named.to_str().unwrap()));

    let report = run(&run_dir, &config_for(&server, cache.path()))
        .await
        .unwrap();

    assert_eq!(report.alternatives[0].name, "Widget");
    assert!((report.alternatives[0].score - 1.0).abs() < f64::EPSILON);
    assert!(report.alternatives.iter().all(|a| a.name != "Sprocket"));
    assert!(!report.is_open_source);
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
    let saved: super::ScoutReport =
        serde_json::from_slice(&std::fs::read(runs.path().join("scout/report.json")).unwrap())
            .unwrap();
    assert_eq!(saved, report);
}

#[tokio::test]
async fn fresh_cache_skips_the_request_and_expired_cache_refetches() {
    let server = dataset_server(dataset(), 2).await;
    let cache = tempfile::tempdir().unwrap();
    let client = reqwest::Client::new();
    let config = config_for(&server, cache.path());

    let (first, _) = alternatives::load(&client, &config).await;
    let day_later = ScoutConfig {
        now: config.now + time::Duration::days(1),
        ..config.clone()
    };
    let (cached, warnings) = alternatives::load(&client, &day_later).await;
    let week_later = ScoutConfig {
        now: config.now + time::Duration::days(8),
        ..config.clone()
    };
    let (refetched, _) = alternatives::load(&client, &week_later).await;

    assert_eq!(first.len(), 3);
    assert_eq!(cached, first);
    assert!(warnings.is_empty());
    assert_eq!(refetched, first);
    // the server's expect(2) is verified on drop: one fetch, one cache hit, one refetch
    assert_eq!(server.received_requests().await.unwrap().len(), 2);
}

#[tokio::test]
async fn network_failure_warns_and_continues_with_no_alternatives() {
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    write(runs.path(), "study/source/LICENSE", MIT_TEXT);
    let run_dir = make_run(runs.path(), repo("/unused"));

    let report = run(&run_dir, &offline(cache.path())).await.unwrap();

    assert!(report.alternatives.is_empty());
    assert!(
        report
            .warnings
            .iter()
            .any(|w| w.contains("alternatives dataset unavailable")),
        "{:?}",
        report.warnings
    );
}

#[tokio::test]
async fn stale_cache_is_used_when_the_network_fails() {
    let server = dataset_server(dataset(), 1).await;
    let cache = tempfile::tempdir().unwrap();
    let client = reqwest::Client::new();
    let config = config_for(&server, cache.path());
    let (entries, _) = alternatives::load(&client, &config).await;
    let expired_offline = ScoutConfig {
        now: config.now + time::Duration::days(30),
        alternatives_url: "http://127.0.0.1:9/x".to_owned(),
        ..config
    };

    let (stale, warnings) = alternatives::load(&client, &expired_offline).await;

    assert_eq!(stale, entries);
    assert!(warnings[0].contains("stale cache"));
}

fn entry(name: &str, description: &str, tags: &[&str]) -> Entry {
    Entry {
        name: name.to_owned(),
        description: description.to_owned(),
        website_url: String::new(),
        source_code_url: String::new(),
        licenses: Vec::new(),
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
    }
}

#[test]
fn exact_normalized_name_beats_partial_overlap() {
    let entries = [
        entry("Widget Pro Suite", "widget pro tools", &["widget"]),
        entry("widget-pro", "Pro widgets", &[]),
        entry("Unrelated", "Something else entirely", &[]),
    ];

    let ranked = alternatives::rank(&entries, "Widget Pro", None);

    assert_eq!(ranked[0].name, "widget-pro");
    assert!((ranked[0].score - 1.0).abs() < f64::EPSILON);
    assert_eq!(ranked[1].name, "Widget Pro Suite");
    assert!(ranked[1].score < 1.0 && ranked[1].score > alternatives::THRESHOLD);
    assert_eq!(ranked.len(), 2);
}

#[test]
fn ranking_is_deterministic_and_capped_at_five() {
    let entries: Vec<Entry> = (0..8)
        .map(|i| entry(&format!("Widget {i}"), "", &[]))
        .collect();

    let first = alternatives::rank(&entries, "widget", None);
    let second = alternatives::rank(&entries, "widget", None);

    assert_eq!(first, second);
    assert_eq!(first.len(), alternatives::MAX_ALTERNATIVES);
    assert_eq!(first[0].name, "Widget 0");
}

#[test]
fn page_context_words_lift_related_entries() {
    let entries = [
        entry(
            "Ledgerly",
            "Open source invoicing and billing",
            &["Billing"],
        ),
        entry("Sprocket", "Track sprockets", &[]),
    ];
    let page = PageInfo {
        title: Some("Acme Billing".to_owned()),
        description: Some("Invoicing and billing for teams".to_owned()),
    };

    let ranked = alternatives::rank(&entries, "acme", Some(&page));

    assert_eq!(ranked.len(), 1);
    assert_eq!(ranked[0].name, "Ledgerly");
}

#[test]
fn page_title_and_description_are_extracted() {
    let html = "<html><head><TITLE>\n Acme &amp; Co \n</TITLE>\
        <meta charset=\"utf-8\">\
        <meta property=\"og:title\" content=\"nope\">\
        <meta content='Billing for \"teams\"' name='description'>\
        </head><body></body></html>";

    let info = alternatives::extract_page_info(html);

    assert_eq!(info.title.as_deref(), Some("Acme & Co"));
    assert_eq!(info.description.as_deref(), Some("Billing for \"teams\""));
}

#[test]
fn robots_rules_are_parsed() {
    assert!(alternatives::robots_disallows_root(
        "User-agent: *\nDisallow: /\n"
    ));
    assert!(alternatives::robots_disallows_root(
        "User-agent: can-opener\nDisallow: /\n"
    ));
    assert!(!alternatives::robots_disallows_root(
        "User-agent: *\nDisallow: /admin\n"
    ));
    assert!(!alternatives::robots_disallows_root(
        "User-agent: otherbot\nDisallow: /\n"
    ));
    assert!(!alternatives::robots_disallows_root(
        "User-agent: *\nDisallow:\n"
    ));
    assert!(!alternatives::robots_disallows_root(
        "User-agent: otherbot\nDisallow: /\n\nUser-agent: *\nAllow: /\n"
    ));
}

#[tokio::test]
async fn web_target_uses_page_hints_with_the_can_opener_agent() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/dataset.tar.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(dataset()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/robots.txt"))
        .respond_with(ResponseTemplate::new(404))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/"))
        .and(header(
            "user-agent",
            concat!("can-opener/", env!("CARGO_PKG_VERSION")),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_string(
            "<title>Gadget Hub</title><meta name=\"description\" content=\"Manage widgets and gadgets\">",
        ))
        .expect(1)
        .mount(&server)
        .await;
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let run_dir = make_run(runs.path(), Target::Web { url: server.uri() });

    let report = run(&run_dir, &config_for(&server, cache.path()))
        .await
        .unwrap();

    assert_eq!(report.license.kind, LicenseKind::ProprietaryOrUnknown);
    assert!(!report.is_open_source);
    assert!(report.forks.is_empty());
    assert!(
        report
            .alternatives
            .iter()
            .any(|a| a.name == "Widgetry Studio")
    );
    assert!(report.warnings.is_empty(), "{:?}", report.warnings);
}

#[tokio::test]
async fn robots_disallow_skips_the_page_fetch() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/dataset.tar.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(dataset()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/robots.txt"))
        .respond_with(ResponseTemplate::new(200).set_body_string("User-agent: *\nDisallow: /\n"))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<title>x</title>"))
        .expect(0)
        .mount(&server)
        .await;
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let run_dir = make_run(runs.path(), Target::Web { url: server.uri() });

    let report = run(&run_dir, &config_for(&server, cache.path()))
        .await
        .unwrap();

    assert!(report.warnings.iter().any(|w| w.contains("robots.txt")));
}

#[test]
fn github_slugs_are_parsed() {
    use super::github_slug;

    let expected = Some(("acme".to_owned(), "widget".to_owned()));
    assert_eq!(github_slug("https://github.com/acme/widget"), expected);
    assert_eq!(github_slug("https://github.com/acme/widget.git"), expected);
    assert_eq!(github_slug("git@github.com:acme/widget.git"), expected);
    assert_eq!(github_slug("https://gitlab.com/acme/widget"), None);
    assert_eq!(github_slug("/local/path"), None);
}

#[tokio::test]
async fn forks_are_listed_by_stars_with_the_token() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widget/forks"))
        .and(header("authorization", "Bearer test-token"))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!([
            {"full_name": "a/widget", "html_url": "https://github.com/a/widget", "stargazers_count": 3},
            {"full_name": "b/widget", "html_url": "https://github.com/b/widget", "stargazers_count": 40},
        ])))
        .expect(1)
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let config = ScoutConfig {
        github_token: Some("test-token".to_owned()),
        ..config_for(&server, cache.path())
    };

    let (forks, warnings) =
        super::fetch_forks(&reqwest::Client::new(), &config, "acme", "widget").await;

    assert!(warnings.is_empty());
    assert_eq!(forks[0].full_name, "b/widget");
    assert_eq!(forks[0].stars, 40);
    assert_eq!(forks[1].stars, 3);
    assert!(!format!("{config:?}").contains("test-token"));
}

#[tokio::test]
async fn fork_failure_is_a_warning() {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/repos/acme/widget/forks"))
        .respond_with(ResponseTemplate::new(403))
        .mount(&server)
        .await;
    let cache = tempfile::tempdir().unwrap();
    let config = config_for(&server, cache.path());

    let (forks, warnings) =
        super::fetch_forks(&reqwest::Client::new(), &config, "acme", "widget").await;

    assert!(forks.is_empty());
    assert!(warnings[0].contains("HTTP 403"));
}

#[test]
fn run_directory_names_are_stable() {
    let runs = tempfile::tempdir().unwrap();
    let run_dir = make_run(runs.path(), repo("/x"));

    assert_eq!(
        run_dir.dir(Stage::Scout).unwrap(),
        runs.path().join("scout")
    );
}
