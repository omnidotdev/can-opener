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
            attestations: Vec::new(),
            created_at: "2026-12-17T15:30:00Z".to_owned(),
            sign_off: None,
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
        allow_file_protocol: false,
        max_source_bytes: 1024 * 1024,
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
        eprintln!("skipping: git is not installed");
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

    let config = ScoutConfig {
        allow_file_protocol: true,
        ..offline(cache.path())
    };

    let report = run(&run_dir, &config).await.unwrap();

    assert!(runs.path().join("study/source/LICENSE").is_file());
    assert_eq!(report.license.id.as_deref(), Some("MIT"));
}

#[tokio::test]
async fn clone_failure_is_a_stage_error() {
    if !git_available() {
        eprintln!("skipping: git is not installed");
        return;
    }
    let base = tempfile::tempdir().unwrap();
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let missing = format!("file://{}/missing.git", base.path().display());
    let run_dir = make_run(runs.path(), repo(&missing));
    let config = ScoutConfig {
        allow_file_protocol: true,
        ..offline(cache.path())
    };

    let err = run(&run_dir, &config).await.unwrap_err();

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
    assert_eq!(warnings.len(), 0);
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

    assert_eq!(report.alternatives.len(), 0);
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
fn robots_disallow_all_and_path_rules() {
    assert!(!alternatives::robots_allows(
        "User-agent: *\nDisallow: /\n",
        "/"
    ));
    assert!(!alternatives::robots_allows(
        "User-agent: *\nDisallow: /admin\n",
        "/admin/x"
    ));
    assert!(alternatives::robots_allows(
        "User-agent: *\nDisallow: /admin\n",
        "/pricing"
    ));
    assert!(alternatives::robots_allows(
        "User-agent: *\nDisallow:\n",
        "/"
    ));
    assert!(alternatives::robots_allows("", "/"));
}

#[test]
fn robots_longest_match_and_allow_override() {
    let robots = "User-agent: *\nDisallow: /\nAllow: /public\n";

    assert!(alternatives::robots_allows(robots, "/public/page"));
    assert!(!alternatives::robots_allows(robots, "/private"));
    // equal length: Allow wins
    assert!(alternatives::robots_allows(
        "User-agent: *\nDisallow: /a\nAllow: /a\n",
        "/a"
    ));
    // longer Disallow beats shorter Allow
    assert!(!alternatives::robots_allows(
        "User-agent: *\nAllow: /a\nDisallow: /a/b\n",
        "/a/b/c"
    ));
}

#[test]
fn robots_wildcards_and_end_anchor() {
    let robots = "User-agent: *\nDisallow: /*.json$\nDisallow: /tmp*/cache\n";

    assert!(!alternatives::robots_allows(robots, "/data/x.json"));
    assert!(alternatives::robots_allows(robots, "/data/x.json.html"));
    assert!(!alternatives::robots_allows(robots, "/tmp42/cache"));
    assert!(alternatives::robots_allows(robots, "/other"));
}

#[test]
fn robots_specific_group_overrides_star() {
    let robots = "User-agent: *\nDisallow: /\n\nUser-agent: can-opener\nDisallow: /secret\n";

    assert!(alternatives::robots_allows(robots, "/"));
    assert!(!alternatives::robots_allows(robots, "/secret/a"));
    let other = "User-agent: otherbot\nDisallow: /\n\nUser-agent: *\nAllow: /\n";
    assert!(alternatives::robots_allows(other, "/"));
}

#[test]
fn robots_bom_and_comments_are_tolerated() {
    let robots = "\u{feff}User-agent: * # everyone\nDisallow: / # all\n";

    assert!(!alternatives::robots_allows(robots, "/"));
}

async fn robots_server(status: u16, body: &str, page_calls: u64) -> MockServer {
    let server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/dataset.tar.gz"))
        .respond_with(ResponseTemplate::new(200).set_body_bytes(dataset()))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/robots.txt"))
        .respond_with(ResponseTemplate::new(status).set_body_string(body))
        .mount(&server)
        .await;
    Mock::given(method("GET"))
        .and(path("/app/home"))
        .respond_with(ResponseTemplate::new(200).set_body_string("<title>x</title>"))
        .expect(page_calls)
        .mount(&server)
        .await;
    server
}

async fn run_web(server: &MockServer) -> super::ScoutReport {
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let target = Target::Web {
        url: format!("{}/app/home", server.uri()),
    };
    let run_dir = make_run(runs.path(), target);
    run(&run_dir, &config_for(server, cache.path()))
        .await
        .unwrap()
}

#[tokio::test]
async fn robots_rule_is_checked_against_the_actual_page_path() {
    let server = robots_server(200, "User-agent: *\nDisallow: /app\n", 0).await;

    let report = run_web(&server).await;

    assert!(report.warnings.iter().any(|w| w.contains("robots.txt")));
}

#[tokio::test]
async fn robots_allow_override_permits_the_page() {
    let server = robots_server(200, "User-agent: *\nDisallow: /app\nAllow: /app/home\n", 1).await;

    let report = run_web(&server).await;

    assert_eq!(report.warnings.len(), 0);
}

#[tokio::test]
async fn robots_server_error_blocks_the_page_fetch() {
    let server = robots_server(503, "", 0).await;

    let report = run_web(&server).await;

    assert!(report.warnings.iter().any(|w| w.contains("robots.txt")));
}

#[tokio::test]
async fn robots_client_error_allows_the_page_fetch() {
    let server = robots_server(404, "", 1).await;

    let report = run_web(&server).await;

    assert_eq!(report.warnings.len(), 0);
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
    assert_eq!(report.forks.len(), 0);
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

    assert_eq!(warnings.len(), 0);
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

    assert_eq!(forks.len(), 0);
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

/// Tar bytes with raw entry names and types, bypassing the builder's path checks
fn raw_tarball(entries: &[(&str, tar::EntryType, &[u8], Option<&str>)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, kind, data, link) in entries {
        let mut header = tar::Header::new_gnu();
        header.as_gnu_mut().unwrap().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_entry_type(*kind);
        header.set_size(data.len() as u64);
        header.set_mode(0o644);
        if let Some(target) = link {
            header.set_link_name(target).unwrap();
        }
        header.set_cksum();
        builder.append(&header, *data).unwrap();
    }
    let tar_bytes = builder.into_inner().unwrap();
    let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
    gz.write_all(&tar_bytes).unwrap();
    gz.finish().unwrap()
}

#[test]
fn hostile_tarball_entries_are_ignored() {
    let huge = format!("name: Huge\ndescription: {}\n", "x".repeat(2 * 1024 * 1024));
    let bytes = raw_tarball(&[
        (
            "data/software/ok.yml",
            tar::EntryType::Regular,
            b"name: Fine\n",
            None,
        ),
        (
            "data/../software/up.yml",
            tar::EntryType::Regular,
            b"name: Up\n",
            None,
        ),
        (
            "/data/software/abs.yml",
            tar::EntryType::Regular,
            b"name: Abs\n",
            None,
        ),
        (
            "data/software/link.yml",
            tar::EntryType::Symlink,
            b"",
            Some("/etc/passwd"),
        ),
        (
            "data/software/huge.yml",
            tar::EntryType::Regular,
            huge.as_bytes(),
            None,
        ),
    ]);

    let entries = alternatives::parse_tarball(&bytes).unwrap();

    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, ["Fine"]);
}

#[test]
fn tarball_with_too_many_entries_is_rejected() {
    let files: Vec<(String, &str)> = (0..20_001)
        .map(|i| (format!("d/other/{i}.txt"), ""))
        .collect();
    let borrowed: Vec<(&str, &str)> = files.iter().map(|(n, t)| (n.as_str(), *t)).collect();

    let err = alternatives::parse_tarball(&tarball(&borrowed)).unwrap_err();

    assert!(err.contains("too many"), "{err}");
}

#[tokio::test]
async fn empty_dataset_is_an_error_and_never_cached() {
    let server = dataset_server(tarball(&[("d/README.md", "x")]), 1).await;
    let cache = tempfile::tempdir().unwrap();
    let config = config_for(&server, cache.path());

    let (entries, warnings) = alternatives::load(&reqwest::Client::new(), &config).await;

    assert_eq!(entries.len(), 0);
    assert!(warnings[0].contains("no entries"), "{warnings:?}");
    assert!(!cache.path().join("alternatives.json").exists());
}

#[test]
fn git_stderr_credentials_are_redacted() {
    let text = "fatal: unable to access 'https://user:secret@example.org/acme/widget.git/': nope\nfatal: git@example.org:acme/widget.git unreachable";

    let redacted = super::redact_credentials(text);

    assert!(!redacted.contains("secret"), "{redacted}");
    assert!(!redacted.contains("user:"), "{redacted}");
    assert!(redacted.contains("https://example.org/acme/widget.git"));
    assert!(!redacted.contains("git@"), "{redacted}");
}

#[tokio::test]
async fn oversize_clone_is_rejected() {
    if !git_available() {
        eprintln!("skipping: git is not installed");
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let bare = scratch.path().join("big.git");
    let work = scratch.path().join("work");
    std::fs::create_dir_all(&bare).unwrap();
    std::fs::create_dir_all(&work).unwrap();
    git(&bare, &["init", "--bare", "--quiet"]);
    git(&work, &["init", "--quiet"]);
    write(&work, "data.txt", &"x".repeat(4096));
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
    let config = ScoutConfig {
        allow_file_protocol: true,
        max_source_bytes: 100,
        ..offline(cache.path())
    };

    let err = run(&run_dir, &config).await.unwrap_err();

    assert!(err.to_string().contains("limit"), "{err}");
    assert!(!runs.path().join("study/source").exists());
}

#[tokio::test]
async fn file_protocol_is_refused_by_default() {
    if !git_available() {
        eprintln!("skipping: git is not installed");
        return;
    }
    let scratch = tempfile::tempdir().unwrap();
    let bare = scratch.path().join("w.git");
    std::fs::create_dir_all(&bare).unwrap();
    git(&bare, &["init", "--bare", "--quiet"]);
    let runs = tempfile::tempdir().unwrap();
    let cache = tempfile::tempdir().unwrap();
    let run_dir = make_run(runs.path(), repo(&format!("file://{}", bare.display())));

    let err = run(&run_dir, &offline(cache.path())).await.unwrap_err();

    assert!(matches!(err, Error::Stage { stage: "scout", .. }), "{err}");
}

#[tokio::test]
async fn local_copy_inside_the_target_skips_run_folders_and_caps_size() {
    let target = tempfile::tempdir().unwrap();
    write(target.path(), "src/main.txt", "hello");
    write(target.path(), ".can-opener/runs/old/state.json", "{}");
    let out = target.path().join(".can-opener/runs/new");
    let cache = tempfile::tempdir().unwrap();
    let run_dir = make_run(&out, repo(target.path().to_str().unwrap()));

    run(&run_dir, &offline(cache.path())).await.unwrap();

    let source = out.join("study/source");
    assert!(source.join("src/main.txt").is_file());
    assert!(!source.join(".can-opener").exists());

    let runs = tempfile::tempdir().unwrap();
    let capped = ScoutConfig {
        max_source_bytes: 3,
        ..offline(cache.path())
    };
    let err = run(
        &make_run(runs.path(), repo(target.path().to_str().unwrap())),
        &capped,
    )
    .await
    .unwrap_err();
    assert!(err.to_string().contains("limit"), "{err}");
}

#[test]
fn invalid_github_owner_or_repo_is_rejected() {
    use super::github_slug;

    assert_eq!(github_slug("https://github.com/ac%20me/widget"), None);
    assert_eq!(github_slug("git@github.com:acme/wid?x=1"), None);
    assert_eq!(github_slug("https://github.com/../widget"), None);
    assert!(github_slug("https://github.com/a.b-c_d/w.id-get_1").is_some());
}

#[test]
fn plain_license_file_is_preferred_among_several() {
    let dir = tempfile::tempdir().unwrap();
    write(dir.path(), "COPYING.extra", "Business Source License 1.1\n");
    write(
        dir.path(),
        "LICENSE-APACHE",
        "Apache License\nVersion 2.0, January 2004\n",
    );
    write(dir.path(), "LICENSE", MIT_TEXT);
    write(dir.path(), "LICENSE-NOTES", "no license words here\n");

    assert_eq!(detect_license(dir.path()).id.as_deref(), Some("MIT"));

    std::fs::remove_file(dir.path().join("LICENSE")).unwrap();
    assert_eq!(detect_license(dir.path()).id.as_deref(), Some("Apache-2.0"));
}
