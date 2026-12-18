use std::io::Cursor;
use std::path::Path;

use image::{ImageBuffer, ImageFormat, Rgb};

use super::{AuditOutcome, run};
use crate::audit::leak;
use crate::audit::report::Report;
use crate::audit::sign_off;
use crate::model::{ModelConfig, Usage};
use crate::run::{Run, RunOptions, RunState, Stage};
use crate::stages::build::{BuildReport, TestsReport};
use crate::stages::filter::LeakCheckReport;
use crate::stages::scout::{Alternative, ScoutReport};
use crate::stages::spec::SECTIONS;
use crate::stages::stacks::{ResolvedStack, StackChoice, profile};
use crate::stages::verify::{Headline, Parity};
use crate::target::Target;
use crate::terms::{Attestation, AttestationKind, REPORT_DISCLAIMER, TERMS_VERSION};
use crate::util::write_json_atomic;
use crate::{Error, license::LicenseKind, stages::scout::LicenseInfo};

fn program(seed: u32) -> String {
    let mut text = String::new();

    for n in 0..40 {
        let line = match (n * 7 + seed) % 6 {
            0 => format!("if (value{n} > {n}) {{ return total{n}; }}\n"),
            1 => format!("for (let i = 0; i < {n}; i++) {{ sum{n} += i * {seed}; }}\n"),
            2 => format!("while (queue{n}.length) {{ queue{n}.pop(); }}\n"),
            3 => format!("const item{n} = items.map((x) => x + {n}).filter(Boolean);\n"),
            4 => format!("function f{n}(a, b) {{ return a + b * {n}; }}\n"),
            _ => format!("try {{ run{n}(); }} catch (e) {{ log(e, {seed}); }}\n"),
        };

        text.push_str(&line);
    }

    text
}

const OTHER: &str = "
class Greeter {
  constructor(label) { this.label = label; }
  greet() { return `hello ${this.label}`; }
}
export default async function main(argv) {
  const parsed = await parse(argv.slice(2));
  switch (parsed.command) {
    case 'run': return start(parsed);
    case 'stop': return halt(parsed);
    default: throw new Error('unknown');
  }
}
";

const GUIDE: &str = "Open the settings page and pick a color scheme that suits your screen then press save to keep it for every later visit to the site";

fn png(shade: impl Fn(u32, u32) -> u8) -> Vec<u8> {
    let buffer = ImageBuffer::from_fn(96, 96, |x, y| {
        let value = shade(x * 256 / 96, y * 256 / 96);

        Rgb([value, value, value])
    });
    let mut out = Cursor::new(Vec::new());

    image::DynamicImage::ImageRgb8(buffer)
        .write_to(&mut out, ImageFormat::Png)
        .unwrap();

    out.into_inner()
}

fn logo(x: u32, y: u32) -> u8 {
    let (dx, dy) = (i64::from(x) - 70, i64::from(y) - 120);

    if dx * dx + dy * dy < 3000 {
        240
    } else if x > 150 && (y / 32).is_multiple_of(2) {
        20
    } else {
        120
    }
}

fn gradient(x: u32, y: u32) -> u8 {
    if x > 170 && y < 90 {
        10
    } else {
        u8::try_from((x + 256 - y) / 2).unwrap_or(255)
    }
}

fn put(root: &Path, relative: &str, content: impl AsRef<[u8]>) {
    let path = root.join(relative);

    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, content).unwrap();
}

struct Fixture {
    _dir: tempfile::TempDir,
    run: Run,
}

impl Fixture {
    fn root(&self) -> &Path {
        &self.run.root
    }

    fn rebuild(&self, relative: &str, content: impl AsRef<[u8]>) {
        put(&self.run.root.join("build"), relative, content);
    }

    fn audit(&mut self) -> crate::Result<AuditOutcome> {
        run(&mut self.run)
    }
}

#[allow(clippy::too_many_lines)]
fn fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_path_buf();

    for sub in ["scout", "filter", "verify", "stack", "transcripts", "build"] {
        std::fs::create_dir_all(root.join(sub)).unwrap();
    }

    for name in SECTIONS {
        put(
            &root,
            &format!("spec/{name}"),
            "Neutral description of behavior.\n",
        );
    }

    // The original
    put(
        &root,
        "study/source/package.json",
        r#"{"name": "widget-lib"}"#,
    );
    put(&root, "study/source/src/engine.js", program(1));
    put(&root, "study/source/docs/guide.md", GUIDE);
    put(
        &root,
        "study/source/docs/legal.md",
        crate::terms::README_DISCLAIMER,
    );
    put(&root, "study/source/assets/logo.png", png(logo));

    // The rebuild
    put(
        &root,
        "build/package.json",
        r#"{"name": "gizmo", "dependencies": {"left-pad": "1"}}"#,
    );
    put(&root, "build/src/main.js", OTHER);
    put(&root, "build/public/icon.png", png(gradient));
    put(
        &root,
        "build/README.md",
        format!(
            "# gizmo\n\nA small tool.\n\n## Disclaimer\n\n{}\n\n## License\n\nApache-2.0\n",
            crate::terms::README_DISCLAIMER
        ),
    );
    put(&root, "build/NOTICE", crate::terms::NOTICE_TEXT);

    // What the earlier stages left
    let scout = ScoutReport {
        license: LicenseInfo {
            id: Some("MIT".to_owned()),
            source: Some("LICENSE".to_owned()),
            kind: LicenseKind::OpenSource,
        },
        is_open_source: true,
        alternatives: vec![Alternative {
            name: "Widget Lite".to_owned(),
            description: "A lighter tool".to_owned(),
            website_url: String::new(),
            source_code_url: String::new(),
            licenses: vec!["MIT".to_owned()],
            score: 0.5,
        }],
        forks: Vec::new(),
        warnings: Vec::new(),
    };

    write_json_atomic(&root.join("scout/report.json"), &scout).unwrap();
    write_json_atomic(
        &root.join("filter/leak-check.json"),
        &LeakCheckReport {
            findings: Vec::new(),
            flags: Vec::new(),
            rounds: 1,
            needs_review: false,
            coverage: leak::Coverage::default(),
            partial_corpus_allowed: false,
            notes: Vec::new(),
        },
    )
    .unwrap();
    write_json_atomic(
        &root.join("build-report.json"),
        &BuildReport {
            tests: TestsReport {
                command: "bun test".to_owned(),
                passed: true,
                exit_code: 0,
                timed_out: false,
            },
            missing_feature_tests: Vec::new(),
            features: 3,
            files: 4,
            unsafe_entries: 0,
            unsafe_scan: None,
            toggles: Vec::new(),
            stack_summary: "TypeScript".to_owned(),
            leak_rounds: 0,
            post_files: Vec::new(),
            usage: Usage {
                input_tokens: 100,
                output_tokens: 50,
                ..Usage::default()
            },
            flagged_commands: Vec::new(),
            warnings: Vec::new(),
        },
    )
    .unwrap();
    write_json_atomic(
        &root.join("verify/parity.json"),
        &Parity {
            headline: Headline {
                matched: 5,
                total: 6,
                compared_match: 3,
                spec_only_pass: 2,
                unchecked: 2,
                text: "5 of 6 behaviors match".to_owned(),
            },
            fix_rounds: 1,
            notes: Vec::new(),
            scenarios: Vec::new(),
        },
    )
    .unwrap();

    let p = profile("typescript").unwrap();

    write_json_atomic(
        &root.join("stack/resolved.json"),
        &ResolvedStack {
            summary: "TypeScript".to_owned(),
            image: p.image.to_owned(),
            test_cmd: p.test_cmd.to_owned(),
            registries: p.registries.iter().map(|r| (*r).to_owned()).collect(),
            languages: Vec::new(),
            guidance: "Use it.".to_owned(),
            notes: Vec::new(),
        },
    )
    .unwrap();

    put(
        &root,
        "transcripts/build.jsonl",
        concat!(
            "{\"turn\":1,\"provider\":\"anthropic\",\"model\":\"model-a\",\"system_sha256\":\"aa\",\"tools_sha256\":\"bb\",\"messages_sha256\":\"cc\",\"usage\":{\"input_tokens\":10,\"output_tokens\":5,\"cache_read_input_tokens\":0,\"cache_creation_input_tokens\":0}}\n",
            "{\"turn\":2,\"provider\":\"anthropic\",\"model\":\"model-a\",\"system_sha256\":\"aa\",\"tools_sha256\":\"bb\",\"messages_sha256\":\"dd\",\"usage\":{\"input_tokens\":20,\"output_tokens\":7,\"cache_read_input_tokens\":3,\"cache_creation_input_tokens\":1}}\n"
        ),
    );
    put(&root, "transcripts/build.full.jsonl", "{\"secret\":true}\n");

    let state = RunState {
        id: "20261217-153000-ab12".to_owned(),
        target: Target::Repo {
            location: "https://github.com/acme/widget".to_owned(),
        },
        options: RunOptions {
            new_name: "gizmo".to_owned(),
            license: "Apache-2.0".to_owned(),
            stack: StackChoice::Profile {
                id: "typescript".to_owned(),
            },
            toggles: Vec::new(),
            sample_export: None,
            model: ModelConfig::default(),
            extra_forbidden_names: Vec::new(),
            canaries: vec!["ZXQ-CANARY-7731".to_owned()],
            allowed_names: Vec::new(),
            allow_partial_leak_corpus: false,
            max_build_tokens: None,
            max_original_requests: None,
        },
        completed: vec![
            Stage::Scout,
            Stage::Study,
            Stage::Filter,
            Stage::Build,
            Stage::Verify,
        ],
        terms_version: TERMS_VERSION.to_owned(),
        terms_accepted_at: "2026-12-01T00:00:00Z".to_owned(),
        attestations: vec![Attestation::confirm(AttestationKind::Standard)],
        created_at: "2026-12-17T15:30:00Z".to_owned(),
        sign_off: None,
    };

    write_json_atomic(&root.join("state.json"), &state).unwrap();

    Fixture {
        _dir: dir,
        run: Run { root, state },
    }
}

fn failed(result: crate::Result<AuditOutcome>) -> (std::path::PathBuf, Vec<String>) {
    match result {
        Err(Error::AuditFailed { report, failures }) => (report, failures),
        other => panic!("expected an audit failure, got {other:?}"),
    }
}

#[test]
fn a_clean_rebuild_passes_and_gets_a_provenance_file() {
    let mut fx = fixture();
    let outcome = fx.audit().unwrap();

    assert!(fx.run.state.completed.contains(&Stage::Audit));
    assert!(
        outcome.report.failures.is_empty(),
        "{:?}",
        outcome.report.failures
    );
    assert!(fx.root().join("audit/report.json").is_file());

    let markdown = std::fs::read_to_string(&outcome.report_path).unwrap();
    let provenance = std::fs::read_to_string(fx.root().join("build/PROVENANCE.md")).unwrap();

    assert_eq!(markdown, provenance);
}

#[test]
fn the_report_has_every_section_and_the_disclaimer_verbatim() {
    let mut fx = fixture();
    let outcome = fx.audit().unwrap();
    let markdown = std::fs::read_to_string(&outcome.report_path).unwrap();

    assert!(markdown.contains(REPORT_DISCLAIMER));

    for part in [
        "## Target",
        "## Terms and attestations",
        "## What crossed the wall",
        "## Models and providers",
        "## Checks",
        "## Behavior",
        "## Options",
        "## Prompt hashes",
        "## Artifacts",
        "Not signed.",
        "5 of 6 behaviors match",
        "Not checked: 2",
        "Terms version: 2026-12-draft, accepted 2026-12-01T00:00:00Z",
        "Attestation Standard",
        "Output license: Apache-2.0",
        "provider anthropic, model model-a, 2 turns, 30 input and 12 output tokens",
        "Filter leak check: passed",
        "Importer check: Skipped",
        "Report sha256: `",
        "`spec/00-overview.md`",
    ] {
        assert!(markdown.contains(part), "missing `{part}` in\n{markdown}");
    }

    let wall = outcome.report.wall.len();

    assert_eq!(wall, SECTIONS.len());
    assert!(
        outcome
            .report
            .artifacts
            .iter()
            .any(|a| a.path == "transcripts/build.jsonl")
    );
    assert!(
        !outcome
            .report
            .artifacts
            .iter()
            .any(|a| a.path.contains("full"))
    );
}

#[test]
fn the_markdown_carries_no_forbidden_names() {
    let mut fx = fixture();
    let outcome = fx.audit().unwrap();
    let markdown = std::fs::read_to_string(&outcome.report_path).unwrap();
    let names = leak::forbidden_names(&fx.run).unwrap();
    let hits = leak::check_texts(&[("REPORT.md".to_owned(), markdown.clone())], &names, &[]);

    assert!(hits.is_empty(), "{hits:?}\n{markdown}");
    assert!(markdown.contains("[name]"));
    assert!(!markdown.to_lowercase().contains("widget"));
    // The JSON keeps the real target for the person who signs
    let json = std::fs::read_to_string(fx.root().join("audit/report.json")).unwrap();

    assert!(json.contains("https://github.com/acme/widget"));
}

#[test]
fn the_hash_and_the_markdown_are_stable_across_runs() {
    let mut fx = fixture();
    let first = fx.audit().unwrap();
    let second = fx.audit().unwrap();

    assert_eq!(first.report.report_sha256, second.report.report_sha256);
    assert_eq!(first.report.report_sha256.len(), 64);
    assert_eq!(
        std::fs::read(&first.report_path).unwrap(),
        std::fs::read(&second.report_path).unwrap()
    );
}

#[test]
fn changing_the_rebuild_changes_the_hash() {
    let mut fx = fixture();
    let first = fx.audit().unwrap().report.report_sha256;

    fx.rebuild("src/extra.js", "export const answer = 42;\n");

    assert_ne!(first, fx.audit().unwrap().report.report_sha256);
}

#[test]
fn sign_off_marks_the_run_complete_and_keeps_the_hash() {
    let mut fx = fixture();
    let unsigned = fx.audit().unwrap().report;

    assert!(!fx.run.is_complete());

    let signed = sign_off(&mut fx.run, "  Pat Example ").unwrap();

    assert!(fx.run.is_complete());
    assert_eq!(signed.report_sha256, unsigned.report_sha256);
    assert_eq!(fx.run.state.sign_off.as_ref().unwrap().name, "Pat Example");
    assert_eq!(
        fx.run.state.sign_off.as_ref().unwrap().report_sha256,
        unsigned.report_sha256
    );

    let markdown = std::fs::read_to_string(fx.root().join("audit/REPORT.md")).unwrap();

    assert!(markdown.contains("Signed off by Pat Example at "));
    assert!(!markdown.contains("Not signed."));
    assert_eq!(
        markdown,
        std::fs::read_to_string(fx.root().join("build/PROVENANCE.md")).unwrap()
    );

    let reread: Report =
        serde_json::from_slice(&std::fs::read(fx.root().join("audit/report.json")).unwrap())
            .unwrap();

    assert!(reread.sign_off.is_some());
    assert_eq!(reread.compute_sha256(), reread.report_sha256);

    // The state on disk agrees
    let reopened: RunState =
        serde_json::from_slice(&std::fs::read(fx.root().join("state.json")).unwrap()).unwrap();

    assert!(reopened.sign_off.is_some());
}

#[test]
fn sign_off_needs_a_name_and_a_passing_audit() {
    let mut fx = fixture();

    assert!(matches!(
        sign_off(&mut fx.run, "Pat"),
        Err(Error::Stage { .. })
    ));

    fx.audit().unwrap();

    assert!(matches!(
        sign_off(&mut fx.run, "   "),
        Err(Error::Stage { .. })
    ));
    assert!(matches!(
        sign_off(&mut fx.run, "Pat\nExample"),
        Err(Error::Stage { .. })
    ));
    assert!(!fx.run.is_complete());
}

#[test]
fn a_rerun_clears_the_sign_off() {
    let mut fx = fixture();

    fx.audit().unwrap();
    sign_off(&mut fx.run, "Pat Example").unwrap();
    fx.audit().unwrap();

    assert!(fx.run.state.sign_off.is_none());
    assert!(!fx.run.is_complete());
}

#[test]
fn a_tampered_report_cannot_be_signed() {
    let mut fx = fixture();

    fx.audit().unwrap();

    let path = fx.root().join("audit/report.json");
    let mut report: Report = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();

    report.build_tree_sha256 = "0".repeat(64);
    write_json_atomic(&path, &report).unwrap();

    assert!(matches!(
        sign_off(&mut fx.run, "Pat"),
        Err(Error::Stage { .. })
    ));
}

#[test]
fn a_code_clone_blocks_the_run_and_keeps_the_report() {
    let mut fx = fixture();

    fx.rebuild("src/copy.js", program(1));

    let (report, failures) = failed(fx.audit());
    let markdown = std::fs::read_to_string(&report).unwrap();

    assert!(
        failures.iter().any(|f| f.starts_with("code clones")),
        "{failures:?}"
    );
    assert!(markdown.contains("## Failures"));
    assert!(markdown.contains("Audit result: **Failed**"));
    assert!(markdown.contains("`src/copy.js`"));
    assert!(!fx.run.state.completed.contains(&Stage::Audit));
    assert!(!fx.root().join("build/PROVENANCE.md").exists());
    assert!(!fx.run.is_complete());
}

#[test]
fn shared_text_blocks_the_run_with_a_short_excerpt() {
    let mut fx = fixture();

    fx.rebuild("docs/help.md", format!("# Help\n\n{GUIDE}\n"));

    let (report, failures) = failed(fx.audit());
    let markdown = std::fs::read_to_string(report).unwrap();

    assert!(
        failures.iter().any(|f| f.starts_with("shared text")),
        "{failures:?}"
    );
    assert!(markdown.contains("`docs/help.md`"));
    assert!(markdown.contains("starting \"Open the settings page and pick"));
    assert!(
        !markdown.contains("suits your screen"),
        "excerpt too long\n{markdown}"
    );
}

#[test]
fn string_literals_in_code_count_as_text() {
    let mut fx = fixture();

    fx.rebuild(
        "src/messages.js",
        format!("export const help = \"{GUIDE}\";\n"),
    );

    let (_, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.starts_with("shared text")),
        "{failures:?}"
    );
}

#[test]
fn canonical_legal_text_is_not_compared() {
    // The original's docs hold the same disclaimer the rebuild's README carries (fixture), and
    // the rebuild's NOTICE is the canonical notice: neither fails
    let mut fx = fixture();

    fx.rebuild("CONTRIBUTING.md", "Open the settings page and pick a color scheme that suits your screen then press save to keep it for every later visit to the site\n");

    assert!(fx.audit().is_ok());
}

#[test]
fn a_matching_image_blocks_the_run() {
    let mut fx = fixture();

    fx.rebuild("public/brand.png", png(logo));

    let (report, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.starts_with("assets")),
        "{failures:?}"
    );
    assert!(
        std::fs::read_to_string(report)
            .unwrap()
            .contains("`public/brand.png` matches an original image")
    );
}

#[test]
fn a_forbidden_name_or_marker_blocks_the_run_and_is_redacted() {
    let mut fx = fixture();

    fx.rebuild(
        "src/about.js",
        "// ported from Widget Lib, thanks\nexport const x = 1;\n",
    );
    fx.rebuild("src/mark.js", "export const t = 'ZXQ-CANARY-7731';\n");

    let (report, failures) = failed(fx.audit());
    let markdown = std::fs::read_to_string(report).unwrap();

    assert!(
        failures.iter().any(|f| f.starts_with("names")),
        "{failures:?}"
    );
    assert!(markdown.contains("`src/about.js`"));
    assert!(markdown.contains("[name]"));
    assert!(markdown.contains("[marker]"));
    assert!(!markdown.to_lowercase().contains("widget"));
    assert!(!markdown.contains("ZXQ-CANARY"));
}

#[test]
fn depending_on_the_original_package_blocks_the_run() {
    let mut fx = fixture();

    fx.rebuild(
        "package.json",
        r#"{"name": "gizmo", "dependencies": {"widget-lib": "^1"}}"#,
    );

    let (report, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.starts_with("dependencies")),
        "{failures:?}"
    );
    assert!(
        std::fs::read_to_string(report)
            .unwrap()
            .contains("depends on [name]")
    );
}

#[test]
fn dependency_folders_in_the_rebuild_are_not_read() {
    let mut fx = fixture();

    fx.rebuild("node_modules/dep/index.js", program(1));
    fx.rebuild(
        "node_modules/dep/package.json",
        r#"{"dependencies": {"widget-lib": "1"}}"#,
    );

    assert!(fx.audit().is_ok());
}

#[cfg(unix)]
#[test]
fn a_symlink_in_the_build_folder_stops_the_audit_before_any_read() {
    let mut fx = fixture();
    let outside = tempfile::tempdir().unwrap();

    std::fs::write(outside.path().join("secret.txt"), "secret").unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("secret.txt"),
        fx.root().join("build/link.txt"),
    )
    .unwrap();

    assert!(matches!(fx.audit(), Err(Error::Sandbox(_))));
    assert!(!fx.run.state.completed.contains(&Stage::Audit));
    assert!(!fx.root().join("audit/REPORT.md").exists());
}

#[test]
fn verify_must_be_done() {
    let mut fx = fixture();

    fx.run.unmark_done(Stage::Verify).unwrap();

    assert!(matches!(
        fx.audit(),
        Err(Error::Stage { stage: "audit", .. })
    ));
}

#[test]
fn readme_legal_sections_are_stripped_and_markup_text_is_extracted() {
    let readme = "# t\n\nIntro words here.\n\n## Disclaimer\n\nlegal text\n\n### Sub\n\nmore legal\n\n## Usage\n\nRun it now.\n\n## License\n\nApache\n";
    let stripped = super::strip_legal_sections(readme);

    assert!(stripped.contains("Intro words here."));
    assert!(stripped.contains("Run it now."));
    assert!(!stripped.contains("legal"));
    assert!(!stripped.contains("Apache"));

    let page = super::text_of(
        "a.html",
        "<p>Welcome back to the app</p><img alt=\"A fine logo\"><b>x</b>",
    )
    .unwrap();

    assert!(page.contains("Welcome back to the app"));
    assert!(page.contains("A fine logo"));
    assert!(!page.contains("<p>"));
    assert!(super::text_of("data.json", "{}").is_none());
}
