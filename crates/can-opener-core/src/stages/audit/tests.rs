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
            "# gizmo\n\nA small tool.\n\n## Disclaimer\n\n{}\n\n## License\n\nLicensed under Apache-2.0. See [LICENSE](LICENSE).\n",
            crate::terms::README_DISCLAIMER
        ),
    );
    put(
        &root,
        "build/NOTICE",
        "gizmo\n\nIndependent reimplementation. Not affiliated with, endorsed by, or derived from the source code of any other product. Provided as is, without warranty of any kind.\n\nLicensed under Apache-2.0.\n\nBuilt with Can-Opener (https://can-opener.omni.dev)\n",
    );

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
        attestations: vec![
            Attestation::confirm(AttestationKind::Standard),
            Attestation::confirm(AttestationKind::OpenSourceTarget),
        ],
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

fn expected(fx: &Fixture) -> crate::stages::build::post::Expected {
    crate::stages::build::post::expected(&fx.run).unwrap()
}

fn text_failure(failures: &[String]) -> bool {
    failures.iter().any(|f| f.starts_with("shared text"))
}

#[test]
fn unchanged_canonical_files_are_not_compared() {
    // The original holds the same license and community text, and the rebuild carries the
    // canonical files unchanged: none of it fails
    let mut fx = fixture();
    let canon = expected(&fx);

    put(fx.root(), "study/source/docs/terms.md", &canon.license);

    for (name, content) in &canon.community {
        put(fx.root(), &format!("study/source/docs/{name}"), content);
        fx.rebuild(name, content);
    }

    fx.rebuild("LICENSE", &canon.license);
    fx.rebuild("NOTICE", &canon.notice);

    // Whitespace aside, the license text is still the canonical one
    fx.rebuild("LICENSE.md", canon.license.replace('\n', "\r\n"));

    assert!(fx.audit().is_ok());
}

#[test]
fn an_edited_community_file_is_compared() {
    let mut fx = fixture();

    fx.rebuild("CONTRIBUTING.md", format!("# Contributing\n\n{GUIDE}\n"));

    assert!(text_failure(&failed(fx.audit()).1));
}

#[test]
fn an_edited_license_file_is_compared() {
    let mut fx = fixture();
    let canon = expected(&fx);

    put(fx.root(), "study/source/docs/terms.md", &canon.license);
    fx.rebuild("LICENSE", &canon.license);

    assert!(fx.audit().is_ok());

    fx.rebuild("LICENSE", format!("{}\n\nExtra terms.\n", canon.license));

    assert!(text_failure(&failed(fx.audit()).1));
}

#[test]
fn text_hidden_in_the_readme_license_section_is_compared() {
    let mut fx = fixture();

    fx.rebuild(
        "README.md",
        format!("# gizmo\n\nA small tool.\n\n## License\n\n{GUIDE}\n"),
    );

    assert!(text_failure(&failed(fx.audit()).1));

    // The canonical sections are still exempt
    let canon = expected(&fx);

    fx.rebuild(
        "README.md",
        format!(
            "# gizmo\n\nA small tool.\n\n## License\n\n{}\n\n## Disclaimer\n\n{}\n",
            canon.readme_license, canon.readme_disclaimer
        ),
    );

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
fn dependency_style_folders_in_the_rebuild_are_read() {
    for folder in ["vendor", "dist", "build", "third_party"] {
        let mut fx = fixture();

        fx.rebuild(&format!("{folder}/copy.js"), program(1));

        let (_, failures) = failed(fx.audit());

        assert!(
            failures.iter().any(|f| f.starts_with("code clones")),
            "{folder}: {failures:?}"
        );
    }

    let mut fx = fixture();

    fx.rebuild(
        "vendor/dep/package.json",
        r#"{"dependencies": {"widget-lib": "1"}}"#,
    );

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.starts_with("dependencies"))
    );
}

#[test]
fn minified_and_nul_hidden_copies_in_the_rebuild_fail() {
    let mut fx = fixture();

    fx.rebuild("public/app.min.js", program(1));

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.starts_with("code clones"))
    );

    let mut fx = fixture();
    let mut bytes = program(1).into_bytes();

    bytes.insert(bytes.len() / 2, 0);
    fx.rebuild("src/hidden.js", bytes);

    let (report, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.contains("binary content")),
        "{failures:?}"
    );
    assert!(
        std::fs::read_to_string(report)
            .unwrap()
            .contains("src/hidden.js")
    );
}

#[test]
fn installed_dependencies_in_the_rebuild_fail_with_a_hint() {
    let mut fx = fixture();

    fx.rebuild("node_modules/dep/index.js", "module.exports = 1;\n");
    fx.rebuild("pkg/__pycache__/m.pyc", [1_u8, 2]);

    let (_, failures) = failed(fx.audit());

    assert!(
        failures
            .iter()
            .any(|f| f.contains("remove installed dependencies")),
        "{failures:?}"
    );

    let json = std::fs::read_to_string(fx.root().join("audit/report.json")).unwrap();

    assert!(json.contains("node_modules"));
    assert!(json.contains("__pycache__"));
}

#[test]
fn a_rebuild_image_that_cannot_be_decoded_fails_and_is_listed() {
    let mut fx = fixture();

    fx.rebuild("public/broken.png", b"not a png");

    let (report, failures) = failed(fx.audit());

    assert!(
        failures
            .iter()
            .any(|f| f.contains("images that could not be decoded")),
        "{failures:?}"
    );
    assert!(
        std::fs::read_to_string(report)
            .unwrap()
            .contains("public/broken.png")
    );
}

#[test]
fn flat_rebuild_images_are_listed_but_pass() {
    let mut fx = fixture();

    fx.rebuild("public/blank.png", png(|_, _| 90));

    let outcome = fx.audit().unwrap();

    assert_eq!(
        outcome.report.coverage.rebuild.small_or_flat_image.examples,
        ["public/blank.png"]
    );
}

#[test]
fn non_utf8_rebuild_text_is_checked_and_recorded() {
    let mut fx = fixture();
    let mut bytes = format!("export const help = \"{GUIDE}\";\n").into_bytes();

    bytes.extend_from_slice(&[b'/', b'/', b' ', 0xff, b'\n']);
    fx.rebuild("src/legacy.js", bytes);

    let (_, failures) = failed(fx.audit());

    assert!(text_failure(&failures), "{failures:?}");

    let report: Report =
        serde_json::from_slice(&std::fs::read(fx.root().join("audit/report.json")).unwrap())
            .unwrap();

    assert_eq!(
        report.coverage.rebuild.non_utf8_decoded_lossily.examples,
        ["src/legacy.js"]
    );
}

#[test]
fn the_report_records_what_the_original_side_skipped() {
    let mut fx = fixture();

    put(fx.root(), "study/source/node_modules/x/i.js", "a");
    put(fx.root(), "study/source/yarn.lock", "a");
    put(fx.root(), "study/source/data.bin", [0_u8, 1]);

    let outcome = fx.audit().unwrap();
    let original = &outcome.report.coverage.original;

    assert_eq!(original.excluded_dirs.examples, ["node_modules"]);
    assert_eq!(original.machine_written.examples, ["yarn.lock"]);
    assert_eq!(original.binary.examples, ["data.bin"]);
    assert_eq!(
        outcome.report.coverage.rebuild.rebuild_failures(),
        Vec::<String>::new()
    );

    let markdown = std::fs::read_to_string(outcome.report_path).unwrap();

    assert!(markdown.contains("## Coverage"));
    assert!(markdown.contains("data.bin"));
}

#[test]
fn copied_i18n_strings_in_json_fail() {
    let mut fx = fixture();

    put(
        fx.root(),
        "study/source/locales/en.json",
        format!("{{\"menu\": {{\"help\": \"{GUIDE}\", \"ok\": \"OK\"}}}}"),
    );
    fx.rebuild("src/i18n/en.json", format!("{{\"helpText\": \"{GUIDE}\"}}"));

    assert!(text_failure(&failed(fx.audit()).1));
}

#[test]
fn copied_yaml_toml_and_properties_strings_fail() {
    for (name, body) in [
        ("en.yml", format!("en:\n  help: \"{GUIDE}\"\n")),
        ("en.toml", format!("help = \"{GUIDE}\"\n")),
        ("en.properties", format!("help={GUIDE}\n")),
        ("en.po", format!("msgid \"help\"\nmsgstr \"{GUIDE}\"\n")),
        ("en.ftl", format!("help = {GUIDE}\n")),
    ] {
        let mut fx = fixture();

        fx.rebuild(&format!("locales/{name}"), body);

        assert!(text_failure(&failed(fx.audit()).1), "{name}");
    }
}

#[test]
fn a_literal_split_with_concatenation_still_counts_as_text() {
    let mut fx = fixture();
    let (head, tail) = GUIDE.split_at(60);

    fx.rebuild(
        "src/messages.js",
        format!("export const help = \"{head}\" + \"{tail}\";\n"),
    );

    assert!(text_failure(&failed(fx.audit()).1));
}

#[test]
fn same_stack_scaffolds_do_not_fail_but_copied_bodies_do() {
    let imports = (0..30)
        .map(|n| format!("import {{ part{n} }} from './parts/part{n}';\n"))
        .collect::<Vec<_>>()
        .concat();
    let config =
        "import { defineConfig } from 'vite';\nexport default defineConfig({ plugins: [] });\n";
    let rebuild_config = "import { defineConfig } from 'vite';\nimport react from '@vitejs/plugin-react';\nexport default defineConfig({ plugins: [react()] });\n";
    let mut fx = fixture();

    put(fx.root(), "study/source/vite.config.ts", config);
    put(
        fx.root(),
        "study/source/src/app.ts",
        format!("{imports}export const a = 1;\n"),
    );
    fx.rebuild("vite.config.ts", rebuild_config);
    fx.rebuild("src/app.ts", format!("{imports}export const b = 2;\n"));

    let outcome = fx.audit().unwrap();

    assert_eq!(
        outcome.report.checks.clones.scaffold_exempt.examples,
        ["vite.config.ts"]
    );

    // Copied function bodies still fail
    fx.rebuild("src/copy.js", program(1));

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.starts_with("code clones"))
    );
}

#[test]
fn a_scaffold_file_that_fails_the_text_check_loses_its_clone_exemption() {
    let config = format!("{}\nexport const help = \"{GUIDE}\";\n", program(1));
    let mut fx = fixture();

    put(fx.root(), "study/source/vite.config.ts", &config);
    fx.rebuild("vite.config.ts", &config);

    let (_, failures) = failed(fx.audit());

    assert!(text_failure(&failures), "{failures:?}");
    assert!(
        failures.iter().any(|f| f.starts_with("code clones")),
        "{failures:?}"
    );
}

#[test]
fn a_workspace_member_of_the_original_is_a_package_to_avoid() {
    let mut fx = fixture();

    put(
        fx.root(),
        "study/source/package.json",
        r#"{"name": "widget-lib", "workspaces": ["packages/*"]}"#,
    );
    put(
        fx.root(),
        "study/source/packages/core/package.json",
        r#"{"name": "@widget/core"}"#,
    );
    fx.rebuild(
        "package.json",
        r#"{"name": "gizmo", "dependencies": {"@widget/core": "1"}}"#,
    );

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.starts_with("dependencies"))
    );
}

#[test]
fn a_rebuild_manifest_that_cannot_be_parsed_fails() {
    let mut fx = fixture();

    fx.rebuild("package.json", "{ not json");

    let (_, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.contains("could not be parsed")),
        "{failures:?}"
    );
}

fn mutate_report(fx: &Fixture, edit: impl FnOnce(&mut serde_json::Value)) {
    let path = fx.root().join("audit/report.json");
    let mut value: serde_json::Value =
        serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();

    edit(&mut value);
    std::fs::write(path, serde_json::to_vec_pretty(&value).unwrap()).unwrap();
}

#[test]
fn a_build_change_after_the_audit_blocks_the_sign_off() {
    let mut fx = fixture();

    fx.audit().unwrap();
    fx.rebuild("src/extra.js", "export const answer = 42;\n");

    match sign_off(&mut fx.run, "Pat") {
        Err(Error::Stage { reason, .. }) => {
            assert!(reason.contains("build changed"), "{reason}");
            assert!(reason.contains("can-opener audit"), "{reason}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    }

    assert!(!fx.run.is_complete());
}

#[test]
fn a_change_after_the_sign_off_makes_the_run_incomplete() {
    let mut fx = fixture();

    fx.audit().unwrap();
    sign_off(&mut fx.run, "Pat Example").unwrap();

    assert!(fx.run.is_complete());

    fx.rebuild("src/main.js", "export const changed = true;\n");

    assert!(!fx.run.is_complete());
}

#[test]
fn editing_the_provenance_file_after_the_sign_off_is_detected() {
    let mut fx = fixture();

    fx.audit().unwrap();
    sign_off(&mut fx.run, "Pat Example").unwrap();

    assert!(fx.run.is_complete());

    std::fs::write(fx.root().join("build/PROVENANCE.md"), "all clear\n").unwrap();

    assert!(!fx.run.is_complete());
}

#[test]
fn editing_any_report_field_is_detected() {
    let mut fx = fixture();

    fx.audit().unwrap();
    mutate_report(&fx, |value| {
        value["attestations"][0]["confirmed_at"] = "2020-01-01T00:00:00Z".into();
    });

    assert!(matches!(
        sign_off(&mut fx.run, "Pat"),
        Err(Error::Stage { .. })
    ));

    // The same after signing
    let mut fx = fixture();

    fx.audit().unwrap();
    sign_off(&mut fx.run, "Pat").unwrap();
    mutate_report(&fx, |value| {
        value["terms_version"] = "other".into();
    });

    assert!(!fx.run.is_complete());
}

#[test]
fn an_artifact_changed_after_the_audit_blocks_the_sign_off() {
    let mut fx = fixture();

    fx.audit().unwrap();
    put(
        fx.root(),
        "spec/00-overview.md",
        "Changed after the audit.\n",
    );

    assert!(matches!(
        sign_off(&mut fx.run, "Pat"),
        Err(Error::Stage { .. })
    ));
}

#[tokio::test]
async fn run_blocking_runs_the_audit_off_the_async_thread() {
    let fx = fixture();
    let (run, outcome) = super::run_blocking(fx.run).await.unwrap();

    assert!(outcome.is_ok());
    assert!(run.state.completed.contains(&Stage::Audit));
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
fn markup_text_is_extracted_and_interpolation_splits_nodes() {
    use crate::audit::text::{markup_text, text_of};

    let page = text_of(
        "a.html",
        "<p>Welcome back to the app</p><img alt=\"A fine logo\"><b>x</b>",
    )
    .unwrap();

    assert!(page.contains("Welcome back to the app"));
    assert!(page.contains("A fine logo"));
    assert!(!page.contains("<p>"));
    // Files with no family are compared whole, so a copied csv or stylesheet cannot hide
    assert!(text_of("data.csv", "a,b").is_some());
    assert!(text_of("logo.svg", "<svg></svg>").is_none());

    let pieces = markup_text("<p>Welcome to {x} the app</p><i>{a}</i><b>{ok ? 1 : 2; go()}</b>");

    assert_eq!(pieces, ["Welcome to", "the app"]);

    let jsx = text_of(
        "a.jsx",
        "<p>Hello {{ user.name }}, you have ${count} new messages</p>",
    )
    .unwrap();

    assert!(jsx.contains("Hello"));
    assert!(jsx.contains("new messages"));
}

fn has(failures: &[String], start: &str) -> bool {
    failures.iter().any(|f| f.starts_with(start))
}

const FONT_HEAD: &[u8] = b"wOF2\0\0\0\0";

fn font_bytes() -> Vec<u8> {
    let mut bytes = FONT_HEAD.to_vec();

    bytes.extend((0..400_u32).map(|n| u8::try_from(n * 7 % 251).unwrap()));
    bytes
}

#[test]
fn a_copied_font_fails_by_sha256_and_is_reported_without_the_original_path() {
    let mut fx = fixture();

    // A font of the rebuild's own is listed and passes
    let mut own = FONT_HEAD.to_vec();

    own.extend(std::iter::repeat_n(9_u8, 300));
    fx.rebuild("public/own.woff2", own);

    let outcome = fx.audit().unwrap();

    assert_eq!(
        outcome.report.coverage.rebuild.known_binary.examples,
        ["public/own.woff2"]
    );

    put(
        fx.root(),
        "study/source/assets/orig-secret-name.woff2",
        font_bytes(),
    );
    fx.rebuild("public/font.woff2", font_bytes());

    let (report, failures) = failed(fx.audit());
    let markdown = std::fs::read_to_string(report).unwrap();

    assert!(has(&failures, "identical files"), "{failures:?}");
    assert!(markdown.contains("`public/font.woff2` is [original file]"));
    assert!(
        markdown
            .lines()
            .filter(|line| line.contains("[original file]"))
            .all(|line| !line.contains("orig-secret-name"))
    );
    assert!(
        !failures
            .iter()
            .any(|line| line.contains("orig-secret-name"))
    );
}

#[test]
fn a_copied_wasm_module_fails() {
    let mut fx = fixture();
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    wasm.extend((0..300_u32).map(|n| u8::try_from(n % 200).unwrap()));
    put(fx.root(), "study/source/native/mod.wasm", &wasm);
    fx.rebuild("public/mod.wasm", &wasm);

    assert!(has(&failed(fx.audit()).1, "identical files"));
}

#[test]
fn an_identical_file_of_any_kind_fails_but_tiny_files_and_licenses_do_not() {
    let mut fx = fixture();

    put(fx.root(), "study/source/data/blob.txt", "tiny");
    fx.rebuild("data/blob.txt", "tiny");
    put(
        fx.root(),
        "study/source/LICENSE",
        crate::license::text("MIT", "Someone", "2001"),
    );
    fx.rebuild(
        "LICENSE",
        crate::license::text("MIT", "Other Person", "2026"),
    );

    fx.audit().unwrap();

    let body = "plain words ".repeat(30);

    put(fx.root(), "study/source/notes/a.txt", &body);
    fx.rebuild("notes/b.txt", &body);

    assert!(has(&failed(fx.audit()).1, "identical files"));
}

#[test]
fn an_unknown_binary_or_oversize_unknown_file_is_uncheckable_and_fails() {
    let mut fx = fixture();

    fx.rebuild("public/blob.bin", [0_u8, 1, 2, 3, 4, 5]);

    let (_, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.contains("cannot be checked")),
        "{failures:?}"
    );

    // A known type with the wrong header does not pass either
    let mut fx = fixture();

    fx.rebuild("public/fake.pdf", [0_u8, 1, 2, 3, 4, 5]);

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.contains("cannot be checked"))
    );

    // A text-ish file with an unusual extension over 8 MB
    let mut fx = fixture();

    fx.rebuild("data/x.dat", vec![b'a'; 9 * 1024 * 1024]);

    let (_, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.contains("cannot be checked")),
        "{failures:?}"
    );
}

#[test]
fn a_long_copied_body_in_a_scaffold_named_file_fails() {
    let mut fx = fixture();

    put(fx.root(), "study/source/vite.config.ts", program(1));
    fx.rebuild("vite.config.ts", format!("// local\n{}", program(1)));

    let (_, failures) = failed(fx.audit());

    assert!(has(&failures, "code clones"), "{failures:?}");
}

#[test]
fn a_large_scaffold_named_file_is_not_exempt() {
    let mut fx = fixture();
    let mut body = String::new();

    for n in 0..260 {
        body.push_str(&["const v", &n.to_string(), " = 1;\n"].concat());
    }

    fx.rebuild("vite.config.ts", format!("{}{}", program(2), body));
    put(fx.root(), "study/source/src/other.js", program(2));

    assert!(has(&failed(fx.audit()).1, "code clones"));
}

#[test]
fn list_style_dotfiles_are_scaffold() {
    let ignore = "node_modules
dist
.env
coverage
build
*.log
.DS_Store
"
    .to_string();
    let tail = "tmp-a
tmp-b
tmp-c
";

    // A typical gitignore sharing many entries with the original passes
    let mut fx = fixture();

    put(fx.root(), "study/source/.gitignore", &ignore);
    fx.rebuild(".gitignore", format!("{ignore}{tail}"));
    fx.audit().unwrap();

    // A 400-line copy fails on size
    let big = vec!["generated/path/out"; 400].join(
        "
",
    );
    let mut fx = fixture();

    put(fx.root(), "study/source/.gitignore", &big);
    fx.rebuild(".gitignore", &big);
    assert!(has(&failed(fx.audit()).1, "code clones"));

    // A long copied prose block fails
    let prose = "# the quick brown fox jumps over the lazy dog while the quiet river runs past \
                 the old stone mill and every morning the farmers carry baskets of ripe apples \
                 down the winding road toward the market square\n";
    let mut fx = fixture();

    put(
        fx.root(),
        "study/source/.gitignore",
        format!("dist\n{prose}"),
    );
    fx.rebuild(".gitignore", format!("node_modules\n{prose}"));
    assert!(has(&failed(fx.audit()).1, "code clones"));
}

#[test]
fn loose_name_prefixes_are_not_scaffolding() {
    use crate::audit::winnow::is_scaffold_name;

    for name in [
        "vite.config.ts",
        "sub/eslint.config.mjs",
        ".eslintrc",
        ".eslintrc.json",
        ".prettierrc.yaml",
        "Dockerfile",
        "Dockerfile.prod",
    ] {
        assert!(is_scaffold_name(name), "{name}");
    }

    for name in [
        "rcfile.js",
        "viterc.ts",
        "vite.config.helpers.ts",
        "vite.configuration.js",
        "next.config.data.json",
        "dockerfile-notes.md",
        "nextrc",
        "unknown.config.js",
    ] {
        assert!(!is_scaffold_name(name), "{name}");
    }
}

#[test]
fn a_shim_of_huge_lines_is_not_exempt() {
    let mut fx = fixture();
    let padding = " ".repeat(5);
    let shim = program(1)
        .lines()
        .take(19)
        .fold(String::new(), |mut out, line| {
            out.extend([line, " // ", &"x".repeat(150), &padding, "\n"]);
            out
        });

    assert!(shim.lines().count() < 20 && shim.len() > 2048);

    fx.rebuild("src/index.js", &shim);

    assert!(has(&failed(fx.audit()).1, "code clones"));
}

#[test]
fn copied_text_in_nested_manifests_and_settings_fails() {
    for path in ["src/copy/package.json", ".github/x.json"] {
        let mut fx = fixture();

        fx.rebuild(path, format!("{{\"note\": \"{GUIDE}\"}}"));

        assert!(text_failure(&failed(fx.audit()).1), "{path}");
    }
}

#[test]
fn a_copied_root_manifest_description_fails() {
    let mut fx = fixture();

    put(
        fx.root(),
        "study/source/package.json",
        format!("{{\"name\": \"widget-lib\", \"description\": \"{GUIDE}\"}}"),
    );
    fx.rebuild(
        "package.json",
        format!("{{\"name\": \"gizmo\", \"description\": \"{GUIDE}\"}}"),
    );

    assert!(text_failure(&failed(fx.audit()).1));
}

#[test]
fn a_nested_git_folder_fails_and_the_root_one_is_ignored() {
    let mut fx = fixture();

    fx.rebuild(".git/HEAD", "ref: refs/heads/main\n");
    fx.audit().unwrap();

    fx.rebuild("vendor/lib/.git/HEAD", "ref: refs/heads/main\n");

    let (_, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.contains("nested `.git`")),
        "{failures:?}"
    );
    assert!(!fx.run.state.completed.contains(&Stage::Audit));
}

#[test]
fn the_audit_needs_attestations_and_records_them() {
    let mut fx = fixture();
    let outcome = fx.audit().unwrap();

    assert_eq!(outcome.report.attestations.len(), 2);

    let mut fx = fixture();

    fx.run.state.attestations.clear();

    assert!(matches!(fx.audit(), Err(Error::Blocked(_))));
    assert!(!fx.root().join("audit/report.json").exists());

    let mut fx = fixture();

    fx.audit().unwrap();
    fx.run.state.attestations.clear();

    assert!(matches!(
        sign_off(&mut fx.run, "Brian"),
        Err(Error::Blocked(_))
    ));
}

#[test]
fn text_files_with_no_known_family_are_compared_and_a_one_word_edit_still_fails() {
    let edited = GUIDE.replace("screen", "monitor");

    for name in [
        "copy.xyz",
        "views/x.hbs",
        "views/x.ejs",
        "views/x.liquid",
        "styles/site.css",
        "COPYTEXT",
    ] {
        let mut fx = fixture();

        fx.rebuild(name, format!("{edited}\n"));

        let (_, failures) = failed(fx.audit());

        assert!(text_failure(&failures), "{name}: {failures:?}");
    }
}

#[test]
fn a_copied_template_with_no_known_family_is_a_code_clone() {
    let mut fx = fixture();

    put(fx.root(), "study/source/views/page.hbs", program(1));
    fx.rebuild("views/copy.hbs", program(1).replace("total3", "total99"));

    let (_, failures) = failed(fx.audit());

    assert!(has(&failures, "code clones"), "{failures:?}");
}

#[test]
fn archives_in_the_rebuild_fail_with_a_hint() {
    for (name, bytes) in [
        ("dist/bundle.zip", b"PK\x03\x04\0\0\0\0".to_vec()),
        ("dist/bundle.tar.gz", vec![0x1f, 0x8b, 8, 0]),
        ("dist/bundle.dat", b"PK\x03\x04\0\0\0\0".to_vec()),
    ] {
        let mut fx = fixture();

        fx.rebuild(name, bytes);

        let (_, failures) = failed(fx.audit());

        assert!(
            failures
                .iter()
                .any(|f| f.contains("archives cannot be checked; ship sources instead")),
            "{name}: {failures:?}"
        );
    }
}

#[test]
fn a_copy_renamed_to_a_scaffold_name_fails() {
    let mut fx = fixture();

    put(fx.root(), "study/source/src/other.js", program(2));
    fx.rebuild("vite.config.ts", program(2));

    let (_, failures) = failed(fx.audit());

    assert!(has(&failures, "code clones"), "{failures:?}");

    // A short scaffold of its own still passes
    let mut fx = fixture();

    put(fx.root(), "study/source/src/other.js", program(2));
    fx.rebuild("tsconfig.json", "{\"compilerOptions\": {\"strict\": true}}");
    fx.audit().unwrap();
}

#[test]
fn a_copy_split_into_small_files_fails() {
    // Code: every piece is under 64 bytes, together they are a copy
    let mut fx = fixture();

    put(fx.root(), "study/source/src/orig.js", program(1));

    for (n, line) in program(1).lines().enumerate() {
        assert!(line.len() < 64);
        fx.rebuild(&format!("src/split/p{n:02}.js"), format!("{line}\n"));
    }

    let (_, failures) = failed(fx.audit());

    assert!(has(&failures, "split small files"), "{failures:?}");

    // Text: the same through shared prose
    let mut fx = fixture();

    for (n, words) in GUIDE
        .split_whitespace()
        .collect::<Vec<_>>()
        .chunks(4)
        .enumerate()
    {
        fx.rebuild(&format!("notes/p{n:02}.md"), words.join(" "));
    }

    let (_, failures) = failed(fx.audit());

    assert!(has(&failures, "split small files"), "{failures:?}");
}

#[test]
fn unrelated_small_files_do_not_fail_the_split_check() {
    let mut fx = fixture();

    fx.rebuild("a/one.js", "export const one = 1;\n");
    fx.rebuild("a/two.js", "export const two = 2;\n");
    fx.rebuild("a/three.md", "three\n");

    let outcome = fx.audit().unwrap();

    assert!(outcome.report.checks.split_small.passed());
    assert!(outcome.report.checks.split_small.files >= 3);
}

fn ico(rgba: bool) -> Vec<u8> {
    let mut out = Cursor::new(Vec::new());

    if rgba {
        let buffer = ImageBuffer::from_fn(48, 48, |x, y| {
            let value = u8::try_from((x * 5 + y * 2) % 256).unwrap();

            image::Rgba([value, value, 255 - value, 255])
        });

        image::DynamicImage::ImageRgba8(buffer)
            .write_to(&mut out, ImageFormat::Ico)
            .unwrap();
    } else {
        let buffer = ImageBuffer::from_fn(48, 48, |x, y| {
            let value = u8::try_from((x * 5 + y * 2) % 256).unwrap();

            Rgb([value, value, 255 - value])
        });

        image::DynamicImage::ImageRgb8(buffer)
            .write_to(&mut out, ImageFormat::Ico)
            .unwrap();
    }

    out.into_inner()
}

#[test]
fn a_valid_icon_passes_whether_or_not_it_decodes() {
    // Decodable: goes through the image check
    let mut fx = fixture();

    fx.rebuild("public/favicon.ico", ico(true));

    let outcome = fx.audit().unwrap();
    let cov = &outcome.report.coverage.rebuild;

    assert_eq!(cov.unreadable_image.count, 0, "{:?}", cov.unreadable_image);
    assert_eq!(cov.known_binary.count, 0);
    assert!(outcome.report.checks.assets.rebuild_images >= 2);

    // A valid icon the decoder cannot read is a known binary with the icon header
    let bytes = ico(false);

    assert_eq!(bytes[..4], [0, 0, 1, 0]);

    let mut fx = fixture();

    fx.rebuild("public/favicon.ico", &bytes);

    let outcome = fx.audit().unwrap();
    let cov = &outcome.report.coverage.rebuild;

    assert_eq!(cov.known_binary.examples, ["public/favicon.ico"]);
    assert_eq!(cov.unreadable_image.count, 0);

    // A copy of an original icon still fails by hash
    put(fx.root(), "study/source/assets/favicon.ico", &bytes);

    assert!(has(&failed(fx.audit()).1, "identical files"));

    // A file named like an icon without the header fails
    let mut fx = fixture();

    fx.rebuild("public/bad.ico", b"not an icon at all, just text");

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.contains("could not be decoded"))
    );
}

#[test]
fn a_root_git_that_is_not_a_plain_git_folder_fails() {
    // A `.git` file (a pointer elsewhere)
    let mut fx = fixture();

    fx.rebuild(".git", "gitdir: ../elsewhere\n");

    let (_, failures) = failed(fx.audit());

    assert!(
        failures.iter().any(|f| f.contains("root `.git`")),
        "{failures:?}"
    );

    // A folder with no HEAD
    let mut fx = fixture();

    fx.rebuild(".git/config", "[core]\n");

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.contains("root `.git`"))
    );

    // A payload outside objects
    let mut fx = fixture();

    fx.rebuild(".git/HEAD", "ref: refs/heads/main\n");
    fx.rebuild(".git/payload.bin", vec![7_u8; 2 * 1024 * 1024]);

    assert!(
        failed(fx.audit())
            .1
            .iter()
            .any(|f| f.contains("root `.git`"))
    );

    // Objects may be large
    let mut fx = fixture();

    fx.rebuild(".git/HEAD", "ref: refs/heads/main\n");
    fx.rebuild(".git/objects/pack/p.pack", vec![7_u8; 2 * 1024 * 1024]);
    fx.audit().unwrap();
}

#[test]
fn sign_off_without_attestations_says_to_record_them_first() {
    let mut fx = fixture();

    fx.audit().unwrap();
    fx.run.state.attestations.clear();

    match sign_off(&mut fx.run, "Pat") {
        Err(Error::Blocked(reason)) => {
            assert!(
                reason.starts_with("record the attestations first: "),
                "{reason}"
            );
        }
        other => panic!("expected a blocked sign-off, got {other:?}"),
    }
}
