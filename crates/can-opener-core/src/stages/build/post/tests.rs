use std::path::Path;

use super::{PostReport, write_post_files};
use crate::Error;
use crate::model::ModelConfig;
use crate::run::{Run, RunOptions, RunState};
use crate::stages::stacks::StackChoice;
use crate::target::Target;
use crate::terms::{NOTICE_TEXT, README_DISCLAIMER, TERMS_VERSION};

fn make_run(root: &Path, license: &str) -> Run {
    let spec = root.join("spec");
    std::fs::create_dir_all(&spec).unwrap();
    std::fs::write(
        spec.join("00-overview.md"),
        "# Overview\n\nA small tool for keeping notes.\nIt syncs between devices.\n\nSecond paragraph here.\n\nThird paragraph dropped.\n",
    )
    .unwrap();
    std::fs::write(
        spec.join("10-features.md"),
        "## F1: Write notes\nBody.\nAcceptance: a note exists\n\n## F2: Sync notes\nBody.\nAcceptance: synced\n",
    )
    .unwrap();

    Run {
        root: root.to_path_buf(),
        state: RunState {
            id: "20261217-153000-abcd".to_owned(),
            target: Target::Repo {
                location: "https://example.com/acme/quillnib".to_owned(),
            },
            options: RunOptions {
                new_name: "Inkwell".to_owned(),
                license: license.to_owned(),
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

fn read(run: &Run, file: &str) -> String {
    std::fs::read_to_string(run.root.join("build").join(file)).unwrap()
}

fn run_with(dir: &Path, license: &str) -> (Run, PostReport) {
    let run = make_run(dir, license);
    let report = write_post_files(&run).unwrap();
    (run, report)
}

#[test]
fn writes_every_file_with_markers() {
    let dir = tempfile::tempdir().unwrap();
    let (run, report) = run_with(dir.path(), "MIT");

    assert_eq!(report.files_written.len(), 6);
    assert_eq!(
        read(&run, "LICENSE"),
        crate::license::text("MIT", "The Inkwell contributors", "2026")
    );

    let notice = read(&run, "NOTICE");
    assert!(notice.contains(NOTICE_TEXT));
    assert!(notice.contains("Inkwell"));
    assert!(notice.contains("MIT"));
    assert!(notice.contains("Built with Can-Opener (https://can-opener.omni.dev)"));

    let readme = read(&run, "README.md");
    assert!(readme.starts_with("# Inkwell\n"));
    assert!(readme.contains("A small tool for keeping notes. It syncs between devices."));
    assert!(readme.contains("Second paragraph here."));
    assert!(!readme.contains("Third paragraph"));
    assert!(readme.contains("- Write notes\n- Sync notes\n"));
    assert!(!readme.contains("docker compose up"));
    assert!(readme.contains("build and run scripts"));
    assert!(readme.contains("## License"));
    assert!(readme.contains("## Disclaimer"));
    assert!(readme.contains(README_DISCLAIMER));

    assert!(read(&run, "CONTRIBUTING.md").contains("Contributing to Inkwell"));
    let conduct = read(&run, "CODE_OF_CONDUCT.md");
    assert!(conduct.contains("Contributor Covenant"));
    assert!(!conduct.contains("{{contact}}"));
    assert!(conduct.contains("issue tracker"));
    assert!(read(&run, "SECURITY.md").contains("security advisory"));
}

#[test]
fn every_supported_license_renders() {
    for id in crate::license::SUPPORTED {
        let dir = tempfile::tempdir().unwrap();
        let (run, _) = run_with(dir.path(), id);

        assert_eq!(
            read(&run, "LICENSE"),
            crate::license::text(id, "The Inkwell contributors", "2026")
        );
        assert!(!read(&run, "LICENSE").contains("{holder}"));
    }
}

#[test]
fn original_name_appears_nowhere() {
    let dir = tempfile::tempdir().unwrap();
    let (run, report) = run_with(dir.path(), "Apache-2.0");

    for file in &report.files_written {
        assert!(
            !read(&run, file).to_lowercase().contains("quillnib"),
            "{file} names the original"
        );
    }
}

#[test]
fn readme_merge_is_idempotent() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "MIT");
    write_post_files(&run).unwrap();
    let first = read(&run, "README.md");
    write_post_files(&run).unwrap();
    let second = read(&run, "README.md");

    assert_eq!(first, second);
    assert_eq!(second.matches("## Disclaimer").count(), 1);
    assert_eq!(second.matches("## License").count(), 1);
}

#[test]
fn agent_readme_body_is_kept_and_completed() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "MIT");
    let build = run.root.join("build");
    std::fs::create_dir_all(&build).unwrap();
    std::fs::write(build.join("README.md"), "# Inkwell\n\nAgent wrote this.\n").unwrap();

    write_post_files(&run).unwrap();
    write_post_files(&run).unwrap();
    let readme = read(&run, "README.md");

    assert!(readme.contains("Agent wrote this."));
    assert_eq!(readme.matches("## Disclaimer").count(), 1);
    assert_eq!(readme.matches("## License").count(), 1);
}

#[test]
fn license_and_notice_rewritten_community_files_kept() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "MIT");
    let build = run.root.join("build");
    std::fs::create_dir_all(&build).unwrap();
    std::fs::write(build.join("LICENSE"), "user license").unwrap();
    std::fs::write(build.join("NOTICE"), "user notice").unwrap();
    std::fs::write(build.join("SECURITY.md"), "user security").unwrap();

    let report = write_post_files(&run).unwrap();

    assert!(read(&run, "LICENSE").contains("MIT License"));
    assert!(read(&run, "NOTICE").contains(NOTICE_TEXT));
    assert_eq!(read(&run, "SECURITY.md"), "user security");
    assert!(!report.files_written.contains(&"SECURITY.md".to_owned()));
    assert!(report.notes.iter().any(|n| n.contains("SECURITY.md")));
}

#[test]
fn unknown_license_errors_with_supported_ids() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "WTFPL-9");

    let err = write_post_files(&run).unwrap_err();

    assert!(matches!(&err, Error::Config(msg) if msg.contains("MIT") && msg.contains("WTFPL-9")));
    assert!(!run.root.join("build/LICENSE").exists());
}

#[cfg(unix)]
#[test]
fn symlinked_target_file_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "MIT");
    let build = run.root.join("build");
    std::fs::create_dir_all(&build).unwrap();
    let outside = dir.path().join("outside.txt");
    std::fs::write(&outside, "keep").unwrap();
    std::os::unix::fs::symlink(&outside, build.join("NOTICE")).unwrap();

    let err = write_post_files(&run).unwrap_err();

    assert!(matches!(err, Error::Sandbox(_)));
    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
    assert!(!build.join("LICENSE").exists());
}

#[test]
fn self_host_readme_mentions_docker_compose() {
    let dir = tempfile::tempdir().unwrap();
    let mut run = make_run(dir.path(), "MIT");

    run.state.options.toggles = vec![crate::run::Toggle::SelfHost];
    write_post_files(&run).unwrap();

    let readme = read(&run, "README.md");

    assert!(readme.contains("docker compose up"));
    assert!(readme.contains(".env.example"));
}

#[test]
fn weak_disclaimer_and_wrong_license_are_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "MIT");
    let build = run.root.join("build");

    std::fs::create_dir_all(&build).unwrap();
    std::fs::write(
        build.join("README.md"),
        "# Inkwell\n\nNotes.\n\n## License\n\nLicensed under GPL-3.0.\n\n## Usage\n\nRun it.\n\n## Disclaimer\n\nNo promises.\n\n```sh\n## not a heading\n```\n",
    )
    .unwrap();

    write_post_files(&run).unwrap();
    let first = read(&run, "README.md");

    write_post_files(&run).unwrap();

    assert_eq!(first, read(&run, "README.md"));
    assert!(first.contains(README_DISCLAIMER));
    assert!(first.contains("Licensed under MIT. See [LICENSE](LICENSE)."));
    assert!(!first.contains("GPL-3.0"));
    assert!(!first.contains("No promises."));
    assert!(first.contains("## Usage\n\nRun it."));
    assert!(first.contains("Notes."));
    assert_eq!(first.matches("## Disclaimer").count(), 1);
    assert_eq!(first.matches("## License").count(), 1);
}

#[cfg(unix)]
#[test]
fn symlinked_readme_is_refused_and_the_target_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let run = make_run(dir.path(), "MIT");
    let build = run.root.join("build");

    std::fs::create_dir_all(&build).unwrap();

    let outside = dir.path().join("outside.txt");

    std::fs::write(&outside, "secret outside text").unwrap();
    std::os::unix::fs::symlink(&outside, build.join("README.md")).unwrap();

    let err = write_post_files(&run).unwrap_err();

    assert!(matches!(err, Error::Sandbox(_)), "{err}");
    assert_eq!(
        std::fs::read_to_string(&outside).unwrap(),
        "secret outside text"
    );
    assert!(!build.join("LICENSE").exists());

    // The read itself never follows a link, even if the earlier check was raced
    let err = super::read_existing_readme(&build.join("README.md")).unwrap_err();

    assert!(matches!(err, Error::Sandbox(_)), "{err}");
}

#[cfg(unix)]
#[test]
fn a_link_swapped_in_after_the_check_is_replaced_not_followed() {
    let dir = tempfile::tempdir().unwrap();
    let build = dir.path().join("build");

    std::fs::create_dir_all(&build).unwrap();

    let outside = dir.path().join("outside.txt");

    std::fs::write(&outside, "keep").unwrap();
    std::os::unix::fs::symlink(&outside, build.join("CONTRIBUTING.md")).unwrap();
    crate::util::write_bytes_atomic(&build.join("CONTRIBUTING.md"), b"new").unwrap();

    assert_eq!(std::fs::read_to_string(&outside).unwrap(), "keep");
    assert_eq!(
        std::fs::read_to_string(build.join("CONTRIBUTING.md")).unwrap(),
        "new"
    );
}

#[test]
fn installed_dependencies_are_removed_without_following_links() {
    let dir = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    let build = dir.path();

    std::fs::write(outside.path().join("keep.txt"), "keep").unwrap();
    std::fs::create_dir_all(build.join("node_modules/dep")).unwrap();
    std::fs::create_dir_all(build.join("app/__pycache__")).unwrap();
    std::fs::create_dir_all(build.join("src")).unwrap();
    std::fs::create_dir_all(build.join("rust/target/debug")).unwrap();
    std::fs::create_dir_all(build.join("plain/target")).unwrap();
    std::fs::write(build.join("node_modules/dep/i.js"), "a").unwrap();
    std::fs::write(build.join("src/main.js"), "b").unwrap();
    std::fs::write(build.join("rust/Cargo.toml"), "[package]").unwrap();

    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(outside.path(), build.join("node_modules/dep/out")).unwrap();
        std::os::unix::fs::symlink(outside.path(), build.join(".venv")).unwrap();
    }

    let removed = super::remove_installed_dependencies(build).unwrap();

    assert!(removed.contains(&"node_modules".to_owned()), "{removed:?}");
    assert!(removed.contains(&"app/__pycache__".to_owned()));
    assert!(removed.contains(&"rust/target".to_owned()));
    assert!(!build.join("node_modules").exists());
    assert!(!build.join("rust/target").exists());
    // `target` without a manifest beside it is a source folder
    assert!(build.join("plain/target").is_dir());
    assert!(build.join("src/main.js").is_file());
    assert!(build.join("rust/Cargo.toml").is_file());
    assert_eq!(
        std::fs::read_to_string(outside.path().join("keep.txt")).unwrap(),
        "keep"
    );
    #[cfg(unix)]
    assert!(std::fs::symlink_metadata(build.join(".venv")).is_err());
}
