//! Reading a tree for the audit without following links
//!
//! The rebuild folder is written by a builder the audit does not trust, and the study folder
//! holds fetched material, so neither is read through a symlink: entries are listed without
//! following links, only regular files are read, and each file is opened with `O_NOFOLLOW`

use std::io::Read as _;
use std::path::{Path, PathBuf};

use super::leak::{
    MAX_FILE_BYTES, MAX_LINE_BYTES, SNIFF_BYTES, excluded_dir, excluded_file, minifiable,
};
use crate::Result;
use crate::stages::build::tools::open_nofollow;

/// Most bytes of text read from one tree
pub const MAX_TREE_BYTES: usize = 64 * 1024 * 1024;

/// Largest image read, in bytes
pub const MAX_IMAGE_BYTES: u64 = 20 * 1024 * 1024;

/// Name of the provenance file the audit writes into the build folder; never read back
pub const PROVENANCE_FILE: &str = "PROVENANCE.md";

/// Markers that say a file is generated
const GENERATED_MARKERS: [&str; 4] = [
    "@generated",
    "code generated",
    "do not edit",
    "auto-generated",
];

/// A regular file found in a tree
#[derive(Debug, Clone)]
pub struct Entry {
    /// Path relative to the tree root, with `/` separators
    pub rel: String,
    /// Absolute path
    pub path: PathBuf,
    /// Size in bytes
    pub size: u64,
}

/// What a walk saw
#[derive(Debug, Default)]
pub struct Walked {
    /// Regular files outside the skipped folders, in path order
    pub files: Vec<Entry>,
    /// Folders skipped by name (`node_modules`, `vendor`, ...)
    pub skipped_dirs: usize,
    /// Symlinks and other non-regular entries, never read
    pub skipped_links: usize,
}

/// List the regular files under `root`; a missing root is an empty tree
///
/// Dependency and generated folders are skipped by the same rules as the leak check. Nothing is
/// followed
///
/// # Errors
///
/// Returns an I/O error when a folder cannot be read
pub fn walk(root: &Path) -> Result<Walked> {
    let mut walked = Walked::default();

    if std::fs::symlink_metadata(root).is_err() {
        return Ok(walked);
    }

    let skipped = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = std::sync::Arc::clone(&skipped);
    let builder = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .sort_by_file_path(Ord::cmp)
        .filter_entry(move |entry| {
            let skip = entry.depth() > 0
                && entry.file_type().is_some_and(|kind| kind.is_dir())
                && excluded_dir(entry.file_name(), entry.depth());

            if skip {
                counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }

            !skip
        })
        .build();

    for entry in builder {
        let entry = entry.map_err(|err| std::io::Error::other(err.to_string()))?;

        if entry.depth() == 0 {
            continue;
        }

        let Some(kind) = entry.file_type() else {
            continue;
        };

        if kind.is_dir() {
            continue;
        }

        if !kind.is_file() {
            walked.skipped_links += 1;

            continue;
        }

        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_string_lossy()
            .replace('\\', "/");

        if rel == PROVENANCE_FILE {
            continue;
        }

        walked.files.push(Entry {
            rel,
            path: entry.path().to_path_buf(),
            size: meta.len(),
        });
    }

    walked.skipped_dirs = skipped.load(std::sync::atomic::Ordering::Relaxed);

    Ok(walked)
}

/// Read a file as text without following a symlink
///
/// `None` when the file is too large, binary (a NUL in the first 8 KB), or unreadable. Text
/// that is not UTF-8 is decoded lossily
#[must_use]
pub fn read_text(entry: &Entry) -> Option<String> {
    if entry.size > MAX_FILE_BYTES {
        return None;
    }

    let bytes = read_bytes(entry, MAX_FILE_BYTES)?;

    if bytes.iter().take(SNIFF_BYTES).any(|byte| *byte == 0) {
        return None;
    }

    Some(match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
    })
}

/// Read at most `limit` bytes of a file without following a symlink
#[must_use]
pub fn read_bytes(entry: &Entry, limit: u64) -> Option<Vec<u8>> {
    if entry.size > limit {
        return None;
    }

    let mut file = open_nofollow(&entry.path).ok()?;
    let mut bytes = Vec::new();

    // Read one past the limit so a file that grew after the listing is refused
    file.by_ref().take(limit + 1).read_to_end(&mut bytes).ok()?;

    (bytes.len() as u64 <= limit).then_some(bytes)
}

/// Whether source text is minified or generated, so a comparison would only see tooling output
#[must_use]
pub fn machine_written(name: &str, text: &str) -> bool {
    if excluded_file(name.rsplit('/').next().unwrap_or(name)) {
        return true;
    }

    if minifiable(name) && text.lines().any(|line| line.len() > MAX_LINE_BYTES) {
        return true;
    }

    let head: String = text.chars().take(600).collect::<String>().to_lowercase();

    GENERATED_MARKERS.iter().any(|marker| head.contains(marker))
}

/// Text files of a tree, `(relative path, text)`, up to [`MAX_TREE_BYTES`]
///
/// With `skip_machine_written`, lockfiles, minified bundles, and generated files are left out
///
/// # Errors
///
/// Returns an I/O error when a folder cannot be read
pub fn read_tree(root: &Path, skip_machine_written: bool) -> Result<Vec<(String, String)>> {
    let walked = walk(root)?;
    let mut total = 0_usize;
    let mut files = Vec::new();

    for entry in &walked.files {
        if skip_machine_written && excluded_file(entry.rel.rsplit('/').next().unwrap_or(&entry.rel))
        {
            continue;
        }

        let Some(text) = read_text(entry) else {
            continue;
        };

        if skip_machine_written && machine_written(&entry.rel, &text) {
            continue;
        }

        total = total.saturating_add(text.len());

        if total > MAX_TREE_BYTES {
            break;
        }

        files.push((entry.rel.clone(), text));
    }

    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::{machine_written, read_text, read_tree, walk};

    #[cfg(unix)]
    #[test]
    fn symlinks_are_listed_as_skipped_and_never_read() {
        let dir = tempfile::tempdir().unwrap();
        let secret = tempfile::tempdir().unwrap();

        std::fs::write(secret.path().join("outside.txt"), "outside").unwrap();
        std::fs::write(dir.path().join("a.txt"), "inside").unwrap();
        std::os::unix::fs::symlink(
            secret.path().join("outside.txt"),
            dir.path().join("link.txt"),
        )
        .unwrap();
        std::os::unix::fs::symlink(secret.path(), dir.path().join("linked-dir")).unwrap();

        let walked = walk(dir.path()).unwrap();
        let names: Vec<&str> = walked.files.iter().map(|file| file.rel.as_str()).collect();

        assert_eq!(names, ["a.txt"]);
        assert_eq!(walked.skipped_links, 2);

        // Even a listed entry that is swapped for a link before the read is refused
        let swapped = walked.files[0].clone();

        std::fs::remove_file(&swapped.path).unwrap();
        std::os::unix::fs::symlink(secret.path().join("outside.txt"), &swapped.path).unwrap();

        assert!(read_text(&swapped).is_none());
    }

    #[test]
    fn dependency_folders_and_binaries_are_skipped() {
        let dir = tempfile::tempdir().unwrap();

        std::fs::create_dir_all(dir.path().join("node_modules/x")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("node_modules/x/i.js"), "a").unwrap();
        std::fs::write(dir.path().join("src/m.js"), "b").unwrap();
        std::fs::write(dir.path().join("src/bin.dat"), [0_u8, 1, 2]).unwrap();
        std::fs::write(dir.path().join("PROVENANCE.md"), "x").unwrap();

        let files = read_tree(dir.path(), true).unwrap();

        assert_eq!(files, [("src/m.js".to_owned(), "b".to_owned())]);
    }

    #[test]
    fn generated_minified_and_lock_files_are_machine_written() {
        assert!(machine_written("yarn.lock", ""));
        assert!(machine_written("a.min.js", ""));
        assert!(machine_written(
            "x.rs",
            "// Code generated by tool. DO NOT EDIT.\nfn a() {}"
        ));
        assert!(machine_written("b.js", &"x".repeat(6000)));
        assert!(!machine_written("c.md", &"x".repeat(6000)));
        assert!(!machine_written("d.rs", "fn main() {}"));
    }
}
