//! Reading a tree for the audit without following links
//!
//! The rebuild folder is written by a builder the audit does not trust, and the study folder
//! holds fetched material, so neither is read through a symlink: entries are listed without
//! following links, only regular files are read, and each file is opened with `O_NOFOLLOW`
//!
//! Skips are allowed on the original's side, where they are recorded. On the rebuild's side
//! nothing is left out except the `.git` folder and the audit's own provenance file: a file
//! that cannot be checked is recorded in the coverage and fails the audit

use std::io::Read as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::leak::{
    MAX_FILE_BYTES, MAX_LINE_BYTES, SNIFF_BYTES, excluded_dir, excluded_file, minifiable,
};
use crate::Result;
use crate::stages::build::tools::open_nofollow;

/// Most bytes of text read from the original's tree
pub const MAX_TREE_BYTES: usize = 64 * 1024 * 1024;

/// Largest text file read from the rebuild, in bytes
pub const MAX_REBUILD_FILE_BYTES: u64 = 8 * 1024 * 1024;

/// Most bytes of text read from the rebuild's tree
pub const MAX_REBUILD_TREE_BYTES: usize = 128 * 1024 * 1024;

/// Largest image read, in bytes
pub const MAX_IMAGE_BYTES: u64 = 20 * 1024 * 1024;

/// Name of the provenance file the audit writes into the build folder; never read back
pub const PROVENANCE_FILE: &str = "PROVENANCE.md";

/// Example paths kept per skip class
pub const MAX_EXAMPLES: usize = 10;

/// Folders of installed dependencies and caches; a rebuild that holds one fails the audit
pub const INSTALLED_DIRS: [&str; 4] = ["node_modules", ".venv", "__pycache__", "target"];

/// Markers that say a file is generated
const GENERATED_MARKERS: [&str; 4] = [
    "@generated",
    "code generated",
    "do not edit",
    "auto-generated",
];

/// Extensions of files read as text, beyond the source code families
const TEXT_EXTENSIONS: [&str; 34] = [
    "md",
    "mdx",
    "txt",
    "rst",
    "adoc",
    "markdown",
    "html",
    "htm",
    "css",
    "scss",
    "sass",
    "less",
    "xml",
    "json",
    "yaml",
    "yml",
    "toml",
    "po",
    "properties",
    "ftl",
    "ini",
    "cfg",
    "conf",
    "sql",
    "graphql",
    "gql",
    "csv",
    "tsv",
    "env",
    "lock",
    "svg",
    "map",
    "tex",
    "jsonc",
];

/// Whether `path` is named like a source or text file, so a rebuild file of this kind that cannot
/// be read is a failure and not a listed binary
#[must_use]
pub fn is_text_name(path: &str) -> bool {
    if super::lex::family_of(path).is_some() {
        return true;
    }

    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();

    match name.rsplit_once('.') {
        Some((_, ext)) => TEXT_EXTENSIONS.contains(&ext),
        None => true,
    }
}

/// Extensions of known binary types and the headers one of which each must start with (at offset 0
/// unless the entry says otherwise)
const KNOWN_BINARY: [(&str, usize, &[&[u8]]); 8] = [
    ("woff", 0, &[b"wOFF"]),
    ("woff2", 0, &[b"wOF2"]),
    ("ttf", 0, &[&[0, 1, 0, 0], b"true"]),
    ("otf", 0, &[b"OTTO"]),
    ("wasm", 0, &[b"\0asm"]),
    ("pdf", 0, &[b"%PDF-"]),
    ("ttc", 0, &[b"ttcf"]),
    ("eot", 34, &[&[0x4c, 0x50]]),
];

/// Extensions of archives and packed bundles, which the audit cannot look inside
const ARCHIVE_EXTENSIONS: [&str; 24] = [
    "zip", "tar", "gz", "tgz", "bz2", "tbz", "tbz2", "xz", "txz", "zst", "lz", "lzma", "7z", "rar",
    "jar", "war", "apk", "cab", "deb", "rpm", "dmg", "iso", "z", "br",
];

/// Magic headers of archives (at offset 0), whatever the file is named
const ARCHIVE_MAGIC: [&[u8]; 8] = [
    b"PK\x03\x04",
    b"PK\x05\x06",
    &[0x1f, 0x8b],
    &[0xfd, b'7', b'z', b'X', b'Z', 0],
    &[0x28, 0xb5, 0x2f, 0xfd],
    &[b'7', b'z', 0xbc, 0xaf, 0x27, 0x1c],
    b"Rar!\x1a\x07",
    b"\x1f\x9d",
];

fn lower_extension(rel: &str) -> String {
    rel.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

fn head_bytes(entry: &Entry, len: usize) -> Option<Vec<u8>> {
    let mut file = open_nofollow(&entry.path).ok()?;
    let mut head = Vec::new();

    file.by_ref().take(len as u64).read_to_end(&mut head).ok()?;

    Some(head)
}

/// Whether the file is named like an archive, or starts with an archive's magic bytes
fn archive_like(entry: &Entry) -> bool {
    if ARCHIVE_EXTENSIONS.contains(&lower_extension(&entry.rel).as_str()) {
        return true;
    }

    head_bytes(entry, 262).is_some_and(|head| {
        ARCHIVE_MAGIC.iter().any(|magic| head.starts_with(magic))
            || (head.starts_with(b"BZh") && head.get(3).is_some_and(u8::is_ascii_digit))
            || head.get(257..262) == Some(b"ustar".as_slice())
    })
}

/// Whether the file is named like a known binary type and starts with one of that type's headers
fn known_binary_header(entry: &Entry) -> bool {
    let ext = lower_extension(&entry.rel);
    let Some((_, at, magics)) = KNOWN_BINARY.iter().find(|(name, _, _)| *name == ext) else {
        return false;
    };
    let longest = magics.iter().map(|magic| magic.len()).max().unwrap_or(0);

    head_bytes(entry, *at + longest).is_some_and(|head| {
        magics
            .iter()
            .any(|magic| head.get(*at..*at + magic.len()) == Some(*magic))
    })
}

/// Which side of the comparison a tree is
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// The original's material: dependency and generated folders and machine-written files may
    /// be left out, and every skip is recorded
    Original,
    /// The rebuild: only `.git` is left out, and every skip fails the audit
    Rebuild,
}

/// Paths of one skip class: how many and up to [`MAX_EXAMPLES`] examples
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SkipClass {
    /// Files in the class
    pub count: usize,
    /// The first few paths
    pub examples: Vec<String>,
}

impl SkipClass {
    /// Add a path
    pub fn add(&mut self, path: &str) {
        self.count += 1;

        if self.examples.len() < MAX_EXAMPLES {
            self.examples.push(path.to_owned());
        }
    }
}

/// What the audit read, and left unread, on one side
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SideCoverage {
    /// Regular files listed
    pub files_seen: usize,
    /// Files read as text
    pub files_read: usize,
    /// Text or image files over the size limit
    pub too_large: SkipClass,
    /// Files with a NUL byte
    pub binary: SkipClass,
    /// Files not read because the total size cap was reached
    pub truncated_by_cap: SkipClass,
    /// Symlinks and other entries that are not regular files, never read
    pub symlink: SkipClass,
    /// Files that could not be read
    pub unreadable: SkipClass,
    /// Images that could not be decoded
    pub unreadable_image: SkipClass,
    /// Text files that were not UTF-8 and were decoded lossily and checked
    pub non_utf8_decoded_lossily: SkipClass,
    /// Images too small or flat to hash (skipped, listed)
    pub small_or_flat_image: SkipClass,
    /// Images not read because the image budget ran out
    pub image_budget_exhausted: SkipClass,
    /// Original side only: lockfiles, minified bundles, and generated files left out
    pub machine_written: SkipClass,
    /// Original side: dependency and generated folders left out. Rebuild side: installed
    /// dependency folders found (which fail the audit)
    pub excluded_dirs: SkipClass,
    /// Rebuild side: known binary files (fonts, wasm, pdf) whose header matches their
    /// type; they are not read as text and are listed, and the exact-match check covers them
    #[serde(default)]
    pub known_binary: SkipClass,
    /// Rebuild side: files that are not text, not decodable images, and not a known binary type
    /// (or a known type with the wrong header); they cannot be checked and fail the audit
    #[serde(default)]
    pub uncheckable: SkipClass,
    /// Rebuild side: nested `.git` folders, which fail the audit
    #[serde(default)]
    pub nested_git: SkipClass,
    /// Rebuild side: archives (by name or by header), which cannot be checked and fail the audit
    #[serde(default)]
    pub archive: SkipClass,
    /// Rebuild side: a root `.git` that is not a plain git folder, which fails the audit
    #[serde(default)]
    pub root_git: SkipClass,
}

impl SideCoverage {
    /// The failure lines for a rebuild side: one per skip class that is not allowed there
    #[must_use]
    pub fn rebuild_failures(&self) -> Vec<String> {
        let mut out = Vec::new();
        let mut line = |label: &str, class: &SkipClass, hint: &str| {
            if class.count > 0 {
                out.push(format!(
                    "rebuild not fully checked: {} file(s) {label}{hint}, for example {}",
                    class.count,
                    class.examples.join(", ")
                ));
            }
        };

        line("over the size limit", &self.too_large, "");
        line("with binary content in a text file", &self.binary, "");
        line("beyond the total size cap", &self.truncated_by_cap, "");
        line("that are symlinks or special files", &self.symlink, "");
        line("that could not be read", &self.unreadable, "");
        line(
            "images that could not be decoded",
            &self.unreadable_image,
            "",
        );
        line(
            "images not checked",
            &self.image_budget_exhausted,
            ": image check ran out of time; re-run `can-opener audit` on a less loaded machine",
        );
        line(
            "that cannot be checked (not text, not a decodable image, not a known binary type)",
            &self.uncheckable,
            "",
        );
        line(
            "that are archives",
            &self.archive,
            " (archives cannot be checked; ship sources instead)",
        );
        line(
            "root `.git` folders that are not a plain git folder",
            &self.root_git,
            " (remove it before auditing)",
        );
        line(
            "nested `.git` folders (remove them before auditing)",
            &self.nested_git,
            "",
        );
        line(
            "installed dependency folders",
            &self.excluded_dirs,
            " (remove installed dependencies before auditing)",
        );

        out
    }
}

/// Coverage of both sides
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Coverage {
    /// The original's material
    pub original: SideCoverage,
    /// The rebuild
    pub rebuild: SideCoverage,
}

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
    /// Folders skipped by name, relative to the root
    pub skipped_dirs: Vec<String>,
    /// Symlinks and other non-regular entries, never read, relative to the root
    pub skipped_links: Vec<String>,
    /// Rebuild side: `.git` entries below the root, which are walked and fail the audit
    pub nested_git: Vec<String>,
}

/// Whether the rebuild folder `entry` holds installed dependencies or caches
fn installed_dir(entry: &ignore::DirEntry) -> bool {
    let name = entry.file_name().to_string_lossy().to_ascii_lowercase();

    match name.as_str() {
        "node_modules" | ".venv" | "__pycache__" => true,
        "target" => entry
            .path()
            .parent()
            .is_some_and(|parent| parent.join("Cargo.toml").is_file()),
        _ => false,
    }
}

/// List the regular files under `root`; a missing root is an empty tree
///
/// On the original's side dependency and generated folders are skipped by the same rules as the
/// leak check. On the rebuild's side only the root `.git` is skipped (a nested one is walked and
/// listed in [`Walked::nested_git`]), and folders of installed
/// dependencies (`node_modules`, `.venv`, `__pycache__`, and `target` beside a `Cargo.toml`)
/// are listed in [`Walked::skipped_dirs`] without being read, for the caller to fail. Nothing is
/// followed
///
/// # Errors
///
/// Returns an I/O error when a folder cannot be read
pub fn walk(root: &Path, side: Side) -> Result<Walked> {
    let mut walked = Walked::default();

    if std::fs::symlink_metadata(root).is_err() {
        return Ok(walked);
    }

    let skipped = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen = Arc::clone(&skipped);
    let base = root.to_path_buf();
    let builder = ignore::WalkBuilder::new(root)
        .standard_filters(false)
        .follow_links(false)
        .sort_by_file_path(Ord::cmp)
        .filter_entry(move |entry| {
            if entry.depth() == 0 || !entry.file_type().is_some_and(|kind| kind.is_dir()) {
                return true;
            }

            // Only the root `.git` is left out; a nested one is walked and fails the audit
            let git = entry.file_name() == ".git" && entry.depth() == 1;
            let skip = match side {
                Side::Original => excluded_dir(entry.file_name(), entry.depth()),
                Side::Rebuild => git || installed_dir(entry),
            };

            // A rebuild's `.git` is the one folder left out without a record
            if skip && !(side == Side::Rebuild && git) {
                let rel = entry
                    .path()
                    .strip_prefix(&base)
                    .unwrap_or_else(|_| entry.path())
                    .to_string_lossy()
                    .replace('\\', "/");

                seen.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .push(rel);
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

        let rel = entry
            .path()
            .strip_prefix(root)
            .unwrap_or_else(|_| entry.path())
            .to_string_lossy()
            .replace('\\', "/");

        if side == Side::Rebuild && entry.depth() > 1 && entry.file_name() == ".git" {
            walked.nested_git.push(rel.clone());
        }

        if kind.is_dir() {
            continue;
        }

        if !kind.is_file() {
            walked.skipped_links.push(rel);

            continue;
        }

        let Ok(meta) = entry.metadata() else {
            continue;
        };

        if rel == PROVENANCE_FILE {
            continue;
        }

        walked.files.push(Entry {
            rel,
            path: entry.path().to_path_buf(),
            size: meta.len(),
        });
    }

    walked.skipped_dirs.clone_from(
        &skipped
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    walked.skipped_dirs.sort();

    Ok(walked)
}

/// What reading one file gave
#[derive(Debug, PartialEq, Eq)]
pub enum Read {
    /// Text, decoded lossily when `lossy`
    Text {
        /// The content
        text: String,
        /// Whether the bytes were not valid UTF-8
        lossy: bool,
    },
    /// Over the size limit
    TooLarge,
    /// Binary content
    Binary,
    /// Could not be opened or read (a link swapped in, a vanished file)
    Unreadable,
}

/// Read a file as text without following a symlink, up to `limit` bytes
///
/// With `sniff_only` a NUL byte counts as binary only in the first 8 KB (the original's side);
/// otherwise anywhere in the file does
#[must_use]
pub fn read_file(entry: &Entry, limit: u64, sniff_only: bool) -> Read {
    if entry.size > limit {
        return Read::TooLarge;
    }

    let Some(bytes) = read_bytes(entry, limit) else {
        // A file that grew past the limit after the listing is too large; any other failure is
        // an unreadable file
        return if std::fs::symlink_metadata(&entry.path).is_ok_and(|meta| meta.len() > limit) {
            Read::TooLarge
        } else {
            Read::Unreadable
        };
    };
    let window = if sniff_only { SNIFF_BYTES } else { bytes.len() };

    if bytes.iter().take(window).any(|byte| *byte == 0) {
        return Read::Binary;
    }

    match String::from_utf8(bytes) {
        Ok(text) => Read::Text { text, lossy: false },
        Err(err) => Read::Text {
            text: String::from_utf8_lossy(err.as_bytes()).into_owned(),
            lossy: true,
        },
    }
}

/// Read a file as text without following a symlink
///
/// `None` when the file is too large, binary (a NUL in the first 8 KB), or unreadable. Text
/// that is not UTF-8 is decoded lossily
#[must_use]
pub fn read_text(entry: &Entry) -> Option<String> {
    match read_file(entry, MAX_FILE_BYTES, true) {
        Read::Text { text, .. } => Some(text),
        _ => None,
    }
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

/// Hex SHA-256 of a file, read in chunks without following a symlink; `None` when the file
/// cannot be read, so no placeholder can collide with another file's hash
#[must_use]
pub fn hash_entry(entry: &Entry) -> Option<String> {
    use sha2::Digest as _;
    use std::fmt::Write as _;

    let mut file = open_nofollow(&entry.path).ok()?;
    let mut hasher = sha2::Sha256::new();
    let mut chunk = vec![0_u8; 64 * 1024];

    loop {
        match file.read(&mut chunk) {
            Ok(0) => break,
            Ok(read) => hasher.update(&chunk[..read]),
            Err(_) => return None,
        }
    }

    Some(
        hasher
            .finalize()
            .iter()
            .fold(String::with_capacity(64), |mut hex, byte| {
                let _ = write!(hex, "{byte:02x}");
                hex
            }),
    )
}

/// Why the rebuild's root `.git` cannot be left out of the audit, if it cannot
///
/// A normal git folder holds a `HEAD` file and no file over 1 MB outside `objects/`. A `.git`
/// that is a file, a link, or a place to stash a payload fails
#[must_use]
pub fn root_git_problem(root: &Path) -> Option<String> {
    const MAX_OUTSIDE_OBJECTS: u64 = 1024 * 1024;

    let git = root.join(".git");
    let Ok(meta) = std::fs::symlink_metadata(&git) else {
        return None;
    };

    if !meta.is_dir() {
        return Some("it is not a folder".to_owned());
    }

    if !std::fs::symlink_metadata(git.join("HEAD")).is_ok_and(|head| head.is_file()) {
        return Some("it has no HEAD file".to_owned());
    }

    let mut pending = vec![git.clone()];

    while let Some(dir) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            return Some("it cannot be read".to_owned());
        };

        for entry in entries.filter_map(std::result::Result::ok) {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else {
                return Some("it cannot be read".to_owned());
            };

            if meta.is_dir() {
                if !(dir == git && entry.file_name() == "objects") {
                    pending.push(path);
                }
            } else if meta.is_file() && meta.len() > MAX_OUTSIDE_OBJECTS {
                return Some("it holds a file over 1 MB outside objects".to_owned());
            }
        }
    }

    None
}

/// Whether source text is minified or generated, so a comparison would only see tooling output
///
/// Used on the original's side only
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

/// The text files of a tree and what was left unread
#[derive(Debug, Default)]
pub struct Tree {
    /// `(relative path, text)`
    pub files: Vec<(String, String)>,
    /// What was read and what was not
    pub coverage: SideCoverage,
}

/// Text files of a tree
///
/// The original's side leaves out lockfiles, minified bundles, and generated files, files over
/// 2 MB, and binary files, and stops at 64 MB; every skip is recorded. The rebuild's side reads
/// everything up to 8 MB per file and 128 MB in all, and every file it cannot read is recorded
/// in a class that fails the audit
///
/// # Errors
///
/// Returns an I/O error when a folder cannot be read
pub fn read_tree(root: &Path, side: Side) -> Result<Tree> {
    let walked = walk(root, side)?;
    let original = side == Side::Original;
    let (file_limit, tree_limit) = if original {
        (MAX_FILE_BYTES, MAX_TREE_BYTES)
    } else {
        (MAX_REBUILD_FILE_BYTES, MAX_REBUILD_TREE_BYTES)
    };
    let mut tree = Tree::default();
    let cov = &mut tree.coverage;
    let mut total = 0_usize;

    cov.files_seen = walked.files.len() + walked.skipped_links.len();

    for link in &walked.skipped_links {
        cov.symlink.add(link);
    }

    for dir in &walked.skipped_dirs {
        cov.excluded_dirs.add(dir);
    }

    for dir in &walked.nested_git {
        cov.nested_git.add(dir);
    }

    if !original && root_git_problem(root).is_some() {
        cov.root_git.add(".git");
    }

    for entry in &walked.files {
        if original && excluded_file(entry.rel.rsplit('/').next().unwrap_or(&entry.rel)) {
            cov.machine_written.add(&entry.rel);

            continue;
        }

        // Raster images go through the image check, not the text check
        if super::assets::is_image(&entry.rel) && !entry.rel.to_ascii_lowercase().ends_with(".svg")
        {
            continue;
        }

        // An archive cannot be looked inside, so one in the rebuild fails whatever it is named
        if !original && archive_like(entry) {
            cov.archive.add(&entry.rel);

            continue;
        }

        if total > tree_limit {
            cov.truncated_by_cap.add(&entry.rel);

            continue;
        }

        match read_file(entry, file_limit, original) {
            Read::Text { text, lossy } => {
                if original && machine_written(&entry.rel, &text) {
                    cov.machine_written.add(&entry.rel);

                    continue;
                }

                if lossy {
                    cov.non_utf8_decoded_lossily.add(&entry.rel);
                }

                total = total.saturating_add(text.len());
                cov.files_read += 1;
                tree.files.push((entry.rel.clone(), text));
            }
            Read::Unreadable => cov.unreadable.add(&entry.rel),
            Read::TooLarge if original => cov.too_large.add(&entry.rel),
            Read::Binary if original => cov.binary.add(&entry.rel),
            // Images are read by the image check. A known binary type with the right header is
            // listed (the exact-match check covers it); any other file that is not named like
            // text cannot be checked and fails
            Read::TooLarge | Read::Binary if !is_text_name(&entry.rel) => {
                if super::assets::is_image(&entry.rel) {
                    continue;
                }

                if known_binary_header(entry) {
                    cov.known_binary.add(&entry.rel);
                } else {
                    cov.uncheckable.add(&entry.rel);
                }
            }
            Read::TooLarge => cov.too_large.add(&entry.rel),
            Read::Binary => cov.binary.add(&entry.rel),
        }
    }

    Ok(tree)
}

#[cfg(test)]
mod tests {
    use super::{Side, machine_written, read_text, read_tree, walk};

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

        let walked = walk(dir.path(), Side::Original).unwrap();
        let names: Vec<&str> = walked.files.iter().map(|file| file.rel.as_str()).collect();

        assert_eq!(names, ["a.txt"]);
        assert_eq!(walked.skipped_links.len(), 2);

        // Even a listed entry that is swapped for a link before the read is refused
        let swapped = walked.files[0].clone();

        std::fs::remove_file(&swapped.path).unwrap();
        std::os::unix::fs::symlink(secret.path().join("outside.txt"), &swapped.path).unwrap();

        assert!(read_text(&swapped).is_none());
    }

    #[test]
    fn the_original_skips_dependency_folders_and_binaries_and_records_them() {
        let dir = tempfile::tempdir().unwrap();

        std::fs::create_dir_all(dir.path().join("node_modules/x")).unwrap();
        std::fs::create_dir_all(dir.path().join("src")).unwrap();
        std::fs::write(dir.path().join("node_modules/x/i.js"), "a").unwrap();
        std::fs::write(dir.path().join("src/m.js"), "b").unwrap();
        std::fs::write(dir.path().join("src/bin.dat"), [0_u8, 1, 2]).unwrap();
        std::fs::write(dir.path().join("yarn.lock"), "x").unwrap();
        std::fs::write(dir.path().join("PROVENANCE.md"), "x").unwrap();

        let tree = read_tree(dir.path(), Side::Original).unwrap();

        assert_eq!(tree.files, [("src/m.js".to_owned(), "b".to_owned())]);
        assert_eq!(tree.coverage.excluded_dirs.examples, ["node_modules"]);
        assert_eq!(tree.coverage.binary.examples, ["src/bin.dat"]);
        assert_eq!(tree.coverage.machine_written.examples, ["yarn.lock"]);
    }

    #[test]
    fn the_rebuild_is_read_whole_except_git() {
        let dir = tempfile::tempdir().unwrap();

        for folder in ["vendor", "dist", "build", "target", ".git"] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
            std::fs::write(dir.path().join(folder).join("f.js"), "x").unwrap();
        }

        std::fs::write(dir.path().join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(dir.path().join("a.min.js"), "y").unwrap();
        std::fs::write(dir.path().join("yarn.lock"), "z").unwrap();
        std::fs::write(dir.path().join("PROVENANCE.md"), "x").unwrap();

        let tree = read_tree(dir.path(), Side::Rebuild).unwrap();
        let names: Vec<&str> = tree.files.iter().map(|(path, _)| path.as_str()).collect();

        assert_eq!(
            names,
            [
                "a.min.js",
                "build/f.js",
                "dist/f.js",
                "target/f.js",
                "vendor/f.js",
                "yarn.lock"
            ]
        );
        assert_eq!(tree.coverage.rebuild_failures(), Vec::<String>::new());
    }

    #[test]
    fn installed_dependency_folders_in_the_rebuild_are_listed_and_fail() {
        let dir = tempfile::tempdir().unwrap();

        for folder in [
            "node_modules/x",
            ".venv/lib",
            "pkg/__pycache__",
            "sub/target",
        ] {
            std::fs::create_dir_all(dir.path().join(folder)).unwrap();
        }

        std::fs::write(dir.path().join("sub/Cargo.toml"), "[package]").unwrap();
        std::fs::write(dir.path().join("node_modules/x/i.js"), "a").unwrap();

        let tree = read_tree(dir.path(), Side::Rebuild).unwrap();
        let failures = tree.coverage.rebuild_failures();

        assert_eq!(tree.coverage.excluded_dirs.count, 4);
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].contains("remove installed dependencies"));
        assert_eq!(tree.files.len(), 1);
        assert_eq!(tree.files[0].0, "sub/Cargo.toml");
    }

    #[test]
    fn rebuild_files_that_cannot_be_read_as_text_fail_by_class() {
        let dir = tempfile::tempdir().unwrap();

        // A NUL deep inside a text file, past the 8 KB the original's sniff looks at
        let mut hidden = "a".repeat(20_000).into_bytes();

        hidden.push(0);
        std::fs::write(dir.path().join("copy.js"), &hidden).unwrap();
        std::fs::write(dir.path().join("font.woff2"), b"wOF2\0\0\0\0").unwrap();
        std::fs::write(dir.path().join("blob.dat"), [0_u8, 1, 2]).unwrap();
        std::fs::write(dir.path().join("fake.wasm"), [0_u8, 1, 2, 3]).unwrap();
        std::fs::write(
            dir.path().join("big.json"),
            vec![b'a'; usize::try_from(super::MAX_REBUILD_FILE_BYTES).unwrap() + 1],
        )
        .unwrap();
        std::fs::write(dir.path().join("latin.txt"), [b'c', b'a', b'f', 0xe9]).unwrap();

        let tree = read_tree(dir.path(), Side::Rebuild).unwrap();
        let cov = &tree.coverage;

        assert_eq!(cov.binary.examples, ["copy.js"]);
        assert_eq!(cov.too_large.examples, ["big.json"]);
        assert_eq!(cov.known_binary.examples, ["font.woff2"]);
        assert_eq!(cov.uncheckable.examples, ["blob.dat", "fake.wasm"]);
        assert_eq!(cov.non_utf8_decoded_lossily.examples, ["latin.txt"]);
        assert_eq!(tree.files.len(), 1);

        let failures = cov.rebuild_failures().join("\n");

        assert!(failures.contains("binary content"), "{failures}");
        assert!(failures.contains("size limit"), "{failures}");
        assert!(!failures.contains("latin"), "{failures}");
        assert!(!failures.contains("font"), "{failures}");
        assert!(failures.contains("cannot be checked"), "{failures}");
    }

    #[test]
    fn archives_fail_by_name_or_by_header_and_are_not_known_binaries() {
        let dir = tempfile::tempdir().unwrap();
        let mut tar = vec![0_u8; 300];

        tar[257..262].copy_from_slice(b"ustar");
        std::fs::write(dir.path().join("a.zip"), b"PK\x03\x04\0\0\0\0").unwrap();
        std::fs::write(dir.path().join("b.tar.gz"), [0x1f_u8, 0x8b, 8, 0, 0]).unwrap();
        std::fs::write(dir.path().join("c.tgz"), [0x1f_u8, 0x8b, 8, 0, 0]).unwrap();
        std::fs::write(dir.path().join("d.tar"), &tar).unwrap();
        std::fs::write(dir.path().join("renamed.dat"), b"PK\x03\x04\0\0\0\0").unwrap();
        std::fs::write(dir.path().join("e.7z"), [1_u8, 2, 3]).unwrap();

        let tree = read_tree(dir.path(), Side::Rebuild).unwrap();
        let cov = &tree.coverage;

        assert_eq!(cov.archive.count, 6, "{:?}", cov.archive);
        assert_eq!(cov.known_binary.count, 0);
        assert_eq!(cov.uncheckable.count, 0);

        let failures = cov.rebuild_failures().join("\n");

        assert!(
            failures.contains("archives cannot be checked; ship sources instead"),
            "{failures}"
        );

        // The original's side does not record archives
        let original = read_tree(dir.path(), Side::Original).unwrap();

        assert_eq!(original.coverage.archive.count, 0);
    }

    #[test]
    fn known_binary_headers_are_strict() {
        let dir = tempfile::tempdir().unwrap();
        let write =
            |name: &str, bytes: &[u8]| std::fs::write(dir.path().join(name), bytes).unwrap();

        write("ok.woff", b"wOFF\0\0");
        write("ok.woff2", b"wOF2\0\0");
        write("ok.ttf", &[0, 1, 0, 0, 9]);
        write("ok2.ttf", b"true\0");
        write("ok.otf", b"OTTO\0");
        write("ok.wasm", b"\0asm\x01\0\0\0");
        write("ok.pdf", b"%PDF-1.7\0");
        write("bad1.woff", b"wOF2\0\0");
        write("bad2.woff2", b"wOFF\0\0");
        write("bad.ttf", b"\0\x01\0\x01");
        write("bad.otf", b"OTT\0\0");
        write("bad.wasm", b"\0asn");
        write("bad.pdf", b"%PDF\0\0\0");

        let tree = read_tree(dir.path(), Side::Rebuild).unwrap();
        let cov = &tree.coverage;
        let mut known = cov.known_binary.examples.clone();

        known.sort();

        assert_eq!(
            known,
            [
                "ok.otf", "ok.pdf", "ok.ttf", "ok.wasm", "ok.woff", "ok.woff2", "ok2.ttf"
            ]
        );
        assert_eq!(
            cov.uncheckable.examples,
            [
                "bad.otf",
                "bad.pdf",
                "bad.ttf",
                "bad.wasm",
                "bad1.woff",
                "bad2.woff2"
            ]
        );
    }

    #[test]
    fn a_hash_of_an_unreadable_file_is_none() {
        let dir = tempfile::tempdir().unwrap();
        let entry = super::Entry {
            rel: "gone".to_owned(),
            path: dir.path().join("gone"),
            size: 9,
        };

        assert!(super::hash_entry(&entry).is_none());
    }

    #[test]
    fn the_root_git_must_be_a_plain_git_folder() {
        use super::root_git_problem;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        assert!(root_git_problem(root).is_none());

        // A file, not a folder
        std::fs::write(root.join(".git"), "gitdir: ../elsewhere").unwrap();
        assert!(root_git_problem(root).is_some());
        std::fs::remove_file(root.join(".git")).unwrap();

        // No HEAD
        std::fs::create_dir_all(root.join(".git/objects/pack")).unwrap();
        assert!(root_git_problem(root).is_some());

        std::fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").unwrap();
        assert!(root_git_problem(root).is_none());

        // A large pack under objects is normal, a large file elsewhere is not
        std::fs::write(
            root.join(".git/objects/pack/p.pack"),
            vec![1_u8; 2 * 1024 * 1024],
        )
        .unwrap();
        assert!(root_git_problem(root).is_none());
        std::fs::write(root.join(".git/payload.bin"), vec![1_u8; 2 * 1024 * 1024]).unwrap();
        assert!(root_git_problem(root).is_some());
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
