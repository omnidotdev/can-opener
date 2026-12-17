//! In-memory overlay of a project tree
//!
//! Every step reads and writes through a [`Workspace`], so the full pipeline can run
//! without touching disk and render one combined diff for `--dry-run`

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use globset::{Glob, GlobSet, GlobSetBuilder};
use ignore::WalkBuilder;

/// Files larger than this are treated as binary
const MAX_TEXT_BYTES: u64 = 2 * 1024 * 1024;

/// Directories never walked, even without a `.gitignore`
const SKIP_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".direnv",
];

/// A single pending file change
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Change {
    pub path: PathBuf,
    pub before: Option<String>,
    pub after: Option<String>,
}

impl Change {
    pub const fn label(&self) -> &'static str {
        match (&self.before, &self.after) {
            (None, Some(_)) => "create",
            (Some(_) | None, None) => "delete",
            (Some(_), Some(_)) => "modify",
        }
    }
}

/// Notes a step reports after running
#[derive(Debug, Default)]
pub struct StepReport {
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
}

impl StepReport {
    pub fn note(&mut self, msg: impl Into<String>) {
        self.notes.push(msg.into());
    }

    pub fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }
}

/// Overlay of pending writes and deletes on top of a project directory
#[derive(Debug)]
pub struct Workspace {
    root: PathBuf,
    base: BTreeSet<PathBuf>,
    overlay: BTreeMap<PathBuf, Option<String>>,
}

impl Workspace {
    /// Walk `root` (respecting `.gitignore`) and open an empty overlay on it.
    pub fn open(root: &Path) -> Result<Self> {
        let mut base = BTreeSet::new();
        let walker = WalkBuilder::new(root)
            .hidden(false)
            .git_ignore(true)
            .git_exclude(true)
            .git_global(false)
            .require_git(false)
            .parents(false)
            .filter_entry(|entry| {
                let is_dir = entry.file_type().is_some_and(|t| t.is_dir());
                !(is_dir && SKIP_DIRS.contains(&entry.file_name().to_string_lossy().as_ref()))
            })
            .build();

        for entry in walker {
            let entry = entry.context("failed to walk project")?;
            if !entry.file_type().is_some_and(|t| t.is_file()) {
                continue;
            }
            if let Ok(rel) = entry.path().strip_prefix(root) {
                base.insert(rel.to_path_buf());
            }
        }

        Ok(Self {
            root: root.to_path_buf(),
            base,
            overlay: BTreeMap::new(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Every file currently in the workspace, sorted
    pub fn files(&self) -> Vec<PathBuf> {
        let mut files: BTreeSet<PathBuf> = self.base.clone();
        for (path, content) in &self.overlay {
            if content.is_some() {
                files.insert(path.clone());
            } else {
                files.remove(path);
            }
        }
        files.into_iter().collect()
    }

    pub fn exists(&self, path: &Path) -> bool {
        self.overlay
            .get(path)
            .map_or_else(|| self.base.contains(path), Option::is_some)
    }

    /// Read a text file, `None` when it is missing, binary, or too large
    pub fn read(&self, path: &Path) -> Option<String> {
        match self.overlay.get(path) {
            Some(content) => content.clone(),
            None if self.base.contains(path) => read_text(&self.root.join(path)),
            None => None,
        }
    }

    pub fn write(&mut self, path: impl Into<PathBuf>, content: String) {
        let path = path.into();
        let unchanged = self.base.contains(&path)
            && read_text(&self.root.join(&path)).as_deref() == Some(content.as_str());
        if unchanged {
            self.overlay.remove(&path);
        } else {
            self.overlay.insert(path, Some(content));
        }
    }

    pub fn delete(&mut self, path: &Path) {
        if self.base.contains(path) {
            self.overlay.insert(path.to_path_buf(), None);
        } else {
            self.overlay.remove(path);
        }
    }

    /// Paths deleted so far (used to scrub them from history too)
    pub fn deleted(&self) -> Vec<PathBuf> {
        self.overlay
            .iter()
            .filter(|(path, content)| content.is_none() && self.base.contains(*path))
            .map(|(path, _)| path.clone())
            .collect()
    }

    /// Pending changes relative to disk
    pub fn changes(&self) -> Vec<Change> {
        self.overlay
            .iter()
            .filter_map(|(path, after)| {
                let before = if self.base.contains(path) {
                    read_text(&self.root.join(path))
                } else {
                    None
                };
                if before.is_none() && after.is_none() && !self.base.contains(path) {
                    return None;
                }
                Some(Change {
                    path: path.clone(),
                    before,
                    after: after.clone(),
                })
            })
            .collect()
    }

    /// Write every pending change to disk.
    pub fn apply(&self) -> Result<()> {
        for (path, content) in &self.overlay {
            let full = self.root.join(path);
            match content {
                Some(text) => {
                    if let Some(parent) = full.parent() {
                        fs::create_dir_all(parent)
                            .with_context(|| format!("failed to create {}", parent.display()))?;
                    }
                    fs::write(&full, text)
                        .with_context(|| format!("failed to write {}", full.display()))?;
                }
                None => {
                    if full.exists() {
                        fs::remove_file(&full)
                            .with_context(|| format!("failed to delete {}", full.display()))?;
                    }
                }
            }
        }
        Ok(())
    }
}

/// Read a file as UTF-8 text, `None` for binary, oversized, or unreadable files
pub fn read_text(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_TEXT_BYTES {
        return None;
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    fs::File::open(path).ok()?.read_to_end(&mut bytes).ok()?;
    text_from_bytes(bytes)
}

/// Decode bytes as text, `None` when they look binary
pub fn text_from_bytes(bytes: Vec<u8>) -> Option<String> {
    if bytes.iter().take(8000).any(|b| *b == 0) {
        return None;
    }
    String::from_utf8(bytes).ok()
}

/// Build a glob set where each pattern also matches everything beneath it.
pub fn glob_set(patterns: &[String]) -> Result<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    for pattern in patterns {
        let trimmed = pattern.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty() {
            continue;
        }
        builder.add(Glob::new(trimmed).with_context(|| format!("invalid glob: {pattern}"))?);
        builder.add(
            Glob::new(&format!("{trimmed}/**"))
                .with_context(|| format!("invalid glob: {pattern}"))?,
        );
    }
    builder.build().context("failed to build glob set")
}

/// Lockfiles and other machine-written files never worth scanning
pub fn is_lockfile(path: &Path) -> bool {
    matches!(
        path.file_name().and_then(|n| n.to_str()),
        Some(
            "Cargo.lock"
                | "bun.lock"
                | "bun.lockb"
                | "package-lock.json"
                | "yarn.lock"
                | "pnpm-lock.yaml"
                | "poetry.lock"
                | "uv.lock"
                | "Gemfile.lock"
                | "composer.lock"
                | "go.sum"
                | "flake.lock"
        )
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn overlay_tracks_changes() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("a.txt"), "hello").unwrap();
        fs::write(dir.path().join("b.txt"), "bye").unwrap();

        let mut ws = Workspace::open(dir.path()).unwrap();
        ws.write("a.txt", "hello".into());
        ws.write("c.txt", "new".into());
        ws.delete(Path::new("b.txt"));

        let files = ws.files();
        assert_eq!(files, vec![PathBuf::from("a.txt"), PathBuf::from("c.txt")]);

        let changes = ws.changes();
        assert_eq!(changes.len(), 2);
        assert_eq!(ws.deleted(), vec![PathBuf::from("b.txt")]);

        ws.apply().unwrap();
        assert!(!dir.path().join("b.txt").exists());
        assert_eq!(fs::read_to_string(dir.path().join("c.txt")).unwrap(), "new");
    }

    #[test]
    fn respects_gitignore_and_skips_vendor_dirs() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(dir.path().join("ignored.txt"), "x").unwrap();
        fs::create_dir(dir.path().join("node_modules")).unwrap();
        fs::write(dir.path().join("node_modules/x.js"), "x").unwrap();
        fs::write(dir.path().join("kept.txt"), "x").unwrap();

        let ws = Workspace::open(dir.path()).unwrap();
        assert_eq!(
            ws.files(),
            vec![PathBuf::from(".gitignore"), PathBuf::from("kept.txt")]
        );
    }
}
