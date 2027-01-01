//! Tools the Study agent uses to read a source tree and write the raw spec
//!
//! Reads are confined to one root: absolute paths and `..` are rejected, and any symlink on the
//! way (or at the target) is refused outright, so nothing can point outside the root

use std::fmt::Write as _;
use std::io::{BufRead as _, Read as _, Seek as _, SeekFrom};
use std::path::{Component, Path, PathBuf};

use base64::Engine as _;
use regex::RegexBuilder;
use serde_json::{Value, json};

use crate::agent::{Tool, ToolOutput};
use crate::model::ToolSpec;
use crate::stages::spec::SECTIONS;
use crate::util::write_bytes_atomic;

/// Most entries one `list_dir` returns
const MAX_ENTRIES: usize = 2_000;

/// Most bytes of text one `read_file` or `write_spec_section` call carries
const MAX_BYTES: usize = 200 * 1024;

/// Most lines one `read_file` returns when no limit is given
const DEFAULT_LINES: usize = 2_000;

/// Most hits one `grep` returns
const MAX_HITS: usize = 200;

/// Longest hit line, in characters
const MAX_HIT_CHARS: usize = 300;

/// Bytes sniffed for NUL to detect binary files
const SNIFF_BYTES: usize = 8 * 1024;

/// Largest file `grep` scans
const MAX_GREP_FILE: u64 = 4 * 1024 * 1024;

/// Most bytes `read_file` scans through one file
const MAX_SCAN_BYTES: u64 = 64 * 1024 * 1024;

/// Most files `grep` reads in one call
const MAX_GREP_FILES: usize = 20_000;

/// Most bytes `grep` reads in one call
const MAX_GREP_TOTAL: u64 = 64 * 1024 * 1024;

/// Largest image `view_image` sends (base64 grows it by a third, and providers cap it at 5 MB)
const MAX_IMAGE_BYTES: u64 = 3 * 1024 * 1024;

/// Compiled regex size limit
const REGEX_LIMIT: usize = 1024 * 1024;

/// The study tools for a source root and a raw-spec folder
#[must_use]
pub fn repo_tools(source: PathBuf, raw_spec: PathBuf) -> Vec<Box<dyn Tool>> {
    vec![
        Box::new(ListDir {
            root: source.clone(),
        }),
        Box::new(ReadFile {
            root: source.clone(),
        }),
        Box::new(Grep {
            root: source,
            max_files: MAX_GREP_FILES,
            max_total: MAX_GREP_TOTAL,
        }),
        Box::new(WriteSpecSection::new(raw_spec, "the raw spec")),
    ]
}

/// The study tools for a folder of collected material: [`repo_tools`] plus image viewing
#[must_use]
pub fn folder_tools(source: PathBuf, raw_spec: PathBuf) -> Vec<Box<dyn Tool>> {
    let mut tools = repo_tools(source.clone(), raw_spec);

    tools.push(Box::new(ViewImage { root: source }));
    tools
}

/// The tool that writes raw spec sections into `raw_spec`
#[must_use]
pub(crate) fn spec_writer(dir: PathBuf, subject: &'static str) -> Box<dyn Tool> {
    Box::new(WriteSpecSection::new(dir, subject))
}

/// Resolve `relative` under `root`, refusing absolute paths, `..`, `.git`, and symlinks
fn resolve(root: &Path, relative: &str) -> Result<PathBuf, String> {
    let mut path = root.to_path_buf();

    // The root itself must be a real directory, or every check below would be moot
    match std::fs::symlink_metadata(root) {
        Ok(meta) if meta.file_type().is_symlink() => {
            return Err("the source root is a symlink, which is refused".to_owned());
        }
        Ok(_) => {}
        Err(err) => return Err(format!("cannot access the source root: {err}")),
    }

    for component in Path::new(relative).components() {
        match component {
            Component::CurDir => {}
            Component::Normal(part) => {
                if part.eq_ignore_ascii_case(".git") {
                    return Err(format!(
                        "`{relative}` is inside the version control folder, which is not available"
                    ));
                }

                path.push(part);

                match std::fs::symlink_metadata(&path) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        return Err(format!(
                            "`{relative}` goes through a symlink, which is refused"
                        ));
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        return Err(format!("`{relative}` does not exist"));
                    }
                    Err(err) => return Err(format!("cannot access `{relative}`: {err}")),
                }
            }
            Component::ParentDir => {
                return Err(format!("`{relative}` uses `..`, which is not allowed"));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(format!(
                    "`{relative}` is absolute; use a path relative to the source root"
                ));
            }
        }
    }

    Ok(path)
}

/// Path of `path` relative to `root`, with forward slashes
fn display(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .to_string_lossy()
        .replace('\\', "/")
}

/// Cut `text` to at most `max` characters
fn clip(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => text[..end].to_owned(),
        None => text.to_owned(),
    }
}

/// Cut `text` to at most `max` bytes, on a character boundary
fn clip_bytes(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());

    while !text.is_char_boundary(end) {
        end -= 1;
    }

    &text[..end]
}

pub(crate) fn schema(properties: &Value, required: &[&str]) -> Value {
    json!({
        "type": "object",
        "properties": properties,
        "required": required,
        "additionalProperties": false,
    })
}

const BINARY: &str = "this file is binary, so it cannot be read as text; skip it";

struct ListDir {
    root: PathBuf,
}

#[async_trait::async_trait]
impl Tool for ListDir {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "list_dir".to_owned(),
            description: "List the entries of a directory in the source tree, sorted by name, \
                          with type and size. Use \".\" for the root. The .git folder is skipped"
                .to_owned(),
            schema: schema(
                &json!({ "path": { "type": "string", "description": "Directory relative to the source root" } }),
                &["path"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let relative = input["path"].as_str().unwrap_or(".");
        let dir = match resolve(&self.root, relative) {
            Ok(dir) => dir,
            Err(message) => return ToolOutput::Error(message),
        };
        let entries = match std::fs::read_dir(&dir) {
            Ok(entries) => entries,
            Err(err) => return ToolOutput::Error(format!("cannot list `{relative}`: {err}")),
        };

        let mut rows: Vec<(String, &'static str, u64)> = Vec::new();

        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();

            if name == ".git" {
                continue;
            }

            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };
            let kind = if meta.file_type().is_symlink() {
                "symlink"
            } else if meta.is_dir() {
                "dir"
            } else {
                "file"
            };

            rows.push((name, kind, meta.len()));
        }

        rows.sort();

        let total = rows.len();
        let mut out = String::new();

        for (name, kind, size) in rows.into_iter().take(MAX_ENTRIES) {
            let _ = writeln!(out, "{kind}\t{size}\t{name}");
        }

        if total > MAX_ENTRIES {
            let _ = writeln!(out, "[showing {MAX_ENTRIES} of {total} entries]");
        }

        if out.is_empty() {
            out.push_str("[empty directory]\n");
        }

        ToolOutput::Text(out)
    }
}

struct ReadFile {
    root: PathBuf,
}

impl ReadFile {
    fn read(&self, relative: &str, offset: usize, limit: usize) -> Result<String, String> {
        let path = resolve(&self.root, relative)?;
        let meta = std::fs::symlink_metadata(&path).map_err(|err| err.to_string())?;

        if !meta.is_file() {
            return Err(format!("`{relative}` is not a regular file"));
        }

        let mut file = std::fs::File::open(&path).map_err(|err| format!("cannot open: {err}"))?;
        let mut head = vec![0_u8; SNIFF_BYTES];
        let got = file.read(&mut head).map_err(|err| err.to_string())?;

        if head[..got].contains(&0) {
            return Err(BINARY.to_owned());
        }

        file.seek(SeekFrom::Start(0))
            .map_err(|err| err.to_string())?;

        let mut reader = std::io::BufReader::new(file.take(MAX_SCAN_BYTES));
        let mut out = String::new();
        let mut line_number = 0_usize;
        let mut emitted = 0_usize;
        let mut buf = Vec::new();

        loop {
            buf.clear();

            if reader
                .read_until(b'\n', &mut buf)
                .map_err(|err| err.to_string())?
                == 0
            {
                break;
            }

            line_number += 1;

            let text = match std::str::from_utf8(&buf) {
                Ok(text) => text,
                // A character cut by the scan limit at the very end of the data is not binary
                Err(err) if err.error_len().is_none() && !buf.ends_with(b"\n") => {
                    std::str::from_utf8(&buf[..err.valid_up_to()]).unwrap_or_default()
                }
                Err(_) => return Err(BINARY.to_owned()),
            };

            if line_number < offset {
                continue;
            }

            if emitted >= limit {
                let _ = writeln!(
                    out,
                    "[more lines follow; continue with offset {line_number}]"
                );
                break;
            }

            let line = format!(
                "{line_number:>6}\t{}\n",
                text.trim_end_matches(['\n', '\r'])
            );

            if out.len() + line.len() > MAX_BYTES {
                if emitted == 0 {
                    let _ = writeln!(
                        out,
                        "{line_number:>6}\t{}",
                        clip_bytes(text.trim_end(), MAX_BYTES / 2)
                    );
                    out.push_str("[line cut at the size limit]\n");
                }

                let _ = writeln!(
                    out,
                    "[size limit of {} KB reached; continue with offset {}]",
                    MAX_BYTES / 1024,
                    line_number + usize::from(emitted == 0)
                );
                break;
            }

            out.push_str(&line);
            emitted += 1;
        }

        if out.is_empty() {
            out.push_str("[no lines in range]\n");
        }

        Ok(out)
    }
}

#[async_trait::async_trait]
impl Tool for ReadFile {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "read_file".to_owned(),
            description: format!(
                "Read a text file from the source tree with line numbers. Returns at most {} KB \
                 per call; use offset and limit (in lines) to page through long files. Binary \
                 files are refused",
                MAX_BYTES / 1024
            ),
            schema: schema(
                &json!({
                    "path": { "type": "string", "description": "File relative to the source root" },
                    "offset": { "type": "integer", "description": "First line to return, starting at 1" },
                    "limit": { "type": "integer", "description": "Most lines to return" },
                }),
                &["path"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let Some(relative) = input["path"].as_str() else {
            return ToolOutput::Error("path is required".to_owned());
        };
        let offset = input["offset"]
            .as_u64()
            .map_or(1, |n| usize::try_from(n.max(1)).unwrap_or(usize::MAX));
        let limit = input["limit"].as_u64().map_or(DEFAULT_LINES, |n| {
            usize::try_from(n.max(1)).unwrap_or(usize::MAX)
        });

        match self.read(relative, offset, limit) {
            Ok(text) => ToolOutput::Text(text),
            Err(message) => ToolOutput::Error(message),
        }
    }
}

struct ViewImage {
    root: PathBuf,
}

impl ViewImage {
    /// Media type and bytes of an image, with the type taken from the content, not the name
    fn read(&self, relative: &str) -> Result<(&'static str, Vec<u8>), String> {
        let path = resolve(&self.root, relative)?;
        let meta = std::fs::symlink_metadata(&path).map_err(|err| err.to_string())?;

        if !meta.is_file() {
            return Err(format!("`{relative}` is not a regular file"));
        }

        if meta.len() > MAX_IMAGE_BYTES {
            return Err(format!(
                "`{relative}` is larger than the {} MB image limit; skip it",
                MAX_IMAGE_BYTES / (1024 * 1024)
            ));
        }

        let bytes = std::fs::read(&path).map_err(|err| format!("cannot open: {err}"))?;
        let media_type = match image::guess_format(&bytes) {
            Ok(image::ImageFormat::Png) => "image/png",
            Ok(image::ImageFormat::Jpeg) => "image/jpeg",
            Ok(image::ImageFormat::Gif) => "image/gif",
            Ok(image::ImageFormat::WebP) => "image/webp",
            _ => {
                return Err(format!(
                    "`{relative}` is not a PNG, JPEG, GIF, or WebP image"
                ));
            }
        };

        Ok((media_type, bytes))
    }
}

#[async_trait::async_trait]
impl Tool for ViewImage {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "view_image".to_owned(),
            description: "Look at a PNG, JPEG, GIF, or WebP image from the source tree, such as a \
                          screenshot"
                .to_owned(),
            schema: schema(
                &json!({ "path": { "type": "string", "description": "Image relative to the source root" } }),
                &["path"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let Some(relative) = input["path"].as_str() else {
            return ToolOutput::Error("path is required".to_owned());
        };

        match self.read(relative) {
            Ok((media_type, bytes)) => ToolOutput::Blocks(vec![json!({
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": media_type,
                    "data": base64::engine::general_purpose::STANDARD.encode(bytes),
                },
            })]),
            Err(message) => ToolOutput::Error(message),
        }
    }
}

struct Grep {
    root: PathBuf,
    max_files: usize,
    max_total: u64,
}

impl Grep {
    fn search(&self, pattern: &str, path: &str, glob: Option<&str>) -> Result<String, String> {
        let regex = RegexBuilder::new(pattern)
            .size_limit(REGEX_LIMIT)
            .dfa_size_limit(REGEX_LIMIT)
            .build()
            .map_err(|err| format!("invalid pattern: {err}"))?;
        let start = resolve(&self.root, path)?;
        let mut walker = ignore::WalkBuilder::new(&start);

        walker
            .hidden(false)
            .parents(false)
            .git_global(false)
            .require_git(false)
            .follow_links(false)
            .sort_by_file_path(Ord::cmp)
            .filter_entry(|entry| entry.file_name() != ".git");

        if let Some(glob) = glob {
            let mut overrides = ignore::overrides::OverrideBuilder::new(&start);

            overrides
                .add(glob)
                .map_err(|err| format!("invalid glob: {err}"))?;
            walker.overrides(
                overrides
                    .build()
                    .map_err(|err| format!("invalid glob: {err}"))?,
            );
        }

        let mut hits: Vec<String> = Vec::new();
        let mut more = false;
        let mut scanned = 0_usize;
        let mut total = 0_u64;
        let mut exhausted = false;

        'files: for entry in walker.build().flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };

            if !meta.is_file() || meta.len() > MAX_GREP_FILE {
                continue;
            }

            if scanned >= self.max_files || total >= self.max_total {
                exhausted = true;
                break;
            }

            let Ok(bytes) = std::fs::read(entry.path()) else {
                continue;
            };

            scanned += 1;
            total += bytes.len() as u64;

            if bytes[..bytes.len().min(SNIFF_BYTES)].contains(&0) {
                continue;
            }

            let text = String::from_utf8_lossy(&bytes);
            let shown = display(&self.root, entry.path());

            for (index, line) in text.lines().enumerate() {
                if !regex.is_match(line) {
                    continue;
                }

                if hits.len() >= MAX_HITS {
                    more = true;
                    break 'files;
                }

                hits.push(clip(
                    &format!("{shown}:{}: {}", index + 1, line.trim()),
                    MAX_HIT_CHARS,
                ));
            }
        }

        let note = format!(
            "[search budget used up after {scanned} files; results are partial, narrow the path or glob]\n"
        );

        if hits.is_empty() {
            return Ok(if exhausted {
                format!("[no matches]\n{note}")
            } else {
                "[no matches]\n".to_owned()
            });
        }

        let mut out = hits.join("\n");

        out.push('\n');

        if exhausted {
            out.push_str(&note);
        }

        if more {
            let _ = writeln!(
                out,
                "[stopped at {MAX_HITS} hits; narrow the pattern or path]"
            );
        }

        Ok(out)
    }
}

#[async_trait::async_trait]
impl Tool for Grep {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "grep".to_owned(),
            description: format!(
                "Search text files under a path with a regular expression. Returns at most \
                 {MAX_HITS} hits as path:line: text. Files matched by the repository's ignore \
                 files (such as .gitignore), binary files, and very large files are skipped; \
                 a search stops after {MAX_GREP_FILES} files or {} MB read and says so",
                MAX_GREP_TOTAL / (1024 * 1024)
            ),
            schema: schema(
                &json!({
                    "pattern": { "type": "string", "description": "Regular expression" },
                    "path": { "type": "string", "description": "Directory or file to search, relative to the source root (default: the root)" },
                    "glob": { "type": "string", "description": "Only search files matching this glob, for example *.rs" },
                }),
                &["pattern"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let Some(pattern) = input["pattern"].as_str() else {
            return ToolOutput::Error("pattern is required".to_owned());
        };
        let path = input["path"].as_str().unwrap_or(".").to_owned();
        let glob = input["glob"].as_str().map(str::to_owned);
        let pattern = pattern.to_owned();
        let this = Self {
            root: self.root.clone(),
            max_files: self.max_files,
            max_total: self.max_total,
        };

        match tokio::task::spawn_blocking(move || this.search(&pattern, &path, glob.as_deref()))
            .await
        {
            Ok(Ok(text)) => ToolOutput::Text(text),
            Ok(Err(message)) => ToolOutput::Error(message),
            Err(_) => ToolOutput::Error("search failed".to_owned()),
        }
    }
}

struct WriteSpecSection {
    dir: PathBuf,
    // What the sections make up, for the tool description
    subject: &'static str,
    // Serializes append, which reads then rewrites the section
    lock: std::sync::Mutex<()>,
}

impl WriteSpecSection {
    const fn new(dir: PathBuf, subject: &'static str) -> Self {
        Self {
            dir,
            subject,
            lock: std::sync::Mutex::new(()),
        }
    }
}

#[async_trait::async_trait]
impl Tool for WriteSpecSection {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "write_spec_section".to_owned(),
            description: format!(
                "Write one section of {}. The section is one of the file names in the \
                 outline. With mode replace, the content becomes the whole section; with mode \
                 append, the content is added after what the section already holds, with a blank \
                 line between. One call carries at most {} KB, and a section holds at most {} KB \
                 in total, so write a long section in chunks: replace first, then append",
                self.subject,
                MAX_BYTES / 1024,
                MAX_BYTES / 1024
            ),
            schema: schema(
                &json!({
                    "section": { "type": "string", "enum": SECTIONS, "description": "Section file name" },
                    "mode": { "type": "string", "enum": ["replace", "append"], "description": "replace the whole section, or append to it" },
                    "content": { "type": "string", "description": "Markdown content to write or append" },
                }),
                &["section", "mode", "content"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let (Some(section), Some(content)) = (input["section"].as_str(), input["content"].as_str())
        else {
            return ToolOutput::Error("section and content are required".to_owned());
        };
        let append = match input["mode"].as_str() {
            Some("replace") => false,
            Some("append") => true,
            _ => {
                return ToolOutput::Error("mode is required: use replace or append".to_owned());
            }
        };

        if !SECTIONS.contains(&section) {
            return ToolOutput::Error(format!(
                "unknown section `{section}`; use one of {SECTIONS:?}"
            ));
        }

        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let path = self.dir.join(section);
        let existing = if append {
            match std::fs::read_to_string(&path) {
                Ok(text) => text,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(err) => return ToolOutput::Error(format!("could not read the section: {err}")),
            }
        } else {
            String::new()
        };
        let combined = if existing.trim().is_empty() {
            content.to_owned()
        } else {
            format!("{}\n\n{content}", existing.trim_end())
        };

        if combined.len() > MAX_BYTES {
            return ToolOutput::Error(if append {
                format!(
                    "the section holds {} bytes and this adds {}; the section limit is {MAX_BYTES}. Shorten the detail or move some of it to another section",
                    existing.len(),
                    content.len()
                )
            } else {
                format!(
                    "content is {} bytes; the limit is {MAX_BYTES}. Write the first part with mode replace and the rest with mode append",
                    content.len()
                )
            });
        }

        if let Err(err) = std::fs::create_dir_all(&self.dir)
            .map_err(crate::Error::from)
            .and_then(|()| write_bytes_atomic(&path, combined.as_bytes()))
        {
            return ToolOutput::Error(format!("could not write the section: {err}"));
        }

        ToolOutput::Text(format!("wrote {section} ({} bytes)", combined.len()))
    }
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::{Grep, MAX_BYTES, MAX_ENTRIES, MAX_HITS, Tool, ToolOutput, repo_tools};
    use crate::agent::Agent;
    use crate::model::mock::ScriptedProvider;

    struct Fixture {
        _dir: tempfile::TempDir,
        source: std::path::PathBuf,
        raw: std::path::PathBuf,
        tools: Vec<Box<dyn Tool>>,
    }

    #[tokio::test]
    async fn view_image_sends_images_by_content_and_stays_in_the_root() {
        let fx = fixture();
        let tools = super::folder_tools(fx.source.clone(), fx.raw.clone());
        let view = tools
            .iter()
            .find(|tool| tool.spec().name == "view_image")
            .unwrap();

        // The type comes from the content, whatever the name says
        std::fs::write(fx.source.join("shot.jpg"), b"\x89PNG\r\n\x1a\n").unwrap();
        std::fs::write(fx.source.join("fake.png"), "not an image").unwrap();
        std::fs::write(
            fx.source.join("huge.png"),
            vec![0_u8; usize::try_from(super::MAX_IMAGE_BYTES).unwrap() + 1],
        )
        .unwrap();

        let ToolOutput::Blocks(blocks) = view.call(json!({ "path": "shot.jpg" })).await else {
            panic!("expected an image");
        };

        assert_eq!(blocks[0]["source"]["media_type"], "image/png");

        for path in [
            "fake.png",
            "huge.png",
            "../raw-spec",
            "/etc/passwd",
            "src",
            "gone.png",
        ] {
            assert!(
                matches!(
                    view.call(json!({ "path": path })).await,
                    ToolOutput::Error(_)
                ),
                "{path}"
            );
        }
    }

    fn fixture() -> Fixture {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let raw = dir.path().join("raw-spec");

        std::fs::create_dir_all(source.join("src")).unwrap();
        std::fs::write(source.join("src/main.txt"), "alpha\nbeta\ngamma\n").unwrap();
        std::fs::write(source.join("top.md"), "hello widget\n").unwrap();

        let tools = repo_tools(source.clone(), raw.clone());

        Fixture {
            _dir: dir,
            source,
            raw,
            tools,
        }
    }

    async fn call(fx: &Fixture, name: &str, input: Value) -> ToolOutput {
        let tool = fx.tools.iter().find(|t| t.spec().name == name).unwrap();

        tool.call(input).await
    }

    fn text(output: ToolOutput) -> String {
        match output {
            ToolOutput::Text(text) => text,
            other => panic!("expected text, got {other:?}"),
        }
    }

    fn error(output: ToolOutput) -> String {
        match output {
            ToolOutput::Error(message) => message,
            other => panic!("expected error, got {other:?}"),
        }
    }

    #[test]
    fn every_schema_is_strict() {
        for tool in &repo_tools(".".into(), ".".into()) {
            let spec = tool.spec();

            assert_eq!(spec.schema["additionalProperties"], false, "{}", spec.name);
            assert!(
                spec.schema["required"]
                    .as_array()
                    .is_some_and(|r| !r.is_empty())
            );
        }
    }

    #[tokio::test]
    async fn tools_register_with_an_agent() {
        let fx = fixture();
        let provider = ScriptedProvider::new(Vec::new());
        let dir = tempfile::tempdir().unwrap();

        Agent::new(
            crate::run::Stage::Study,
            &provider,
            String::new(),
            fx.tools,
            crate::model::Effort::High,
            dir.path().to_path_buf(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn list_dir_sorts_and_skips_git() {
        let fx = fixture();

        std::fs::create_dir_all(fx.source.join(".git")).unwrap();
        std::fs::write(fx.source.join("a.txt"), "12345").unwrap();

        let out = text(call(&fx, "list_dir", json!({ "path": "." })).await);

        let names: Vec<&str> = out
            .lines()
            .map(|l| l.rsplit('\t').next().unwrap())
            .collect();

        assert_eq!(names, ["a.txt", "src", "top.md"]);
        assert!(!out.contains(".git"));
    }

    #[tokio::test]
    async fn list_dir_caps_entries() {
        let fx = fixture();

        for index in 0..MAX_ENTRIES + 5 {
            std::fs::write(fx.source.join(format!("f{index:05}")), "").unwrap();
        }

        let out = text(call(&fx, "list_dir", json!({ "path": "." })).await);

        assert_eq!(out.lines().count(), MAX_ENTRIES + 1);
        assert!(out.contains("showing 2000 of"));
    }

    #[tokio::test]
    async fn paths_that_escape_are_refused() {
        let fx = fixture();

        for path in ["/etc", "../x", "src/../../x", "src/.."] {
            let message = error(call(&fx, "list_dir", json!({ "path": path })).await);

            assert!(
                message.contains("not allowed") || message.contains("absolute"),
                "{path}: {message}"
            );
        }

        let message = error(call(&fx, "read_file", json!({ "path": "/etc/hostname" })).await);

        assert!(message.contains("absolute"));
        assert!(
            error(call(&fx, "read_file", json!({ "path": "nope.txt" })).await)
                .contains("does not exist")
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn symlinks_are_refused_everywhere() {
        let fx = fixture();
        let outside = tempfile::tempdir().unwrap();

        std::fs::write(outside.path().join("secret.txt"), "secret widget\n").unwrap();
        std::os::unix::fs::symlink(outside.path(), fx.source.join("escape")).unwrap();
        std::os::unix::fs::symlink(fx.source.join("top.md"), fx.source.join("inside.md")).unwrap();

        for (tool, input) in [
            ("list_dir", json!({ "path": "escape" })),
            ("read_file", json!({ "path": "escape/secret.txt" })),
            ("read_file", json!({ "path": "inside.md" })),
            ("grep", json!({ "pattern": "secret", "path": "escape" })),
        ] {
            let message = error(call(&fx, tool, input).await);

            assert!(message.contains("symlink"), "{tool}: {message}");
        }

        // A tree walk never follows or reads through a symlink either
        let found = text(call(&fx, "grep", json!({ "pattern": "secret" })).await);

        assert_eq!(found, "[no matches]\n");

        let listing = text(call(&fx, "list_dir", json!({ "path": "." })).await);

        assert!(listing.contains("symlink\t"));
    }

    #[tokio::test]
    async fn read_file_numbers_lines_and_pages() {
        let fx = fixture();

        let all = text(call(&fx, "read_file", json!({ "path": "src/main.txt" })).await);

        assert_eq!(all, "     1\talpha\n     2\tbeta\n     3\tgamma\n");

        let page = text(
            call(
                &fx,
                "read_file",
                json!({ "path": "src/main.txt", "offset": 2, "limit": 1 }),
            )
            .await,
        );

        assert!(page.starts_with("     2\tbeta\n"));
        assert!(page.contains("continue with offset 3"));

        let past = text(
            call(
                &fx,
                "read_file",
                json!({ "path": "src/main.txt", "offset": 9 }),
            )
            .await,
        );

        assert_eq!(past, "[no lines in range]\n");
    }

    #[tokio::test]
    async fn read_file_caps_output_and_refuses_binary() {
        let fx = fixture();
        let big: String = "line number x\n".repeat(30_000);

        std::fs::write(fx.source.join("big.txt"), &big).unwrap();

        let out = text(
            call(
                &fx,
                "read_file",
                json!({ "path": "big.txt", "limit": 100_000 }),
            )
            .await,
        );

        assert!(out.len() <= MAX_BYTES + 200, "{}", out.len());
        assert!(out.contains("size limit"));
        assert!(out.contains("continue with offset"));

        std::fs::write(fx.source.join("a.bin"), [1_u8, 0, 2]).unwrap();
        std::fs::write(
            fx.source.join("latin.txt"),
            [b'a', b'\n', 0xff, 0xfe, b'\n'],
        )
        .unwrap();

        assert!(error(call(&fx, "read_file", json!({ "path": "a.bin" })).await).contains("binary"));
        assert!(
            error(call(&fx, "read_file", json!({ "path": "latin.txt" })).await).contains("binary")
        );
        assert!(
            error(call(&fx, "read_file", json!({ "path": "src" })).await)
                .contains("not a regular file")
        );
    }

    #[tokio::test]
    async fn grep_finds_filters_and_truncates() {
        let fx = fixture();
        let long = format!("needle {}\n", "x".repeat(1_000));

        std::fs::write(fx.source.join("src/long.rs"), long).unwrap();
        std::fs::write(fx.source.join("a.bin"), b"needle\0binary").unwrap();

        let found = text(call(&fx, "grep", json!({ "pattern": "widget|needle" })).await);
        let lines: Vec<&str> = found.lines().collect();

        assert_eq!(lines.len(), 2, "{found}");
        assert_eq!(lines[1], "top.md:1: hello widget");
        assert!(lines[0].starts_with("src/long.rs:1: needle "));
        assert_eq!(lines[0].chars().count(), 300);

        let scoped = text(
            call(
                &fx,
                "grep",
                json!({ "pattern": "a", "path": "src", "glob": "*.txt" }),
            )
            .await,
        );

        assert!(
            scoped.lines().all(|l| l.starts_with("src/main.txt:")),
            "{scoped}"
        );
        assert_eq!(
            text(call(&fx, "grep", json!({ "pattern": "zzz" })).await),
            "[no matches]\n"
        );
        assert!(
            error(call(&fx, "grep", json!({ "pattern": "(" })).await).contains("invalid pattern")
        );
        assert!(
            error(call(&fx, "grep", json!({ "pattern": "(a{1000}){1000}" })).await)
                .contains("invalid pattern")
        );
    }

    #[tokio::test]
    async fn grep_caps_hits_and_skips_git() {
        let fx = fixture();
        let many = "hit\n".repeat(MAX_HITS + 50);

        std::fs::write(fx.source.join("many.txt"), many).unwrap();
        std::fs::create_dir_all(fx.source.join(".git")).unwrap();
        std::fs::write(fx.source.join(".git/config"), "hit\n").unwrap();

        let found = text(call(&fx, "grep", json!({ "pattern": "hit" })).await);

        assert_eq!(found.lines().count(), MAX_HITS + 1);
        assert!(found.contains("stopped at 200 hits"));
        assert!(!found.contains(".git"));
    }

    #[tokio::test]
    async fn write_spec_section_writes_overwrites_and_validates() {
        let fx = fixture();

        text(
            call(
                &fx,
                "write_spec_section",
                json!({ "section": "00-overview.md", "mode": "replace", "content": "first" }),
            )
            .await,
        );
        text(
            call(
                &fx,
                "write_spec_section",
                json!({ "section": "00-overview.md", "mode": "replace", "content": "second" }),
            )
            .await,
        );

        assert_eq!(
            std::fs::read_to_string(fx.raw.join("00-overview.md")).unwrap(),
            "second"
        );

        let bad = error(
            call(
                &fx,
                "write_spec_section",
                json!({ "section": "../evil.md", "mode": "replace", "content": "x" }),
            )
            .await,
        );

        assert!(bad.contains("unknown section"));
        assert!(!fx.raw.parent().unwrap().join("evil.md").exists());

        let big = "x".repeat(MAX_BYTES + 1);
        let message = error(
            call(
                &fx,
                "write_spec_section",
                json!({ "section": "60-ui.md", "mode": "replace", "content": big }),
            )
            .await,
        );

        assert!(message.contains("limit"));
        assert!(!fx.raw.join("60-ui.md").exists());
    }
    #[tokio::test]
    async fn git_folder_is_unreachable() {
        let fx = fixture();

        std::fs::create_dir_all(fx.source.join(".git")).unwrap();
        std::fs::write(fx.source.join(".git/config"), "url = secret\n").unwrap();

        for (tool, input) in [
            ("read_file", json!({ "path": ".git/config" })),
            ("read_file", json!({ "path": "src/.GIT/config" })),
            ("grep", json!({ "pattern": "secret", "path": ".git" })),
            ("list_dir", json!({ "path": ".git" })),
        ] {
            let message = error(call(&fx, tool, input).await);

            assert!(message.contains("version control"), "{tool}: {message}");
        }
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_symlinked_source_root_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        let link = dir.path().join("link");

        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("a.txt"), "x\n").unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();

        let tools = repo_tools(link, dir.path().join("raw"));
        let list = tools.iter().find(|t| t.spec().name == "list_dir").unwrap();

        assert!(error(list.call(json!({ "path": "." })).await).contains("source root"));
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn grep_skips_a_symlinked_file_inside_the_tree() {
        let fx = fixture();

        std::os::unix::fs::symlink(fx.source.join("top.md"), fx.source.join("inside.md")).unwrap();

        let found = text(call(&fx, "grep", json!({ "pattern": "widget" })).await);

        assert_eq!(found, "top.md:1: hello widget\n");
    }

    #[tokio::test]
    async fn grep_decodes_non_utf8_lossily() {
        let fx = fixture();

        std::fs::write(fx.source.join("latin.txt"), b"caf\xe9 needle\n").unwrap();

        let found = text(call(&fx, "grep", json!({ "pattern": "needle" })).await);

        assert!(found.starts_with("latin.txt:1: caf"), "{found}");
    }

    #[tokio::test]
    async fn grep_stops_at_its_budget_and_says_so() {
        let fx = fixture();

        for index in 0..5 {
            std::fs::write(fx.source.join(format!("f{index}.txt")), "needle\n").unwrap();
        }

        let tool = Grep {
            root: fx.source.clone(),
            max_files: 2,
            max_total: u64::MAX,
        };
        let found = text(tool.call(json!({ "pattern": "needle" })).await);

        assert_eq!(found.matches("needle").count(), 2, "{found}");
        assert!(found.contains("budget used up after 2 files"));

        let none = Grep {
            root: fx.source.clone(),
            max_files: 1,
            max_total: u64::MAX,
        };

        assert!(text(none.call(json!({ "pattern": "zzz" })).await).contains("budget used up"));
    }

    #[tokio::test]
    async fn read_file_clips_a_huge_line_on_a_char_boundary() {
        let fx = fixture();
        let line = "\u{e9}".repeat(MAX_BYTES);

        std::fs::write(fx.source.join("wide.txt"), format!("{line}\n")).unwrap();

        let out = text(call(&fx, "read_file", json!({ "path": "wide.txt" })).await);

        assert!(out.contains("line cut at the size limit"));
        assert!(out.len() <= MAX_BYTES);
    }

    #[tokio::test]
    async fn write_spec_section_appends_with_a_blank_line_and_caps_the_total() {
        let fx = fixture();
        let write = |mode: &'static str, content: String| json!({ "section": "10-features.md", "mode": mode, "content": content });

        text(
            call(
                &fx,
                "write_spec_section",
                write("append", "one\n".to_owned()),
            )
            .await,
        );
        text(
            call(
                &fx,
                "write_spec_section",
                write("append", "two\n".to_owned()),
            )
            .await,
        );

        let path = fx.raw.join("10-features.md");

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n\ntwo\n");

        let big = "x".repeat(MAX_BYTES - 5);
        let message = error(call(&fx, "write_spec_section", write("append", big)).await);

        assert!(message.contains("section limit"), "{message}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "one\n\ntwo\n");

        text(
            call(
                &fx,
                "write_spec_section",
                write("replace", "fresh".to_owned()),
            )
            .await,
        );

        assert_eq!(std::fs::read_to_string(&path).unwrap(), "fresh");

        let missing = error(
            call(
                &fx,
                "write_spec_section",
                json!({ "section": "10-features.md", "content": "x" }),
            )
            .await,
        );

        assert!(missing.contains("mode is required"));

        let spec = fx
            .tools
            .iter()
            .find(|t| t.spec().name == "write_spec_section")
            .unwrap()
            .spec();

        assert_eq!(
            spec.schema["properties"]["mode"]["enum"],
            json!(["replace", "append"])
        );
        assert!(
            spec.schema["required"]
                .as_array()
                .unwrap()
                .contains(&json!("mode"))
        );
    }
}
