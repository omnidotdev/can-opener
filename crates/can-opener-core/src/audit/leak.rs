//! Deterministic leak checks for the clean spec
//!
//! Filter rewrites the raw spec; these checks then look for what must never reach Build: code
//! blocks, long runs of text shared with the original, the original's names, and planted
//! canaries. Text is compared as normalized tokens (lowercase alphanumeric words), so spacing,
//! punctuation, and case changes do not hide a copy.
//!
//! Tokenization of running text splits on anything that is not a letter or digit and does not
//! split camelCase, so `openSource` is one token while `open_source` and `open source` are two.
//! Names are matched more loosely: a name is split into words (camelCase included) and found in
//! any separator form, so `can-opener` also catches `can opener`, `CanOpener`, `can_opener`,
//! `canopener`, and `Can.Opener`

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use regex::{Regex, RegexBuilder};

use crate::Result;
use crate::run::{Run, Stage};
use crate::stages::spec::{SECTIONS, Spec, fence_of};
use crate::target::{Target, registrable_domain};

/// Tokens in the shortest shared run that counts as copied text
pub const MIN_RUN: usize = 12;

/// Pseudo file name the reviewer notes are checked under
pub const REVIEW_FILE: &str = "REVIEW.md";

/// Most characters of an excerpt
const MAX_EXCERPT: usize = 120;

/// Most tokens of a shared run shown in an excerpt, so a finding never carries a full
/// [`MIN_RUN`]-token run of the original
const SHOWN_TOKENS: usize = MIN_RUN / 2;

/// Characters of context kept on each side of a name or canary
const CONTEXT_CHARS: usize = 30;

/// Fenced blocks with more content lines than this are code
const MAX_FENCE_LINES: usize = 3;

/// Most shared runs reported per file
const MAX_RUNS_PER_FILE: usize = 3;

/// Most spec positions kept per window hash, so a repetitive spec cannot make a scan quadratic
const MAX_POSITIONS: usize = 16;

/// Largest source file read, in bytes
pub(crate) const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Most source text read in total, in bytes
pub const MAX_CORPUS_BYTES: usize = 64 * 1024 * 1024;

/// Bytes sniffed for a NUL to detect binary files
pub(crate) const SNIFF_BYTES: usize = 8 * 1024;

/// A line longer than this marks a file as minified
pub(crate) const MAX_LINE_BYTES: usize = 5000;

/// Product of token counts up to which [`longest_common_run`] compares every pair exactly
const EXACT_LIMIT: usize = 4_000_000;

/// Base of the rolling window hash
const BASE: u64 = 0x0100_0000_01b3;

/// Folders left out of the corpus at any depth
const EXCLUDED_ANYWHERE: [&str; 2] = ["node_modules", ".git"];

/// Folders left out of the corpus only at the corpus root, since deeper they may hold source
/// (`src/build`, `lib/vendor`)
const EXCLUDED_AT_ROOT: [&str; 4] = ["vendor", "target", "dist", "build"];

/// File name prefixes (lowercase) left out of the corpus: license and notice texts are shared
/// boilerplate, not the original's expression. A file matches when its stem is the prefix or the
/// prefix is followed by a non-letter, and its extension is one of [`EXCLUDED_PREFIX_EXTENSIONS`]
/// or absent
const EXCLUDED_PREFIXES: [&str; 4] = ["license", "copying", "notice", "changelog"];

/// Extensions (lowercase) a prefix-excluded file may have
const EXCLUDED_PREFIX_EXTENSIONS: [&str; 3] = ["md", "txt", "rst"];

/// Extensions (lowercase) of files that bundlers minify; only these are dropped for a very long
/// line, so prose with a long paragraph line is still compared
const MINIFIABLE_EXTENSIONS: [&str; 7] = ["js", "mjs", "cjs", "css", "json", "map", "svg"];

/// Shortest joined name (in characters) that is also matched inside longer identifiers
const MIN_SQUASH_NAME: usize = 6;

/// Lockfile names (lowercase) left out of the corpus
const EXCLUDED_FILES: [&str; 5] = [
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "bun.lockb",
    "go.sum",
];

/// Common words that are also names of apps. A forbidden name that is exactly one of these is
/// flagged for a person to judge instead of failing the check, since the spec may use the word
/// in its ordinary sense
const GENERIC: &[&str] = &[
    "app",
    "web",
    "www",
    "api",
    "docs",
    "doc",
    "site",
    "blog",
    "cli",
    "lib",
    "core",
    "server",
    "client",
    "main",
    "home",
    "mail",
    "dev",
    "test",
    "tests",
    "tool",
    "tools",
    "code",
    "project",
    "src",
    "todo",
    "todos",
    "notes",
    "note",
    "chat",
    "calendar",
    "tasks",
    "task",
    "wiki",
    "forum",
    "shop",
    "store",
    "budget",
    "tracker",
    "board",
    "kanban",
    "editor",
    "reader",
    "player",
    "timer",
    "photos",
    "photo",
    "music",
    "video",
    "videos",
    "drive",
    "files",
    "file",
    "cloud",
    "desk",
    "hub",
    "lab",
    "labs",
    "studio",
    "list",
    "lists",
    "feed",
    "feeds",
    "news",
    "search",
    "finder",
    "manager",
    "admin",
    "dashboard",
    "portal",
    "panel",
    "console",
    "terminal",
    "shell",
    "box",
    "vault",
    "safe",
    "pass",
    "password",
    "passwords",
    "key",
    "keys",
    "link",
    "links",
    "share",
    "sync",
    "backup",
    "clock",
    "alarm",
    "weather",
    "maps",
    "map",
    "pay",
    "wallet",
    "bank",
    "invoice",
    "invoices",
    "billing",
    "crm",
    "form",
    "forms",
    "survey",
    "poll",
    "quiz",
    "cards",
    "card",
    "deck",
    "slides",
    "sheet",
    "sheets",
    "table",
    "tables",
    "draw",
    "paint",
    "sketch",
    "design",
    "write",
    "writer",
    "read",
    "reading",
    "book",
    "books",
    "library",
    "podcast",
    "radio",
    "stream",
    "live",
    "meet",
    "call",
    "talk",
    "message",
    "messages",
    "inbox",
    "email",
    "contacts",
    "people",
    "team",
    "teams",
    "work",
    "workspace",
    "plan",
    "planner",
    "schedule",
    "habit",
    "habits",
    "journal",
    "diary",
    "recipe",
    "recipes",
    "fitness",
    "health",
    "money",
    "finance",
    "market",
    "order",
    "orders",
    "ticket",
    "tickets",
    "issue",
    "issues",
    "bug",
    "bugs",
    "status",
    "monitor",
    "logs",
    "log",
    "metrics",
    "stats",
    "analytics",
    "gallery",
    "album",
    "game",
    "games",
    "play",
    "run",
    "build",
    "deploy",
];

/// What kind of leak a finding is
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeakKind {
    /// A fenced code block longer than three lines
    CodeLike,
    /// A run of twelve or more tokens shared with the study material
    SharedText,
    /// A forbidden name
    Name,
    /// A planted canary string
    Canary,
    /// The clean spec lost something the raw spec had (a section, a feature, acceptance lines)
    Structure,
}

/// One leak found in a spec file
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeakFinding {
    /// Spec section file name, or `REVIEW.md`
    pub file: String,
    /// Kind of leak
    pub kind: LeakKind,
    /// Short excerpt, at most 120 characters, taken from the spec and never from the study
    /// material; names and canaries are replaced by a placeholder
    pub excerpt: String,
}

/// What the corpus scan covered, so a partial comparison is visible
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Coverage {
    /// Files compared against
    pub files_scanned: usize,
    /// Bytes of those files
    pub bytes_scanned: usize,
    /// Files that were not valid UTF-8 and were decoded lossily
    pub lossy_files: usize,
    /// Files skipped for being over the per-file size limit
    pub skipped_too_large: usize,
    /// Files skipped as binary
    pub skipped_binary: usize,
    /// Files skipped because they could not be read
    pub skipped_unreadable: usize,
    /// Files skipped by name: license and notice texts, changelogs, lockfiles, minified bundles
    pub skipped_excluded: usize,
    /// Files skipped for a line over the minified limit (minifiable file types only)
    pub skipped_minified: usize,
    /// Folders skipped by name, such as `node_modules`
    pub excluded_dirs: usize,
    /// Bytes of files inside each skipped folder, by folder path relative to the corpus root
    #[serde(default)]
    pub excluded_dir_bytes: BTreeMap<String, u64>,
    /// Files that would otherwise have been compared but were skipped because the total size
    /// cap was reached
    pub skipped_cap: usize,
    /// Whether the total size cap trimmed the corpus
    pub cap_reached: bool,
    /// Whether only visible page text is compared (web targets): markup, scripts, and styles
    /// are not part of the corpus
    pub visible_text_only: bool,
}

/// The study material to compare against, with what was and was not covered
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Corpus {
    /// One text per file
    pub texts: Vec<String>,
    /// Scan statistics
    pub coverage: Coverage,
}

/// Names the clean spec must not contain
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ForbiddenNames {
    /// Names whose presence fails the check
    pub hard: Vec<String>,
    /// Single generic words (such as `notes`) that are the original's name: a match is flagged
    /// for a person to judge, not failed
    pub flag: Vec<String>,
}

/// The result of checking a spec
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SpecChecks {
    /// Problems that must be fixed
    pub findings: Vec<LeakFinding>,
    /// Matches of generic names, for a person to review
    pub flags: Vec<LeakFinding>,
}

struct Token {
    hash: u64,
    start: usize,
    end: usize,
}

/// Split `text` into lowercase alphanumeric tokens and hand each to `push`
fn scan(text: &str, mut push: impl FnMut(Token)) {
    let mut word: Option<(usize, u64)> = None;

    for (index, ch) in text.char_indices() {
        if ch.is_alphanumeric() {
            let (_, hash) = word.get_or_insert((index, 0xcbf2_9ce4_8422_2325));
            let mut buf = [0_u8; 4];

            for lower in ch.to_lowercase() {
                for byte in lower.encode_utf8(&mut buf).bytes() {
                    *hash = (*hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
                }
            }
        } else if let Some((start, hash)) = word.take() {
            push(Token {
                hash,
                start,
                end: index,
            });
        }
    }

    if let Some((start, hash)) = word {
        push(Token {
            hash,
            start,
            end: text.len(),
        });
    }
}

fn tokens(text: &str) -> Vec<Token> {
    let mut out = Vec::new();

    scan(text, |token| out.push(token));

    out
}

/// A text with its tokens, for comparing real token text and not only hashes
struct Doc<'a> {
    text: &'a str,
    tokens: Vec<Token>,
    hashes: Vec<u64>,
}

impl<'a> Doc<'a> {
    fn new(text: &'a str) -> Self {
        let tokens = tokens(text);
        let hashes = tokens.iter().map(|token| token.hash).collect();

        Self {
            text,
            tokens,
            hashes,
        }
    }

    fn word(&self, index: usize) -> &str {
        let token = &self.tokens[index];

        &self.text[token.start..token.end]
    }
}

/// Whether two tokens are the same word, ignoring case
fn same_word(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_lowercase)
        .eq(b.chars().flat_map(char::to_lowercase))
}

/// Tokens that two docs share from `a_at` and `b_at` on, compared as text so a hash collision
/// cannot fake a run
fn shared_len(a: &Doc, a_at: usize, b: &Doc, b_at: usize) -> usize {
    let mut len = 0;

    while a_at + len < a.hashes.len()
        && b_at + len < b.hashes.len()
        && a.hashes[a_at + len] == b.hashes[b_at + len]
        && same_word(a.word(a_at + len), b.word(b_at + len))
    {
        len += 1;
    }

    len
}

/// Tokens that two docs share going backward from just before `a_at` and `b_at`
fn shared_back(a: &Doc, a_at: usize, b: &Doc, b_at: usize) -> usize {
    let mut back = 0;

    while back < a_at && back < b_at {
        let (x, y) = (a_at - back - 1, b_at - back - 1);

        if a.hashes[x] != b.hashes[y] || !same_word(a.word(x), b.word(y)) {
            break;
        }

        back += 1;
    }

    back
}

/// Call `visit(position, hash)` for the hash of every window of `n` tokens
fn for_each_window(hashes: &[u64], n: usize, mut visit: impl FnMut(usize, u64)) {
    if n == 0 || hashes.len() < n {
        return;
    }

    let top = (1..n).fold(1_u64, |power, _| power.wrapping_mul(BASE));
    let mut window = hashes[..n].iter().fold(0_u64, |acc, hash| {
        acc.wrapping_mul(BASE).wrapping_add(*hash)
    });

    visit(0, window);

    for start in 1..=hashes.len() - n {
        window = window
            .wrapping_sub(hashes[start - 1].wrapping_mul(top))
            .wrapping_mul(BASE)
            .wrapping_add(hashes[start + n - 1]);
        visit(start, window);
    }
}

/// Normalized word shingles: hashes of every window of `n` tokens
///
/// Text is lowercased and split on anything that is not alphanumeric
#[must_use]
pub fn shingles(text: &str, n: usize) -> HashSet<u64> {
    let hashes: Vec<u64> = tokens(text).iter().map(|token| token.hash).collect();
    let mut out = HashSet::new();

    for_each_window(&hashes, n, |_, window| {
        out.insert(window);
    });

    out
}

/// A shared run: document index, start token in that document, and length in tokens
struct SharedRun {
    doc: usize,
    start: usize,
    len: usize,
}

/// Every maximal run of at least [`MIN_RUN`] tokens that a document shares with a source text
///
/// Indexes the documents' windows and streams the sources past the index, so the cost is linear
/// in the source plus the lengths of the runs found. A window hash keeps at most
/// [`MAX_POSITIONS`] spec positions. A run is measured only from its first aligned token, and
/// only when the pair before it was itself examined; when that earlier window's slot was full
/// and dropped the position, the run is measured from here, so a repetitive spec cannot hide it
fn find_runs<'a>(docs: &[Doc], sources: impl IntoIterator<Item = &'a str>) -> Vec<SharedRun> {
    let mut index: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();

    for (doc, spec) in docs.iter().enumerate() {
        for_each_window(&spec.hashes, MIN_RUN, |start, window| {
            let slot = index.entry(window).or_default();

            if slot.len() < MAX_POSITIONS {
                slot.push((doc, start));
            }
        });
    }

    let mut runs = Vec::new();

    if index.is_empty() {
        return runs;
    }

    for text in sources {
        let source = Doc::new(text);
        let mut previous: Option<u64> = None;

        for_each_window(&source.hashes, MIN_RUN, |at, window| {
            let before = previous.replace(window);

            let Some(candidates) = index.get(&window) else {
                return;
            };

            for &(doc, start) in candidates {
                let spec = &docs[doc];

                // The pair before this one, when it was examined, already measured the run
                let examined = start > 0
                    && at > 0
                    && spec.hashes[start - 1] == source.hashes[at - 1]
                    && before
                        .and_then(|hash| index.get(&hash))
                        .is_some_and(|slot| slot.contains(&(doc, start - 1)));

                if examined {
                    continue;
                }

                // An earlier window of this run may have been dropped from a full slot, so the
                // run can begin before this window
                let back = shared_back(spec, start, &source, at);
                let len = back + shared_len(spec, start, &source, at);

                if len >= MIN_RUN {
                    runs.push(SharedRun {
                        doc,
                        start: start - back,
                        len,
                    });
                }
            }
        });
    }

    runs
}

/// Longest run of identical normalized tokens shared by `a` and `b`
///
/// Small inputs are compared exactly. Large inputs use a hashed 12-token window index, so only
/// runs of at least 12 tokens are found there and the result is 0 when there is none
#[must_use]
pub fn longest_common_run(a: &str, b: &str) -> usize {
    let a = Doc::new(a);
    let b = Doc::new(b);

    if a.hashes.len().saturating_mul(b.hashes.len()) <= EXACT_LIMIT {
        let mut best = 0;
        let mut row = vec![0_usize; b.hashes.len() + 1];

        for x in &a.hashes {
            let mut diagonal = 0;

            for (j, y) in b.hashes.iter().enumerate() {
                let above = row[j + 1];

                row[j + 1] = if x == y { diagonal + 1 } else { 0 };
                best = best.max(row[j + 1]);
                diagonal = above;
            }
        }

        return best;
    }

    // Index the shorter side and stream the longer one past it
    let (small, large) = if a.hashes.len() <= b.hashes.len() {
        (a, b)
    } else {
        (b, a)
    };
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();

    for_each_window(&small.hashes, MIN_RUN, |start, window| {
        let slot = index.entry(window).or_default();

        if slot.len() < MAX_POSITIONS {
            slot.push(start);
        }
    });

    let mut best = 0;
    let mut previous: Option<u64> = None;

    for_each_window(&large.hashes, MIN_RUN, |at, window| {
        let before = previous.replace(window);

        for &start in index.get(&window).into_iter().flatten() {
            let examined = start > 0
                && at > 0
                && small.hashes[start - 1] == large.hashes[at - 1]
                && before
                    .and_then(|hash| index.get(&hash))
                    .is_some_and(|slot| slot.contains(&(start - 1)));

            if examined {
                continue;
            }

            let len =
                shared_back(&small, start, &large, at) + shared_len(&small, start, &large, at);

            if len >= MIN_RUN {
                best = best.max(len);
            }
        }
    });

    best
}

/// `text` with control characters (newlines included) flattened to spaces and the ends trimmed
fn flatten(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();

    flat.trim().to_owned()
}

/// Cut `text` to the excerpt limit on a character boundary, with newlines flattened
///
/// Redact names before cutting: a cut can split a name and leave a fragment no later redaction
/// would recognize
fn excerpt(text: &str) -> String {
    flatten(text).chars().take(MAX_EXCERPT).collect()
}

/// A short stretch of `text` around the byte range `start..end`, flattened but not yet cut to
/// the excerpt limit; with `replacement`, the range itself is replaced by it
///
/// A word cut in half by the edge of the stretch is dropped, so a name is never left as a
/// fragment
fn context(text: &str, start: usize, end: usize, replacement: Option<&str>) -> String {
    let head = &text[..start];
    let from = head
        .char_indices()
        .rev()
        .nth(CONTEXT_CHARS.saturating_sub(1))
        .map_or(0, |(at, _)| at);
    let mut before = &head[from..];

    if from > 0
        && before.chars().next().is_some_and(char::is_alphanumeric)
        && head[..from]
            .chars()
            .next_back()
            .is_some_and(char::is_alphanumeric)
    {
        before = before.trim_start_matches(char::is_alphanumeric);
    }

    let tail = &text[end..];
    let to = tail
        .char_indices()
        .nth(CONTEXT_CHARS)
        .map_or(tail.len(), |(at, _)| at);
    let mut after = &tail[..to];

    if to < tail.len()
        && after.chars().next_back().is_some_and(char::is_alphanumeric)
        && tail[to..].chars().next().is_some_and(char::is_alphanumeric)
    {
        after = after.trim_end_matches(char::is_alphanumeric);
    }

    flatten(&format!(
        "{before}{}{after}",
        replacement.unwrap_or_else(|| &text[start..end])
    ))
}

/// Fenced blocks with more than three content lines; the excerpt is the block's first line
fn code_blocks(text: &str) -> Vec<String> {
    let mut found = Vec::new();
    let mut open: Option<(crate::stages::spec::Fence, usize, String)> = None;

    for line in text.lines() {
        let fence = fence_of(line);

        match (&mut open, fence) {
            (None, Some((fence, _))) => open = Some((fence, 0, String::new())),
            (Some((opened, count, first)), Some((seen, blank)))
                if seen.marker == opened.marker && seen.length >= opened.length && blank =>
            {
                if *count > MAX_FENCE_LINES {
                    found.push(flatten(first));
                }

                open = None;
            }
            (Some((_, count, first)), _) => {
                if *count == 0 {
                    first.push_str(line.trim());
                }

                *count += 1;
            }
            (None, None) => {}
        }
    }

    if let Some((_, count, first)) = open
        && count > MAX_FENCE_LINES
    {
        found.push(flatten(&first));
    }

    found
}

/// The words of a name, lowercase
///
/// Splits on anything that is not a letter or digit and on camelCase and `PascalCase` boundaries
/// (`CanOpener` is `can`, `opener`; `HTTPServer` is `http`, `server`). Digits stay with the
/// word they follow
#[must_use]
pub fn name_tokens(name: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut current = String::new();
    let chars: Vec<char> = name.chars().collect();

    for (i, &ch) in chars.iter().enumerate() {
        if !ch.is_alphanumeric() {
            if !current.is_empty() {
                words.push(std::mem::take(&mut current));
            }

            continue;
        }

        let previous = i.checked_sub(1).map(|at| chars[at]);
        let next = chars.get(i + 1).copied();
        let lower_to_upper = ch.is_uppercase() && previous.is_some_and(char::is_lowercase);
        let acronym_end = ch.is_uppercase()
            && previous.is_some_and(char::is_uppercase)
            && next.is_some_and(char::is_lowercase);

        if (lower_to_upper || acronym_end) && !current.is_empty() {
            words.push(std::mem::take(&mut current));
        }

        current.extend(ch.to_lowercase());
    }

    if !current.is_empty() {
        words.push(current);
    }

    words
}

/// Every place a name appears in a doc, in any separator form: the doc's consecutive words that
/// spell the name's words end to end (`can opener`, `can-opener`, `canopener`, `CanOpener`).
/// Returns byte ranges, left to right, without overlap
fn find_names(doc: &Doc, lower: &[String], joined: &str) -> Vec<(usize, usize)> {
    let mut found = Vec::new();
    let mut first = 0;

    while first < lower.len() {
        let mut spelled = String::new();
        let mut matched = None;

        for (last, word) in lower.iter().enumerate().skip(first) {
            spelled.push_str(word);

            if spelled == joined {
                matched = Some(last);

                break;
            }

            if !joined.starts_with(&spelled) {
                break;
            }
        }

        if let Some(last) = matched {
            found.push((doc.tokens[first].start, doc.tokens[last].end));
            first = last + 1;
        } else {
            first += 1;
        }
    }

    found
}

/// Lowercase alphanumeric text squashed together, each character with the byte range it came
/// from and whether it begins a word (the first letter of a token or a camelCase hump)
struct Squashed {
    chars: Vec<char>,
    spans: Vec<(usize, usize)>,
    starts: Vec<bool>,
}

impl Squashed {
    fn new(text: &str) -> Self {
        let mut squashed = Self {
            chars: Vec::new(),
            spans: Vec::new(),
            starts: Vec::new(),
        };
        let mut previous: Option<char> = None;

        for (index, ch) in text.char_indices() {
            if ch.is_alphanumeric() {
                let word_start = previous.is_none_or(|prev| !prev.is_alphanumeric())
                    || (ch.is_uppercase() && previous.is_some_and(char::is_lowercase));

                for (nth, lower) in ch.to_lowercase().enumerate() {
                    squashed.chars.push(lower);
                    squashed.spans.push((index, index + ch.len_utf8()));
                    squashed.starts.push(word_start && nth == 0);
                }
            }

            previous = Some(ch);
        }

        squashed
    }
}

/// Where `joined` appears inside the squashed text, starting at a word start so `scan opener`
/// does not hide `can opener`; an identifier that runs on past the name (`QuillnibClient`,
/// `Quillnibs`) is covered to its end. Byte ranges, left to right, without overlap
fn find_squashed(text: &str, squashed: &Squashed, joined: &str) -> Vec<(usize, usize)> {
    let needle: Vec<char> = joined.chars().collect();
    let mut found = Vec::new();
    let mut at = 0;

    while !needle.is_empty() && at + needle.len() <= squashed.chars.len() {
        if squashed.starts[at] && squashed.chars[at..].starts_with(&needle) {
            let last = at + needle.len() - 1;
            let mut end = squashed.spans[last].1;

            end += text[end..]
                .chars()
                .take_while(|ch| ch.is_alphanumeric())
                .map(char::len_utf8)
                .sum::<usize>();
            found.push((squashed.spans[at].0, end));

            // Skip every squashed char inside the covered range
            while at < squashed.chars.len() && squashed.spans[at].0 < end {
                at += 1;
            }
        } else {
            at += 1;
        }
    }

    found
}

/// Whether a joined name is distinctive enough to be matched inside longer identifiers: long
/// enough and not a common word
fn is_distinctive(joined: &str) -> bool {
    joined.chars().count() >= MIN_SQUASH_NAME && !GENERIC.contains(&joined)
}

/// Every place a hard name appears in `text`: as whole tokens in any separator form and, for a
/// distinctive name, also inside longer identifiers. Byte ranges sorted left to right with
/// overlaps merged
fn name_ranges(
    text: &str,
    doc: &Doc,
    lower: &[String],
    squashed: &Squashed,
    joined: &str,
) -> Vec<(usize, usize)> {
    let mut ranges = find_names(doc, lower, joined);

    if is_distinctive(joined) {
        ranges.extend(find_squashed(text, squashed, joined));
    }

    ranges.sort_unstable();

    let mut merged: Vec<(usize, usize)> = Vec::new();

    for (start, end) in ranges {
        match merged.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }

    merged
}

/// `text` with every forbidden name and canary replaced by a placeholder
fn redact(text: &str, hard: &[String], canaries: &[Regex]) -> String {
    let doc = Doc::new(text);
    let lower: Vec<String> = (0..doc.tokens.len())
        .map(|at| doc.word(at).to_lowercase())
        .collect();
    let squashed = Squashed::new(text);
    let mut ranges: Vec<(usize, usize, &str)> = hard
        .iter()
        .flat_map(|joined| name_ranges(text, &doc, &lower, &squashed, joined))
        .map(|(start, end)| (start, end, "[name]"))
        .collect();

    ranges.extend(
        canaries
            .iter()
            .flat_map(|pattern| pattern.find_iter(text))
            .map(|found| (found.start(), found.end(), "[marker]")),
    );
    ranges.sort_by_key(|&(start, end, _)| (start, std::cmp::Reverse(end)));

    let mut out = String::new();
    let mut at = 0;

    for (start, end, label) in ranges {
        if end <= at {
            continue;
        }

        // A range that starts inside the previous one is already covered up to `at`
        if start >= at {
            out.push_str(&text[at..start]);
            out.push_str(label);
        }

        at = end;
    }

    out.push_str(&text[at..]);

    out
}

/// Case-insensitive substring matcher
fn substring_pattern(text: &str) -> Option<Regex> {
    if text.trim().is_empty() {
        return None;
    }

    RegexBuilder::new(&regex::escape(text))
        .case_insensitive(true)
        .build()
        .ok()
}

/// Redact names and markers from every finding's excerpt, then cut it to the excerpt limit
///
/// A finding shows spec text, which may hold a name; the agent that gets the finding must never
/// be handed the name again. Redact first and cut after, so a cut cannot split a name
fn finish_excerpts(checks: &mut SpecChecks, hard: &[String], canaries: &[Regex]) {
    for finding in &mut checks.findings {
        finding.excerpt = excerpt(&redact(&finding.excerpt, hard, canaries));
    }

    for flag in &mut checks.flags {
        flag.excerpt = excerpt(&flag.excerpt);
    }
}

/// Check a spec and its reviewer notes against the study material, the forbidden names, and the
/// canaries
///
/// `review` is the text of `REVIEW.md`, checked as a pseudo file of that name. Findings come in
/// outline order of the files, the notes last. Shared text is reported at most three times per
/// file, longest runs first, and shows at most six tokens. Names and canaries show as
/// placeholders in the excerpt
#[must_use]
pub fn check_spec(
    spec: &Spec,
    review: &str,
    source_texts: &[String],
    names: &ForbiddenNames,
    canaries: &[String],
) -> SpecChecks {
    let hard: Vec<String> = names
        .hard
        .iter()
        .map(|name| name_tokens(name).concat())
        .filter(|joined| !joined.is_empty())
        .collect();
    let soft: Vec<String> = names
        .flag
        .iter()
        .map(|name| name_tokens(name).concat())
        .filter(|joined| !joined.is_empty())
        .collect();
    let canary_patterns: Vec<Regex> = canaries
        .iter()
        .filter_map(|canary| substring_pattern(canary))
        .collect();
    let mut files: Vec<(&str, &str)> = SECTIONS
        .iter()
        .filter_map(|name| {
            spec.sections
                .get(*name)
                .map(|content| (*name, content.as_str()))
        })
        .filter(|(_, content)| !content.trim().is_empty())
        .collect();

    if !review.trim().is_empty() {
        files.push((REVIEW_FILE, review));
    }

    let docs: Vec<Doc> = files.iter().map(|(_, content)| Doc::new(content)).collect();
    let mut runs = find_runs(&docs, source_texts.iter().map(String::as_str));
    let mut checks = SpecChecks::default();

    runs.sort_by(|a, b| b.len.cmp(&a.len).then(a.start.cmp(&b.start)));

    for (index, (file, content)) in files.iter().enumerate() {
        let doc = &docs[index];

        for block in code_blocks(content) {
            checks.findings.push(LeakFinding {
                file: (*file).to_owned(),
                kind: LeakKind::CodeLike,
                excerpt: block,
            });
        }

        let mut taken: Vec<(usize, usize)> = Vec::new();

        for run in runs.iter().filter(|run| run.doc == index) {
            let end = run.start + run.len;

            if taken.len() >= MAX_RUNS_PER_FILE
                || taken.iter().any(|&(s, e)| run.start < e && s < end)
            {
                continue;
            }

            taken.push((run.start, end));

            let shown_end = doc.tokens[run.start + run.len.min(SHOWN_TOKENS) - 1].end;

            checks.findings.push(LeakFinding {
                file: (*file).to_owned(),
                kind: LeakKind::SharedText,
                excerpt: format!(
                    "{} tokens: {}",
                    run.len,
                    &content[doc.tokens[run.start].start..shown_end]
                ),
            });
        }

        let lower: Vec<String> = (0..doc.tokens.len())
            .map(|at| doc.word(at).to_lowercase())
            .collect();
        let squashed = Squashed::new(content);

        for joined in &hard {
            if let Some((start, end)) = name_ranges(content, doc, &lower, &squashed, joined)
                .into_iter()
                .next()
            {
                checks.findings.push(LeakFinding {
                    file: (*file).to_owned(),
                    kind: LeakKind::Name,
                    excerpt: context(content, start, end, Some("[name]")),
                });
            }
        }

        // The notes are for a person already, so a generic word there needs no flag
        if *file != REVIEW_FILE {
            for joined in &soft {
                if let Some((start, end)) = find_names(doc, &lower, joined).into_iter().next() {
                    checks.flags.push(LeakFinding {
                        file: (*file).to_owned(),
                        kind: LeakKind::Name,
                        excerpt: context(content, start, end, None),
                    });
                }
            }
        }

        for pattern in &canary_patterns {
            if let Some(found) = pattern.find(content) {
                checks.findings.push(LeakFinding {
                    file: (*file).to_owned(),
                    kind: LeakKind::Canary,
                    excerpt: context(content, found.start(), found.end(), Some("[marker]")),
                });
            }
        }
    }

    finish_excerpts(&mut checks, &hard, &canary_patterns);

    checks
}

/// Check arbitrary text files (a built app, for example) for forbidden names and canaries
///
/// `files` are `(path, text)` pairs. Only hard names and canaries are checked, since generic
/// words are everywhere in code and the shared-text comparison belongs to the audit. One finding
/// per file and name or canary, with names and canaries redacted from the excerpt
#[must_use]
pub fn check_texts(
    files: &[(String, String)],
    names: &ForbiddenNames,
    canaries: &[String],
) -> Vec<LeakFinding> {
    let hard: Vec<String> = names
        .hard
        .iter()
        .map(|name| name_tokens(name).concat())
        .filter(|joined| !joined.is_empty())
        .collect();
    let canary_patterns: Vec<Regex> = canaries
        .iter()
        .filter_map(|canary| substring_pattern(canary))
        .collect();
    let mut checks = SpecChecks::default();

    for (file, content) in files {
        let doc = Doc::new(content);
        let lower: Vec<String> = (0..doc.tokens.len())
            .map(|at| doc.word(at).to_lowercase())
            .collect();
        let squashed = Squashed::new(content);

        for joined in &hard {
            if let Some((start, end)) = name_ranges(content, &doc, &lower, &squashed, joined)
                .into_iter()
                .next()
            {
                checks.findings.push(LeakFinding {
                    file: file.clone(),
                    kind: LeakKind::Name,
                    excerpt: context(content, start, end, Some("[name]")),
                });
            }
        }

        for pattern in &canary_patterns {
            if let Some(found) = pattern.find(content) {
                checks.findings.push(LeakFinding {
                    file: file.clone(),
                    kind: LeakKind::Canary,
                    excerpt: context(content, found.start(), found.end(), Some("[marker]")),
                });
            }
        }
    }

    finish_excerpts(&mut checks, &hard, &canary_patterns);

    checks.findings
}

/// A run of text a file shares with the study material
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SharedText {
    /// The compared file
    pub file: String,
    /// Tokens in the shared run
    pub tokens: usize,
    /// The first words of the run (at most six), not yet redacted
    pub excerpt: String,
}

/// Runs of [`MIN_RUN`] or more tokens that `files` share with `source_texts`
///
/// `files` are `(path, text)` pairs. At most three runs per file, longest first, in file order.
/// Excerpts show at most six tokens and are not redacted: the caller owns that
#[must_use]
pub fn shared_text<T: AsRef<str>>(
    files: &[(String, T)],
    source_texts: &[String],
) -> Vec<SharedText> {
    let docs: Vec<Doc> = files
        .iter()
        .map(|(_, text)| Doc::new(text.as_ref()))
        .collect();
    let mut runs = find_runs(&docs, source_texts.iter().map(String::as_str));
    let mut found = Vec::new();

    runs.sort_by(|a, b| b.len.cmp(&a.len).then(a.start.cmp(&b.start)));

    for (index, (file, text)) in files.iter().enumerate() {
        let text = text.as_ref();
        let doc = &docs[index];
        let mut taken: Vec<(usize, usize)> = Vec::new();

        for run in runs.iter().filter(|run| run.doc == index) {
            let end = run.start + run.len;

            if taken.len() >= MAX_RUNS_PER_FILE
                || taken.iter().any(|&(s, e)| run.start < e && s < end)
            {
                continue;
            }

            taken.push((run.start, end));

            let shown_end = doc.tokens[run.start + run.len.min(SHOWN_TOKENS) - 1].end;

            found.push(SharedText {
                file: file.clone(),
                tokens: run.len,
                excerpt: flatten(&text[doc.tokens[run.start].start..shown_end]),
            });
        }
    }

    found
}

/// `text` with every forbidden name and canary replaced by a placeholder (`[name]`, `[marker]`)
#[must_use]
pub fn redact_names(text: &str, names: &ForbiddenNames, canaries: &[String]) -> String {
    let hard: Vec<String> = names
        .hard
        .iter()
        .map(|name| name_tokens(name).concat())
        .filter(|joined| !joined.is_empty())
        .collect();
    let patterns: Vec<Regex> = canaries
        .iter()
        .filter_map(|canary| substring_pattern(canary))
        .collect();

    redact(text, &hard, &patterns)
}

/// One line per finding: `file (kind): excerpt`
#[must_use]
pub fn summarize(findings: &[LeakFinding]) -> String {
    findings
        .iter()
        .map(|finding| {
            let kind = match finding.kind {
                LeakKind::CodeLike => "code block",
                LeakKind::SharedText => "text shared with the original",
                LeakKind::Name => "forbidden name",
                LeakKind::Canary => "planted marker",
                LeakKind::Structure => "structure",
            };

            format!("{} ({kind}): {}", finding.file, finding.excerpt)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Counts per kind, for example `2 shared text, 1 forbidden name`, with no excerpts
#[must_use]
pub fn count_kinds(findings: &[LeakFinding]) -> String {
    [
        (LeakKind::CodeLike, "code block"),
        (LeakKind::SharedText, "shared text"),
        (LeakKind::Name, "forbidden name"),
        (LeakKind::Canary, "planted marker"),
        (LeakKind::Structure, "structure problem"),
    ]
    .into_iter()
    .filter_map(|(kind, label)| {
        let count = findings
            .iter()
            .filter(|finding| finding.kind == kind)
            .count();

        (count > 0).then(|| format!("{count} {label}"))
    })
    .collect::<Vec<_>>()
    .join(", ")
}

/// Names the clean spec must not contain: the target's names, its package names, and the run's
/// extra list
///
/// Covers the target's display name, repo owner and name for repositories, the domain and its
/// registrable label for web apps, package names from the root manifests of a repository, and
/// `extra_forbidden_names`. Names too short to be distinctive are skipped, duplicates (in any
/// separator form) are dropped, and `allowed_names` are exempt, except that the target's own
/// display name and repo name can never be exempted. A name that is a single common
/// word (see `GENERIC`) goes to [`ForbiddenNames::flag`]: a match is flagged for a person
/// instead of failing the check. Every other name is in [`ForbiddenNames::hard`]
///
/// # Errors
///
/// Returns [`crate::Error::Config`] when `allowed_names` exempts the target's display name or
/// repo name, the names that identify the original most
pub fn forbidden_names(run: &Run) -> Result<ForbiddenNames> {
    let allowed: Vec<String> = run
        .state
        .options
        .allowed_names
        .iter()
        .map(|name| name_tokens(name).concat())
        .collect();
    let own = run.state.target.display_name();
    let mut identifying = vec![name_tokens(&own).concat()];

    if let Target::Repo { location } = &run.state.target {
        identifying.extend(
            owner_and_repo(location)
                .first()
                .map(|repo| name_tokens(repo).concat()),
        );
    }

    if let Some(refused) = run.state.options.allowed_names.iter().find(|name| {
        let joined = name_tokens(name).concat();

        !joined.is_empty() && identifying.contains(&joined)
    }) {
        return Err(crate::Error::Config(format!(
            "allowed_names cannot exempt `{refused}`: it is the original's own display name or \
             repo name, the most identifying name there is, and the clean spec must never carry it"
        )));
    }
    let mut seen: Vec<String> = Vec::new();
    let mut names = ForbiddenNames::default();
    let mut add = |name: &str, min: usize| {
        let name = name.trim();

        if name.chars().count() < min {
            return;
        }

        let words = name_tokens(name);
        let joined = words.concat();

        if joined.is_empty() || allowed.contains(&joined) || seen.contains(&joined) {
            return;
        }

        seen.push(joined);

        if words.len() == 1 && GENERIC.contains(&words[0].as_str()) {
            names.flag.push(name.to_owned());
        } else {
            names.hard.push(name.to_owned());
        }
    };

    match &run.state.target {
        Target::Repo { location } => {
            add(&run.state.target.display_name(), 3);

            for segment in owner_and_repo(location) {
                add(&segment, 3);
            }

            if let Ok(study) = run.dir(Stage::Study) {
                for name in manifest_names(&study.join("source")) {
                    add(&name, 3);
                }
            }
        }
        Target::Web { url } => {
            add(&run.state.target.display_name(), 4);

            if let Some(host) = url::Url::parse(url)
                .ok()
                .and_then(|parsed| parsed.host_str().map(str::to_owned))
            {
                let domain = registrable_domain(&host);

                add(&domain, 4);
                add(&host, 4);
            }
        }
        // The user typed this name, so even a short one counts
        Target::Folder { name, .. } => add(name, 1),
    }

    for name in &run.state.options.extra_forbidden_names {
        add(name, 1);
    }

    Ok(names)
}

/// Owner and repo segments of a clone URL or scp-style remote; a local path has none
fn owner_and_repo(location: &str) -> Vec<String> {
    let path = if location.contains("://") {
        url::Url::parse(location)
            .ok()
            .map(|parsed| parsed.path().to_owned())
    } else {
        location
            .strip_prefix("git@")
            .and_then(|rest| rest.split_once(':').map(|(_, path)| path.to_owned()))
    };
    let Some(path) = path else {
        return Vec::new();
    };
    let segments: Vec<&str> = path.split('/').filter(|part| !part.is_empty()).collect();

    segments
        .iter()
        .rev()
        .take(2)
        .map(|part| part.strip_suffix(".git").unwrap_or(part).to_owned())
        .collect()
}

/// Package names from the root `package.json`, `Cargo.toml`, and `pyproject.toml`
fn manifest_names(source: &Path) -> Vec<String> {
    let mut names = Vec::new();

    if let Some(text) = read_small(&source.join("package.json"))
        && let Ok(value) = serde_json::from_str::<serde_json::Value>(&text)
        && let Some(name) = value["name"].as_str()
    {
        // A scoped name `@scope/pkg` forbids the scope, the package, and the whole
        names.push(name.to_owned());

        for part in name.trim_start_matches('@').split('/') {
            names.push(part.to_owned());
        }
    }

    for (file, path) in [
        ("Cargo.toml", &["package", "name"][..]),
        ("pyproject.toml", &["project", "name"][..]),
        ("pyproject.toml", &["tool", "poetry", "name"][..]),
    ] {
        if let Some(text) = read_small(&source.join(file))
            && let Ok(table) = toml::from_str::<toml::Table>(&text)
        {
            let found = path
                .split_first()
                .and_then(|(first, rest)| {
                    rest.iter()
                        .try_fold(table.get(*first)?, |at, key| at.get(*key))
                })
                .and_then(toml::Value::as_str);

            if let Some(name) = found {
                names.push(name.to_owned());
            }
        }
    }

    names
}

pub(crate) fn read_small(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;

    if meta.len() > MAX_FILE_BYTES {
        return None;
    }

    std::fs::read_to_string(path).ok()
}

/// Whether a file is left out of the corpus by name
pub(crate) fn excluded_file(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();

    prefix_excluded(&lower)
        || EXCLUDED_FILES.contains(&lower.as_str())
        || [".lock", ".min.js", ".min.css"]
            .iter()
            .any(|suffix| lower.ends_with(suffix))
}

/// Lowercase file name of a license-style text: the stem is an excluded prefix or the prefix is
/// followed by a non-letter (`license-mit`, `license.md`, `copying.txt`), and the extension is
/// `md`, `txt`, `rst`, or absent. `NoticeBoard.tsx` and `licenseManager.ts` are source
fn prefix_excluded(lower: &str) -> bool {
    // A trailing all-digit part (`LICENSE-APACHE-2.0`) is a version, not an extension
    let extension = lower
        .rsplit_once('.')
        .map(|(_, ext)| ext)
        .filter(|ext| !ext.is_empty() && !ext.chars().all(|ch| ch.is_ascii_digit()));

    if extension.is_some_and(|ext| !EXCLUDED_PREFIX_EXTENSIONS.contains(&ext)) {
        return false;
    }

    EXCLUDED_PREFIXES.iter().any(|prefix| {
        lower
            .strip_prefix(prefix)
            .is_some_and(|rest| !rest.chars().next().is_some_and(char::is_alphabetic))
    })
}

/// Whether a file's type is one that gets minified, so a very long line means a bundle
pub(crate) fn minifiable(name: &str) -> bool {
    name.to_ascii_lowercase()
        .rsplit_once('.')
        .is_some_and(|(_, ext)| MINIFIABLE_EXTENSIONS.contains(&ext))
}

/// Total bytes of the files under `dir`, without following symlinks
fn dir_bytes(dir: &Path) -> u64 {
    let mut total = 0;
    let mut pending = vec![dir.to_path_buf()];

    while let Some(current) = pending.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };

        for entry in entries.flatten() {
            let Ok(meta) = std::fs::symlink_metadata(entry.path()) else {
                continue;
            };

            if meta.is_dir() {
                pending.push(entry.path());
            } else if meta.is_file() {
                total += meta.len();
            }
        }
    }

    total
}

/// Whether the folder at `depth` below the corpus root is left out of the corpus
pub(crate) fn excluded_dir(name: &std::ffi::OsStr, depth: usize) -> bool {
    EXCLUDED_ANYWHERE
        .iter()
        .any(|dir| name.eq_ignore_ascii_case(dir))
        || (depth == 1
            && EXCLUDED_AT_ROOT
                .iter()
                .any(|dir| name.eq_ignore_ascii_case(dir)))
}

/// The study material to compare the spec against
///
/// For a repository, the text files under `study/source`; for a web app, the page text saved in
/// `study/pages`, so only visible page text is compared. Left out: `.git`, `node_modules`,
/// `vendor`, `target`, `dist`, and `build` folders at the corpus root (`node_modules` and `.git`
/// at any depth), with the bytes skipped per folder recorded; license, copying, notice, and
/// changelog texts (`.md`, `.txt`, `.rst`, or no extension, and the name is the prefix alone or
/// the prefix then a non-letter); lockfiles; minified files (by name, or for `.js`, `.mjs`,
/// `.cjs`, `.css`, `.json`, `.map`, and `.svg` files any line over 5000 bytes); symlinks;
/// binary files (a NUL in the first 8 KB); and files over 2 MB. Files that are not UTF-8 are
/// decoded lossily. Reading stops taking files once 64 MB is reached. Every skip is counted in
/// [`Corpus::coverage`]
///
/// # Errors
///
/// Returns an error when the material folder is missing or cannot be read
pub fn collect_source_texts(run: &Run) -> Result<Corpus> {
    collect_source_texts_capped(run, MAX_CORPUS_BYTES)
}

/// [`collect_source_texts`] with an explicit total size cap in bytes
///
/// # Errors
///
/// Returns an error when the material folder is missing or cannot be read
pub fn collect_source_texts_capped(run: &Run, max_bytes: usize) -> Result<Corpus> {
    let study = run.dir(Stage::Study)?;
    let (root, visible_text_only) = match run.state.target {
        Target::Repo { .. } | Target::Folder { .. } => (study.join("source"), false),
        Target::Web { .. } => (study.join("pages"), true),
    };
    let excluded_dirs = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&excluded_dirs);
    let dir_sizes: Arc<Mutex<BTreeMap<String, u64>>> = Arc::default();
    let sizes = Arc::clone(&dir_sizes);
    let corpus_root = root.clone();
    let walker = ignore::WalkBuilder::new(&root)
        .standard_filters(false)
        .sort_by_file_path(Ord::cmp)
        .filter_entry(move |entry| {
            let skip = entry.depth() > 0
                && entry.file_type().is_some_and(|kind| kind.is_dir())
                && excluded_dir(entry.file_name(), entry.depth());

            if skip {
                counter.fetch_add(1, Ordering::Relaxed);

                let name = entry
                    .path()
                    .strip_prefix(&corpus_root)
                    .unwrap_or_else(|_| entry.path())
                    .to_string_lossy()
                    .into_owned();
                let bytes = dir_bytes(entry.path());

                *sizes
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .entry(name)
                    .or_default() += bytes;
            }

            !skip
        })
        .build();
    let mut texts = Vec::new();
    let mut coverage = Coverage {
        visible_text_only,
        ..Coverage::default()
    };

    for entry in walker {
        let entry = entry.map_err(|err| std::io::Error::other(err.to_string()))?;

        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        if excluded_file(&entry.file_name().to_string_lossy()) {
            coverage.skipped_excluded += 1;

            continue;
        }

        let Ok(meta) = entry.metadata() else {
            coverage.skipped_unreadable += 1;

            continue;
        };

        if meta.len() > MAX_FILE_BYTES {
            coverage.skipped_too_large += 1;

            continue;
        }

        let size = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        let Ok(bytes) = std::fs::read(entry.path()) else {
            coverage.skipped_unreadable += 1;

            continue;
        };

        if bytes.iter().take(SNIFF_BYTES).any(|byte| *byte == 0) {
            coverage.skipped_binary += 1;

            continue;
        }

        if minifiable(&entry.file_name().to_string_lossy())
            && bytes
                .split(|byte| *byte == b'\n')
                .any(|line| line.len() > MAX_LINE_BYTES)
        {
            coverage.skipped_minified += 1;

            continue;
        }

        // Only a file that would have been compared counts against the cap
        if coverage.bytes_scanned.saturating_add(size) > max_bytes {
            coverage.skipped_cap += 1;
            coverage.cap_reached = true;

            continue;
        }

        let text = match String::from_utf8(bytes) {
            Ok(text) => text,
            Err(err) => {
                coverage.lossy_files += 1;

                String::from_utf8_lossy(err.as_bytes()).into_owned()
            }
        };

        coverage.files_scanned += 1;
        coverage.bytes_scanned += text.len();
        texts.push(text);
    }

    coverage.excluded_dirs = excluded_dirs.load(Ordering::Relaxed);
    coverage.excluded_dir_bytes = std::mem::take(
        &mut *dir_sizes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );

    Ok(Corpus { texts, coverage })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        ForbiddenNames, LeakKind, check_spec, collect_source_texts, collect_source_texts_capped,
        longest_common_run, name_tokens, shingles, tokens,
    };
    use crate::model::ModelConfig;
    use crate::run::{Run, RunOptions, RunState};
    use crate::stages::spec::Spec;
    use crate::stages::stacks::StackChoice;
    use crate::target::Target;
    use crate::terms::TERMS_VERSION;

    fn forbidden_names(run: &Run) -> ForbiddenNames {
        super::forbidden_names(run).unwrap()
    }

    const TWELVE: &str = "one two three four five six seven eight nine ten eleven twelve";

    fn assert_clean(findings: &[super::LeakFinding]) {
        assert_eq!(findings.len(), 0, "{findings:?}");
    }

    fn spec_of(file: &str, text: &str) -> Spec {
        let mut spec = Spec::default();

        spec.sections.insert(file.to_owned(), text.to_owned());

        spec
    }

    fn check_full(
        text: &str,
        sources: &[&str],
        names: &[&str],
        canaries: &[&str],
    ) -> super::SpecChecks {
        let sources: Vec<String> = sources.iter().map(|s| (*s).to_owned()).collect();
        let names = ForbiddenNames {
            hard: names.iter().map(|s| (*s).to_owned()).collect(),
            flag: Vec::new(),
        };
        let canaries: Vec<String> = canaries.iter().map(|s| (*s).to_owned()).collect();

        check_spec(
            &spec_of("00-overview.md", text),
            "",
            &sources,
            &names,
            &canaries,
        )
    }

    fn check(
        text: &str,
        sources: &[&str],
        names: &[&str],
        canaries: &[&str],
    ) -> Vec<super::LeakFinding> {
        check_full(text, sources, names, canaries).findings
    }

    #[test]
    fn check_texts_finds_names_and_canaries_in_any_file() {
        let names = ForbiddenNames {
            hard: vec!["quillmark".to_owned()],
            flag: Vec::new(),
        };
        let files = vec![
            (
                "src/a.ts".to_owned(),
                "const x = 1; // like QuillMark".to_owned(),
            ),
            ("src/b.ts".to_owned(), "fine text ZXQ-9 here".to_owned()),
            ("src/c.ts".to_owned(), "nothing to see".to_owned()),
        ];
        let findings = super::check_texts(&files, &names, &["ZXQ-9".to_owned()]);

        assert_eq!(findings.len(), 2, "{findings:?}");
        assert_eq!(findings[0].file, "src/a.ts");
        assert_eq!(findings[0].kind, super::LeakKind::Name);
        assert!(!findings[0].excerpt.to_lowercase().contains("quillmark"));
        assert_eq!(findings[1].kind, super::LeakKind::Canary);
        assert!(!findings[1].excerpt.contains("ZXQ-9"));
    }

    #[test]
    fn shingles_ignore_case_and_punctuation() {
        let a = shingles("Alpha, beta! GAMMA delta", 3);
        let b = shingles("alpha beta gamma   delta", 3);

        assert_eq!(a.len(), 2);
        assert_eq!(a, b);
        assert!(shingles("one two", 3).is_empty());
    }

    #[test]
    fn longest_common_run_counts_shared_tokens() {
        assert_eq!(longest_common_run("a b c d e", "x b c d y"), 3);
        assert_eq!(longest_common_run("a b c", "d e f"), 0);
        assert_eq!(longest_common_run("A-B, c", "a b C"), 3);
    }

    fn filler(word: &str) -> String {
        use std::fmt::Write as _;

        (0..3000).fold(String::new(), |mut out, i| {
            let _ = write!(out, "{word}{i} ");
            out
        })
    }

    #[test]
    fn longest_common_run_handles_large_inputs_with_the_window_index() {
        let filler_a: String = filler("alpha");
        let filler_b: String = filler("beta");
        let a = format!("{filler_a} {TWELVE} extra {filler_a}");
        let b = format!("{filler_b} {TWELVE} other {filler_b}");

        assert_eq!(longest_common_run(&a, &b), 12);
        assert_eq!(longest_common_run(&filler_a, &filler_b), 0);
    }

    #[test]
    fn long_fenced_blocks_are_code_like() {
        let text = "intro\n```\na\nb\nc\nd\n```\n";
        let findings = check(text, &[], &[], &[]);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, LeakKind::CodeLike);
        assert_eq!(findings[0].file, "00-overview.md");
        assert_eq!(findings[0].excerpt, "a");
    }

    #[test]
    fn short_fenced_blocks_pass() {
        assert_eq!(check("```\na\nb\nc\n```\n", &[], &[], &[]), []);
    }

    #[test]
    fn tilde_and_unclosed_fences_count() {
        assert_eq!(check("~~~\na\nb\nc\nd\n~~~\n", &[], &[], &[]).len(), 1);
        assert_eq!(check("```\na\nb\nc\nd\n", &[], &[], &[]).len(), 1);
        assert_clean(&check("```\n~~~\na\n~~~\n```\n", &[], &[], &[]));
    }

    #[test]
    fn shared_runs_of_twelve_tokens_are_found() {
        let source = format!("preamble {} postamble", TWELVE.to_uppercase());
        let findings = check(
            &format!("It says: {TWELVE}, then more."),
            &[&source],
            &[],
            &[],
        );

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, LeakKind::SharedText);
        assert!(findings[0].excerpt.starts_with("12 tokens: one two"));
        assert!(findings[0].excerpt.chars().count() <= 120);
    }

    #[test]
    fn eleven_shared_tokens_pass() {
        let source = "one two three four five six seven eight nine ten eleven";

        assert_clean(&check(source, &[source], &[], &[]));
    }

    #[test]
    fn a_longer_run_reports_its_full_length_once() {
        let long = format!("{TWELVE} thirteen fourteen fifteen");
        let findings = check(&long, &[&format!("zzz {long}")], &[], &[]);

        assert_eq!(findings.len(), 1);
        assert!(findings[0].excerpt.starts_with("15 tokens:"));
    }

    #[test]
    fn names_match_whole_words_ignoring_case() {
        let findings = check("Built like WidgetCo does it.", &[], &["widgetco"], &[]);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, LeakKind::Name);
        // The name itself never shows in the excerpt
        assert!(findings[0].excerpt.contains("[name]"));
        assert!(!findings[0].excerpt.contains("WidgetCo"));
        // A name must start at a word start, so a longer word ending in it is not a match
        assert_clean(&check("an awidgetco here", &[], &["widgetco"], &[]));
        assert_eq!(check("(widgetco).", &[], &["WIDGETCO"], &[]).len(), 1);
    }

    #[test]
    fn canaries_match_as_substrings_ignoring_case() {
        let findings = check("see xCanary-7Fx here", &[], &[], &["canary-7f"]);

        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].kind, LeakKind::Canary);
    }

    #[test]
    fn excerpts_stay_short() {
        let text = format!("{} widgetco {}", "x ".repeat(200), "y ".repeat(200));
        let findings = check(&text, &[], &["widgetco"], &[]);

        assert!(findings[0].excerpt.chars().count() <= 120);
        assert!(!findings[0].excerpt.contains('\n'));
    }

    #[test]
    fn findings_name_the_file() {
        let mut sections = BTreeMap::new();

        sections.insert("40-api.md".to_owned(), "mentions widgetco".to_owned());

        let spec = Spec { sections };
        let names = ForbiddenNames {
            hard: vec!["widgetco".to_owned()],
            flag: Vec::new(),
        };
        let findings = check_spec(&spec, "", &[], &names, &[]).findings;

        assert_eq!(findings[0].file, "40-api.md");
    }

    fn run_for(target: Target, root: &std::path::Path) -> Run {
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
                    extra_forbidden_names: vec!["Hidden Brand".to_owned()],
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

    #[test]
    fn repo_names_come_from_the_url_and_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let run = run_for(
            Target::Repo {
                location: "https://example.com/acmeco/widgetry.git".to_owned(),
            },
            dir.path(),
        );
        let source = dir.path().join("study/source");

        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(
            source.join("package.json"),
            r#"{"name":"@acmeco/widget-kit"}"#,
        )
        .unwrap();
        std::fs::write(
            source.join("Cargo.toml"),
            "[package]\nname = \"widget_rs\"\n",
        )
        .unwrap();
        std::fs::write(
            source.join("pyproject.toml"),
            "[project]\nname = \"pywidget\"\n",
        )
        .unwrap();

        let names = forbidden_names(&run);

        for expected in [
            "widgetry",
            "acmeco",
            "widget-kit",
            "widget_rs",
            "pywidget",
            "Hidden Brand",
        ] {
            assert!(
                names.hard.iter().any(|n| n == expected),
                "{expected} in {names:?}"
            );
        }

        assert_eq!(
            names
                .hard
                .iter()
                .filter(|n| n.eq_ignore_ascii_case("acmeco"))
                .count(),
            1
        );
    }

    #[test]
    fn web_names_skip_generic_and_short_labels() {
        let dir = tempfile::tempdir().unwrap();
        let named = forbidden_names(&run_for(
            Target::Web {
                url: "https://app.example.com/start".to_owned(),
            },
            dir.path(),
        ));

        assert!(named.hard.iter().any(|n| n == "example"));
        assert!(named.hard.iter().any(|n| n == "example.com"));
        assert!(named.hard.iter().any(|n| n == "app.example.com"));
        assert!(!named.hard.iter().any(|n| n == "app"));

        let generic = forbidden_names(&run_for(
            Target::Web {
                url: "https://docs.com/".to_owned(),
            },
            dir.path(),
        ));

        // A single generic word is flagged for a person, not forbidden outright
        assert!(!generic.hard.iter().any(|n| n == "docs"));
        assert!(generic.flag.iter().any(|n| n == "docs"));

        let short = forbidden_names(&run_for(
            Target::Web {
                url: "https://abc.io/".to_owned(),
            },
            dir.path(),
        ));

        assert!(!short.hard.iter().any(|n| n == "abc"));
        assert!(!short.flag.iter().any(|n| n == "abc"));
    }

    #[test]
    fn local_repo_paths_do_not_forbid_directory_names() {
        let dir = tempfile::tempdir().unwrap();
        let names = forbidden_names(&run_for(
            Target::Repo {
                location: "/home/someone/projects/widgetry".to_owned(),
            },
            dir.path(),
        ));

        assert!(names.hard.iter().any(|n| n == "widgetry"));
        assert!(!names.hard.iter().any(|n| n == "someone"));
    }

    #[test]
    fn source_texts_skip_git_binary_and_large_files() {
        let dir = tempfile::tempdir().unwrap();
        let run = run_for(
            Target::Repo {
                location: "https://example.com/acmeco/widgetry".to_owned(),
            },
            dir.path(),
        );
        let source = dir.path().join("study/source");

        std::fs::create_dir_all(source.join(".git")).unwrap();
        std::fs::create_dir_all(source.join("src")).unwrap();
        std::fs::write(source.join(".git/config"), "secret git text").unwrap();
        std::fs::write(source.join("src/a.txt"), "kept text").unwrap();
        std::fs::write(source.join("bin.dat"), b"abc\0def").unwrap();
        std::fs::write(source.join("huge.txt"), vec![b'a'; 3 * 1024 * 1024]).unwrap();

        assert_eq!(collect_source_texts(&run).unwrap().texts, ["kept text"]);
    }

    #[test]
    fn web_source_texts_come_from_saved_pages() {
        let dir = tempfile::tempdir().unwrap();
        let run = run_for(
            Target::Web {
                url: "https://example.com/".to_owned(),
            },
            dir.path(),
        );
        let pages = dir.path().join("study/pages");

        std::fs::create_dir_all(&pages).unwrap();
        std::fs::write(pages.join("1.txt"), "page one").unwrap();
        std::fs::write(pages.join("2.txt"), "page two").unwrap();

        let corpus = collect_source_texts(&run).unwrap();

        assert_eq!(corpus.texts, ["page one", "page two"]);
        assert!(corpus.coverage.visible_text_only);
    }

    fn names_run(root: &std::path::Path, location: &str) -> Run {
        run_for(
            Target::Repo {
                location: location.to_owned(),
            },
            root,
        )
    }

    #[test]
    fn name_tokens_split_on_separators_and_case() {
        assert_eq!(name_tokens("CanOpener"), ["can", "opener"]);
        assert_eq!(name_tokens("can-opener"), ["can", "opener"]);
        assert_eq!(name_tokens("can_opener"), ["can", "opener"]);
        assert_eq!(name_tokens("canOpener2"), ["can", "opener2"]);
        assert_eq!(name_tokens("HTTPServer"), ["http", "server"]);
        assert_eq!(name_tokens("@acme/widget-kit"), ["acme", "widget", "kit"]);
    }

    #[test]
    fn running_text_does_not_split_camel_case_but_names_do() {
        // Documented behavior: text tokens split on separators only, so camelCase stays one token
        assert_eq!(tokens("openSource").len(), 1);
        assert_eq!(tokens("open_source").len(), 2);
        assert_eq!(tokens("open source").len(), 2);
        assert_eq!(name_tokens("openSource").len(), 2);
        // The three spellings of one phrase share no 12-token window but match as a name
        assert_eq!(
            check("an openSource tool", &[], &["open_source"], &[]).len(),
            1
        );
    }

    #[test]
    fn a_name_matches_in_every_separator_form() {
        for text in [
            "uses can opener here",
            "uses can-opener here",
            "uses can_opener here",
            "uses canopener here",
            "uses CanOpener here",
            "uses Can.Opener here",
            "uses CAN OPENER here",
            "uses canOpener here",
        ] {
            let findings = check(text, &[], &["can-opener"], &[]);

            assert_eq!(findings.len(), 1, "{text}: {findings:?}");
            assert_eq!(findings[0].kind, LeakKind::Name);
        }

        for text in ["uses a scan opener here", "uses an opener"] {
            assert_clean(&check(text, &[], &["can-opener"], &[]));
        }

        // A camel or Pascal case name is found spaced and joined too
        assert_eq!(check("a widget co ltd", &[], &["WidgetCo"], &[]).len(), 1);
        assert_eq!(check("a widget_co ltd", &[], &["WidgetCo"], &[]).len(), 1);
        assert_eq!(check("a widgetco ltd", &[], &["WidgetCo"], &[]).len(), 1);
    }

    #[test]
    fn generic_names_are_flagged_not_failed() {
        let names = ForbiddenNames {
            hard: Vec::new(),
            flag: vec!["notes".to_owned()],
        };
        let checks = check_spec(
            &spec_of("00-overview.md", "Users keep notes in folders."),
            "Notes are fine here.",
            &[],
            &names,
            &[],
        );

        assert_eq!(checks.findings, []);
        // The reviewer notes are not flagged, only the spec
        assert_eq!(checks.flags.len(), 1);
        assert_eq!(checks.flags[0].file, "00-overview.md");
        assert!(checks.flags[0].excerpt.contains("notes"));
    }

    #[test]
    fn generic_names_and_allowed_names_sort_out() {
        let dir = tempfile::tempdir().unwrap();
        let mut run = names_run(dir.path(), "https://example.com/acmeco/notes");

        let names = forbidden_names(&run);

        assert!(names.flag.iter().any(|n| n == "notes"));
        assert!(!names.hard.iter().any(|n| n == "notes"));
        assert!(names.hard.iter().any(|n| n == "acmeco"));

        run.state.options.allowed_names = vec!["Acmeco".to_owned()];

        let names = forbidden_names(&run);

        assert!(!names.hard.iter().any(|n| n == "acmeco"));
        // The repo name is the original's own name, so it stays forbidden
        assert!(names.flag.iter().any(|n| n == "notes"));
    }

    #[test]
    fn the_targets_own_names_cannot_be_exempted() {
        let dir = tempfile::tempdir().unwrap();

        for allowed in ["notes", "Notes", "NOTES"] {
            let mut run = names_run(dir.path(), "https://example.com/acmeco/notes");

            run.state.options.allowed_names = vec!["acmeco".to_owned(), allowed.to_owned()];

            let error = super::forbidden_names(&run).unwrap_err();

            assert!(matches!(error, crate::Error::Config(_)), "{error:?}");
            assert!(error.to_string().contains("display name or repo name"));
        }

        let mut web = run_for(
            Target::Web {
                url: "https://quillnib.example/".to_owned(),
            },
            dir.path(),
        );

        web.state.options.allowed_names = vec!["other".to_owned()];
        assert!(super::forbidden_names(&web).is_ok());

        web.state.options.allowed_names = vec![web.state.target.display_name()];
        assert!(super::forbidden_names(&web).is_err());
    }

    #[test]
    fn distinctive_names_match_inside_longer_identifiers() {
        for text in [
            "a QuillnibClient class",
            "the Quillnibs are many",
            "use quillnib_client here",
            "MyQuillnib wraps it",
            "a quillnibCore thing",
        ] {
            let findings = check(text, &[], &["quillnib"], &[]);

            assert_eq!(findings.len(), 1, "{text}: {findings:?}");
            assert_eq!(findings[0].kind, LeakKind::Name);
            assert!(findings[0].excerpt.contains("[name]"), "{findings:?}");
            assert!(
                !findings[0].excerpt.to_lowercase().contains("quillnib"),
                "{findings:?}"
            );
        }

        // Mid-word hits do not count, and short or generic names stay whole-token
        assert_clean(&check("an xquillnib here", &[], &["quillnib"], &[]));
        assert_clean(&check("an acmes thing", &[], &["acme"], &[]));
        assert_clean(&check("the clientele", &[], &["client"], &[]));
    }

    #[test]
    fn a_squashed_match_keeps_a_mapping_to_the_original_text() {
        let text = format!(
            "{} QuillnibClient {}",
            "lead ".repeat(30),
            "tail ".repeat(30)
        );
        let findings = check(&text, &[], &["quillnib"], &[]);

        assert_eq!(findings.len(), 1);
        assert!(findings[0].excerpt.contains("[name]"));
        assert!(findings[0].excerpt.contains("lead"));
        assert!(findings[0].excerpt.contains("tail"));
        assert!(!findings[0].excerpt.contains("Client"));
    }

    #[test]
    fn names_are_redacted_before_excerpts_are_cut() {
        // The name straddles the 120 character cut, so a cut first would leave a fragment
        let text = format!("{} QuillnibClient {TWELVE}", "x".repeat(103));
        let sources = [text.as_str()];
        let findings = check(&text, &sources, &["quillnib"], &[]);

        assert!(
            findings.iter().any(|f| f.kind == LeakKind::SharedText),
            "{findings:?}"
        );

        for finding in &findings {
            let lower = finding.excerpt.to_lowercase();

            assert!(!lower.contains("quill"), "{finding:?}");
            assert!(!lower.contains("nib"), "{finding:?}");
        }
    }

    #[test]
    fn license_style_names_need_a_boundary_and_a_text_extension() {
        for name in [
            "LICENSE",
            "LICENSE-MIT",
            "LICENSE.md",
            "license.txt",
            "COPYING",
            "COPYING.txt",
            "NOTICE.rst",
            "CHANGELOG.md",
            "LICENSE-APACHE-2.0",
        ] {
            assert!(super::excluded_file(name), "{name}");
        }

        for name in [
            "NoticeBoard.tsx",
            "licenseManager.ts",
            "changelogParser.rs",
            "LicenseChecker",
            "notices.md",
            "license.rs",
            "copying.py",
        ] {
            assert!(!super::excluded_file(name), "{name}");
        }
    }

    #[test]
    fn only_minifiable_files_are_dropped_for_long_lines() {
        let dir = tempfile::tempdir().unwrap();
        let run = names_run(dir.path(), "https://example.com/acmeco/widgetry");
        let source = dir.path().join("study/source");
        let long = "word ".repeat(1500);

        std::fs::create_dir_all(&source).unwrap();

        for name in [
            "a.js", "b.mjs", "c.cjs", "d.css", "e.json", "f.map", "g.svg",
        ] {
            std::fs::write(source.join(name), &long).unwrap();
        }

        for name in ["prose.md", "notes.txt", "page.html", "main.rs"] {
            std::fs::write(source.join(name), &long).unwrap();
        }

        let coverage = collect_source_texts(&run).unwrap().coverage;

        assert_eq!(coverage.skipped_minified, 7);
        assert_eq!(coverage.files_scanned, 4);
    }

    #[test]
    fn build_dirs_are_excluded_only_at_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let run = names_run(dir.path(), "https://example.com/acmeco/widgetry");
        let source = dir.path().join("study/source");

        for sub in [
            "vendor",
            "build",
            "src/build",
            "src/vendor",
            "pkg/node_modules/dep",
            "pkg/.git",
        ] {
            std::fs::create_dir_all(source.join(sub)).unwrap();
        }

        std::fs::write(source.join("vendor/a.txt"), "12345").unwrap();
        std::fs::write(source.join("build/b.txt"), "123").unwrap();
        std::fs::write(source.join("src/build/c.txt"), "kept build").unwrap();
        std::fs::write(source.join("src/vendor/d.txt"), "kept vendor").unwrap();
        std::fs::write(source.join("pkg/node_modules/dep/e.js"), "1234567").unwrap();
        std::fs::write(source.join("pkg/.git/f"), "12").unwrap();

        let corpus = collect_source_texts(&run).unwrap();
        let coverage = &corpus.coverage;

        assert_eq!(coverage.files_scanned, 2);
        assert_eq!(coverage.excluded_dirs, 4);
        assert_eq!(coverage.excluded_dir_bytes.get("vendor"), Some(&5));
        assert_eq!(coverage.excluded_dir_bytes.get("build"), Some(&3));
        assert_eq!(
            coverage.excluded_dir_bytes.get("pkg/node_modules"),
            Some(&7)
        );
        assert_eq!(coverage.excluded_dir_bytes.get("pkg/.git"), Some(&2));
        assert!(corpus.texts.iter().any(|t| t == "kept build"));
        assert!(corpus.texts.iter().any(|t| t == "kept vendor"));
    }

    #[test]
    fn skipped_cap_counts_only_files_that_would_have_been_scanned() {
        let dir = tempfile::tempdir().unwrap();
        let run = names_run(dir.path(), "https://example.com/acmeco/widgetry");
        let source = dir.path().join("study/source");

        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("a.txt"), "aaaa").unwrap();
        std::fs::write(source.join("b.txt"), "bbbb").unwrap();
        std::fs::write(source.join("bin.dat"), b"abc\0def").unwrap();
        std::fs::write(source.join("min.js"), "x".repeat(6000)).unwrap();
        std::fs::write(source.join("zz.lock"), "locked").unwrap();

        let coverage = collect_source_texts_capped(&run, 6).unwrap().coverage;

        assert!(coverage.cap_reached);
        assert_eq!(coverage.skipped_cap, 1);
        assert_eq!(coverage.skipped_binary, 1);
        assert_eq!(coverage.skipped_minified, 1);
        assert_eq!(coverage.skipped_excluded, 1);
        assert_eq!(coverage.files_scanned, 1);

        // Nothing but skipped kinds never reaches the cap
        std::fs::remove_file(source.join("a.txt")).unwrap();
        std::fs::remove_file(source.join("b.txt")).unwrap();

        assert!(
            !collect_source_texts_capped(&run, 6)
                .unwrap()
                .coverage
                .cap_reached
        );
    }

    #[test]
    fn the_generic_list_covers_common_app_words() {
        for word in ["todo", "kanban", "studio", "wiki", "tracker", "photos"] {
            assert!(super::GENERIC.contains(&word), "{word}");
        }

        assert!(super::GENERIC.len() >= 150);
    }

    #[test]
    fn reviewer_notes_are_checked_as_a_file() {
        let names = ForbiddenNames {
            hard: vec!["widgetco".to_owned()],
            flag: Vec::new(),
        };
        let checks = check_spec(
            &spec_of("00-overview.md", "Clean."),
            "- 60-ui.md: looks like WidgetCo (reason: x)",
            &[],
            &names,
            &[],
        );

        assert_eq!(checks.findings.len(), 1);
        assert_eq!(checks.findings[0].file, "REVIEW.md");
    }

    #[test]
    fn a_repetitive_spec_cannot_hide_a_longer_run() {
        let block = "alpha bravo charlie delta echo foxtrot golf hotel india juliet kilo lima";
        let tail = "mike november oscar papa quebec";
        // The block repeats far past the per-window position cap, then the tail follows once
        let spec = format!("{} {tail}", vec![block; 40].join(" "));
        let source = format!("zzz {block} {tail} yyy");
        let findings = check(&spec, &[&source], &[], &[]);

        assert!(
            findings.iter().any(|f| f.excerpt.starts_with("17 tokens:")),
            "{findings:?}"
        );
    }

    #[test]
    fn shared_run_excerpts_never_carry_a_full_run() {
        let findings = check(TWELVE, &[TWELVE], &[], &[]);

        assert_eq!(findings.len(), 1);
        assert!(longest_common_run(TWELVE, &findings[0].excerpt) < 12);
    }

    #[test]
    fn coverage_counts_skips_and_decodes_lossily() {
        let dir = tempfile::tempdir().unwrap();
        let run = names_run(dir.path(), "https://example.com/acmeco/widgetry");
        let source = dir.path().join("study/source");

        for sub in ["node_modules/x", "vendor", "target", "dist", "build", "src"] {
            std::fs::create_dir_all(source.join(sub)).unwrap();
        }

        std::fs::write(source.join("node_modules/x/a.js"), "skipped dir").unwrap();
        std::fs::write(source.join("vendor/a.txt"), "skipped dir").unwrap();
        std::fs::write(source.join("LICENSE"), "license text").unwrap();
        std::fs::write(source.join("COPYING.md"), "copying text").unwrap();
        std::fs::write(source.join("NOTICE"), "notice text").unwrap();
        std::fs::write(source.join("CHANGELOG.md"), "changes").unwrap();
        std::fs::write(source.join("Cargo.lock"), "lock").unwrap();
        std::fs::write(source.join("go.sum"), "sum").unwrap();
        std::fs::write(source.join("app.min.js"), "min").unwrap();
        std::fs::write(source.join("bundle.js"), "x".repeat(6000)).unwrap();
        std::fs::write(source.join("src/a.txt"), "kept text").unwrap();
        std::fs::write(source.join("src/latin.txt"), b"caf\xe9 au lait").unwrap();
        std::fs::write(source.join("bin.dat"), b"abc\0def").unwrap();
        std::fs::write(source.join("huge.txt"), vec![b'a'; 3 * 1024 * 1024]).unwrap();

        let corpus = collect_source_texts(&run).unwrap();
        let coverage = &corpus.coverage;

        assert_eq!(coverage.files_scanned, 2);
        assert_eq!(coverage.lossy_files, 1);
        assert_eq!(coverage.skipped_excluded, 7);
        assert_eq!(coverage.skipped_minified, 1);
        assert_eq!(coverage.skipped_binary, 1);
        assert_eq!(coverage.skipped_too_large, 1);
        assert_eq!(coverage.excluded_dirs, 5);
        assert_eq!(coverage.excluded_dir_bytes.get("vendor"), Some(&11));
        assert!(!coverage.cap_reached);
        assert!(!coverage.visible_text_only);
        assert!(corpus.texts.iter().any(|t| t.contains("caf")));
    }

    #[test]
    fn the_size_cap_is_recorded() {
        let dir = tempfile::tempdir().unwrap();
        let run = names_run(dir.path(), "https://example.com/acmeco/widgetry");
        let source = dir.path().join("study/source");

        std::fs::create_dir_all(&source).unwrap();
        std::fs::write(source.join("a.txt"), "aaaa").unwrap();
        std::fs::write(source.join("b.txt"), "bbbb").unwrap();

        let corpus = collect_source_texts_capped(&run, 6).unwrap();

        assert!(corpus.coverage.cap_reached);
        assert_eq!(corpus.coverage.skipped_cap, 1);
        assert_eq!(corpus.coverage.files_scanned, 1);
        assert!(
            !collect_source_texts_capped(&run, 100)
                .unwrap()
                .coverage
                .cap_reached
        );
    }
}
