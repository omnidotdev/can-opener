//! Code clone detection by winnowing
//!
//! Source is normalized (comments and whitespace dropped, identifiers become `I`, literals `L`),
//! cut into 15-token windows, hashed, and thinned by robust winnowing (Schleimer, Wilkerson, and
//! Aiken, 2003) so that any shared stretch of 24 or more tokens leaves at least one shared
//! fingerprint. The original's fingerprints go into one index and every rebuild file is looked
//! up in it, so the cost grows with the size of the two trees and not with their product.
//!
//! A shared fingerprint only counts once the tokens behind it are compared one by one, so a
//! hash collision can neither raise a score nor fake a run

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::files::SkipClass;
use super::lex::{Family, Kind, lex, normal};

/// Tokens per hashed window
pub const K: usize = 15;

/// Windows per winnowing step
pub const W: usize = 10;

/// File pairs scoring above this are listed in the report
pub const REPORT_ABOVE: f64 = 0.15;

/// A file pair scoring above this fails the audit
pub const FAIL_ABOVE: f64 = 0.30;

/// A shared normalized run of this many tokens fails the audit
pub const FAIL_RUN: usize = 25;

/// Files with fewer tokens than this are left out of the similarity ratio, since a few tokens
/// score high by chance; long runs are still checked in them
pub const MIN_RATIO_TOKENS: usize = 50;

/// A run needs at least this many different tokens to count: a stretch of closing braces or
/// repeated import lines is shared by every project
const MIN_DISTINCT: usize = 6;

/// The same, for a run that is mostly punctuation and import words: a config object shared by
/// every project on a stack
const MIN_DISTINCT_WEAK: usize = 12;

/// Share of punctuation and import tokens above which a run needs [`MIN_DISTINCT_WEAK`]
const WEAK_SHARE: f64 = 0.8;

/// Words that make a token part of an import declaration
const IMPORT_WORDS: [&str; 8] = [
    "import", "from", "export", "require", "use", "package", "module", "include",
];

/// Most places kept per fingerprint, so a repetitive original cannot make a lookup quadratic
const MAX_POSITIONS: usize = 32;

/// How two files compare
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ClonePair {
    /// Rebuild file, relative to the build folder
    pub rebuild_file: String,
    /// Original file, relative to the study material
    pub original_file: String,
    /// Shared fingerprints over the smaller fingerprint count, 0 for a file too small to score
    pub similarity: f64,
    /// Distinct fingerprints the two files share
    pub shared_fingerprints: usize,
    /// Longest shared run of normalized tokens
    pub longest_run: usize,
    /// Normalized tokens in the rebuild file
    pub rebuild_tokens: usize,
    /// Normalized tokens in the original file
    pub original_tokens: usize,
}

impl ClonePair {
    /// Whether the pair fails the audit
    #[must_use]
    pub fn fails(&self) -> bool {
        self.similarity > FAIL_ABOVE || self.longest_run >= FAIL_RUN
    }
}

/// The result of comparing a rebuild with the original
#[derive(Debug, Clone, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct CloneReport {
    /// Original files indexed
    pub original_files: usize,
    /// Rebuild files compared
    pub rebuild_files: usize,
    /// Pairs above [`REPORT_ABOVE`] or with a failing run, worst first
    pub pairs: Vec<ClonePair>,
    /// Highest similarity of any pair
    pub max_similarity: f64,
    /// Longest shared run of any pair
    pub max_run: usize,
    /// Pairs that fail the audit
    pub failing: usize,
    /// Fingerprint positions dropped because a fingerprint was already at its position limit
    /// (a repetitive original; the comparison saw fewer places for it)
    #[serde(default)]
    pub position_cap_hits: usize,
    /// Rebuild files left out of the comparison as stack scaffolding (tool config files and
    /// re-export shims) that passed the text check
    #[serde(default)]
    pub scaffold_exempt: SkipClass,
}

impl CloneReport {
    /// Whether the clone check passed
    #[must_use]
    pub const fn passed(&self) -> bool {
        self.failing == 0
    }
}

/// Token text to a small integer, so tokens compare exactly and cheaply
#[derive(Default)]
struct Interner {
    ids: HashMap<String, u32>,
}

impl Interner {
    fn id(&mut self, token: &str) -> u32 {
        if let Some(id) = self.ids.get(token) {
            return *id;
        }

        let id = u32::try_from(self.ids.len()).unwrap_or(u32::MAX);

        self.ids.insert(token.to_owned(), id);

        id
    }
}

/// A normalized file and its fingerprints
struct Doc {
    path: String,
    tokens: Vec<u32>,
    fingerprints: Vec<(u64, usize)>,
}

/// The fingerprints of `tokens` as `(hash, position)` pairs, one per winnowing choice
///
/// Robust winnowing: in each window of [`W`] hashes the rightmost minimum is chosen, and a
/// choice already made by the previous window is not repeated
fn fingerprints(tokens: &[u32]) -> Vec<(u64, usize)> {
    if tokens.len() < K {
        return Vec::new();
    }

    let hashes: Vec<u64> = tokens.windows(K).map(hash_window).collect();
    let mut out: Vec<(u64, usize)> = Vec::new();

    if hashes.len() <= W {
        let (at, hash) = rightmost_min(&hashes, 0);

        out.push((hash, at));

        return out;
    }

    for start in 0..=hashes.len() - W {
        let (at, hash) = rightmost_min(&hashes[start..start + W], start);

        if out.last().is_none_or(|last| last.1 != at) {
            out.push((hash, at));
        }
    }

    out
}

fn rightmost_min(window: &[u64], offset: usize) -> (usize, u64) {
    let mut best = (offset, window[0]);

    for (at, hash) in window.iter().enumerate() {
        if *hash <= best.1 {
            best = (offset + at, *hash);
        }
    }

    best
}

fn hash_window(tokens: &[u32]) -> u64 {
    // FNV-1a over the token ids, then a final mix so nearby ids spread out
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;

    for token in tokens {
        for byte in token.to_le_bytes() {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
    }

    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^ (hash >> 29)
}

/// Tools whose configuration files are scaffolding
const CONFIGS: [&str; 15] = [
    "vite", "next", "nuxt", "svelte", "astro", "tailwind", "postcss", "eslint", "prettier", "jest",
    "vitest", "babel", "webpack", "rollup", "tsup",
];

/// Extensions of script configuration files
const CONFIG_EXTENSIONS: [&str; 6] = ["js", "cjs", "mjs", "ts", "mts", "cts"];

/// Extensions a `.<tool>rc` file may carry
const RC_EXTENSIONS: [&str; 7] = ["json", "json5", "js", "cjs", "mjs", "yaml", "yml"];

/// Tools with an rc file
const RC_TOOLS: [&str; 4] = ["eslint", "prettier", "babel", "stylelint"];

/// List-style dotfiles that are scaffolding: a rebuild written from the spec legitimately lists
/// much the same entries
const LIST_DOTFILES: [&str; 11] = [
    ".gitignore",
    ".dockerignore",
    ".npmignore",
    ".prettierignore",
    ".eslintignore",
    ".gitattributes",
    ".editorconfig",
    ".nvmrc",
    ".node-version",
    ".tool-versions",
    ".python-version",
];

/// Most lines of a scaffold file that is left out of the comparison
const SCAFFOLD_MAX_LINES: usize = 200;

/// Most bytes of a scaffold file that is left out of the comparison
const SCAFFOLD_MAX_BYTES: usize = 8 * 1024;

/// Most bytes of a re-export shim
const SHIM_MAX_BYTES: usize = 2 * 1024;

fn has_extension(name: &str, ext: &str) -> bool {
    std::path::Path::new(name)
        .extension()
        .is_some_and(|found| found.eq_ignore_ascii_case(ext))
}

fn config_of(name: &str, tools: &[&str]) -> bool {
    CONFIG_EXTENSIONS.iter().any(|ext| {
        name.strip_suffix(&format!(".{ext}"))
            .and_then(|stem| stem.strip_suffix(".config"))
            .is_some_and(|tool| tools.contains(&tool))
    })
}

/// Whether a path names stack scaffolding: tool configuration that every project on a stack
/// writes alike
///
/// Only exact names count: `<tool>.config.<script extension>` for the known tools, `.<tool>rc`
/// with an optional data or script extension, `tsconfig*.json`, `Dockerfile`, and a few others
#[must_use]
pub fn is_scaffold_name(path: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();

    config_of(&name, &CONFIGS)
        || (name.starts_with("vitest.workspace.")
            && CONFIG_EXTENSIONS
                .iter()
                .any(|ext| has_extension(&name, ext)))
        || RC_TOOLS.iter().any(|tool| {
            let rc = format!(".{tool}rc");

            name == rc
                || name
                    .strip_prefix(&format!("{rc}."))
                    .is_some_and(|ext| RC_EXTENSIONS.contains(&ext))
        })
        || (name.starts_with("tsconfig") && has_extension(&name, "json"))
        || name == "jsconfig.json"
        || name == "build.rs"
        || name == "dockerfile"
        || name.starts_with("dockerfile.")
        || (name.starts_with("docker-compose")
            && (has_extension(&name, "yml") || has_extension(&name, "yaml")))
        || name == ".env.example"
        || name == "setup.cfg"
        || LIST_DOTFILES.contains(&name.as_str())
}

/// Whether a scaffold-named file is small enough to be left out of the comparison: under 200
/// lines and 8 KB
fn scaffold_sized(text: &str) -> bool {
    text.lines().count() < SCAFFOLD_MAX_LINES && text.len() < SCAFFOLD_MAX_BYTES
}

/// Whether a file is a re-export shim: `index.*` of fewer than 20 lines and 2 KB
fn is_shim(path: &str, text: &str) -> bool {
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();

    name.starts_with("index.") && text.lines().count() < 20 && text.len() < SHIM_MAX_BYTES
}

#[allow(clippy::cast_precision_loss)]
fn weak_share(weak: &[bool]) -> f64 {
    weak.iter().filter(|flag| **flag).count() as f64 / weak.len().max(1) as f64
}

fn is_weak(kind: Kind, text: &str) -> bool {
    kind == Kind::Punct
        || (kind == Kind::Keyword
            && IMPORT_WORDS
                .iter()
                .any(|word| text.eq_ignore_ascii_case(word)))
}

/// The tokens of a file and which of them are weak, imports left out
fn normalize(path: &str, text: &str, interner: &mut Interner) -> Option<(Vec<u32>, Vec<bool>)> {
    let family = super::text::token_family(path)?;
    let rust = path.to_ascii_lowercase().ends_with(".rs");
    let text = strip_declarations(text, family);
    let lexemes = lex(&text, family, rust && family == Family::CLike);
    let tokens = lexemes
        .iter()
        .map(|lexeme| interner.id(&normal(lexeme)))
        .collect();
    let weak = lexemes
        .iter()
        .map(|lexeme| is_weak(lexeme.kind, lexeme.text))
        .collect();

    Some((tokens, weak))
}

/// A multi-line declaration: how it starts, what its lines look like, and how it ends
struct Block {
    start: Regex,
    inner: Regex,
    end: Regex,
}

/// Declarations that fit on one line, and multi-line ones, for one family
struct Declarations {
    single: Vec<Regex>,
    blocks: Vec<Block>,
}

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern")
}

static C_LIKE_DECLARATIONS: LazyLock<Declarations> = LazyLock::new(|| Declarations {
    single: vec![
        re(
            r#"^\s*import\s+(?:type\s+)?(?:[\w$*\s,{}]+\s+from\s+)?['"][^'"]+['"]\s*(?:(?:assert|with)\s*\{[^}]*\}\s*)?;?\s*$"#,
        ),
        re(
            r#"^\s*export\s+(?:type\s+)?(?:\*(?:\s+as\s+[\w$]+)?|\{[\w$\s,]*\})\s+from\s+['"][^'"]+['"]\s*;?\s*$"#,
        ),
        re(
            r#"^\s*(?:const|let|var)\s+[\w$\s,{}:]+=\s*require\(\s*['"][^'"]+['"]\s*\)(?:\.[\w$]+)?\s*;?\s*$"#,
        ),
        re(r"^\s*(?:pub(?:\([\w\s:]+\))?\s+)?use\s+[\w:{}\s,*]+;\s*$"),
        re(r"^\s*(?:pub\s+)?mod\s+\w+\s*;\s*$"),
        re(r"^\s*extern\s+crate\s+\w+(?:\s+as\s+\w+)?\s*;\s*$"),
        re(r"^\s*package\s+[\w.]+\s*;?\s*$"),
        re(r#"^\s*import\s+(?:\w+\s+|\.\s+|_\s+)?"[^"]+"\s*$"#),
        re(r"^\s*(?:import|using|use)\s+(?:static\s+)?[\w.:\\*]+(?:\s+as\s+\w+)?\s*;?\s*$"),
        re(r#"^\s*#\s*include\s*[<"][^>"]+[>"]\s*$"#),
        re(r"^\s*#\s*pragma\s+once\s*$"),
    ],
    blocks: vec![
        Block {
            start: re(r"^\s*(?:import|export)\s+(?:type\s+)?(?:[\w$]+\s*,\s*)?\{[\w$\s,:]*$"),
            inner: re(r"^\s*[\w$\s,:]*$"),
            end: re(r#"^\s*\}\s*from\s*['"][^'"]+['"]\s*;?\s*$"#),
        },
        Block {
            start: re(r"^\s*(?:pub(?:\([\w\s:]+\))?\s+)?use\s+[\w:{},\s*]*\{[\w:{},\s*]*$"),
            inner: re(r"^\s*[\w:{},\s*]*$"),
            end: re(r"^\s*[\w:{},\s*]*\}\s*;\s*$"),
        },
        Block {
            start: re(r"^\s*import\s*\(\s*$"),
            inner: re(r#"^\s*(?:(?:\w+|\.)\s+)?"[^"]+"\s*$|^\s*$"#),
            end: re(r"^\s*\)\s*$"),
        },
    ],
});

static PYTHON_DECLARATIONS: LazyLock<Declarations> = LazyLock::new(|| Declarations {
    single: vec![
        re(r"^\s*import\s+[\w.]+(?:\s+as\s+\w+)?(?:\s*,\s*[\w.]+(?:\s+as\s+\w+)?)*\s*$"),
        re(r"^\s*from\s+[\w.]+\s+import\s+(?:[\w*]+(?:\s+as\s+\w+)?(?:\s*,\s*)?)+\s*$"),
    ],
    blocks: vec![Block {
        start: re(r"^\s*from\s+[\w.]+\s+import\s*\(\s*$"),
        inner: re(r"^\s*[\w\s,]*$"),
        end: re(r"^\s*\)\s*$"),
    }],
});

static RUBY_DECLARATIONS: LazyLock<Declarations> = LazyLock::new(|| Declarations {
    single: vec![re(
        r#"^\s*(?:require|require_relative|load)\s*\(?\s*['"][^'"]+['"]\s*\)?\s*$"#,
    )],
    blocks: Vec::new(),
});

static SHELL_DECLARATIONS: LazyLock<Declarations> = LazyLock::new(|| Declarations {
    single: vec![re(r"^\s*(?:source|\.)\s+\S+\s*$")],
    blocks: Vec::new(),
});

/// `text` with the lines that only declare imports (and the package or module) blanked out
///
/// A line goes only when the whole line is a declaration, so code on the same line as an import
/// stays. A multi-line import goes only when it ends where its kind ends, so an unfinished one
/// stays too
pub(crate) fn strip_declarations(text: &str, family: Family) -> Cow<'_, str> {
    let rules: &Declarations = match family {
        Family::CLike => &C_LIKE_DECLARATIONS,
        Family::Python => &PYTHON_DECLARATIONS,
        Family::Ruby => &RUBY_DECLARATIONS,
        Family::Shell => &SHELL_DECLARATIONS,
        Family::Words => return Cow::Borrowed(text),
    };
    let mut out = String::with_capacity(text.len());
    let mut pending: Vec<&str> = Vec::new();
    let mut block: Option<&Block> = None;

    let blank = |out: &mut String| out.push('\n');

    for line in text.split_inclusive('\n') {
        let content = line.trim_end_matches(['\n', '\r']);

        if let Some(open) = block {
            if open.end.is_match(content) {
                for _ in &pending {
                    blank(&mut out);
                }

                blank(&mut out);
                pending.clear();
                block = None;

                continue;
            }

            if open.inner.is_match(content) {
                pending.push(line);

                continue;
            }

            // Not what the declaration looks like: it was code, keep everything
            for held in std::mem::take(&mut pending) {
                out.push_str(held);
            }

            block = None;
        }

        if rules.single.iter().any(|rule| rule.is_match(content)) {
            blank(&mut out);

            continue;
        }

        if let Some(open) = rules
            .blocks
            .iter()
            .find(|open| open.start.is_match(content))
        {
            pending.push(line);
            block = Some(open);

            continue;
        }

        out.push_str(line);
    }

    for held in pending {
        out.push_str(held);
    }

    Cow::Owned(out)
}

/// A shared run: `(rebuild start, original start, length)`
type Run = (usize, usize, usize);

/// The original's fingerprint index
pub struct Detector {
    interner: Interner,
    originals: Vec<Doc>,
    index: HashMap<u64, Vec<(usize, usize)>>,
    cap_hits: usize,
}

impl Default for Detector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector {
    /// An empty index
    #[must_use]
    pub fn new() -> Self {
        Self {
            interner: Interner::default(),
            originals: Vec::new(),
            index: HashMap::new(),
            cap_hits: 0,
        }
    }

    /// Add one original file; files that are not source code are ignored
    pub fn add_original(&mut self, path: &str, text: &str) {
        let Some((tokens, _)) = normalize(path, text, &mut self.interner) else {
            return;
        };
        let fingerprints = fingerprints(&tokens);
        let doc = self.originals.len();

        for (hash, at) in &fingerprints {
            let slot = self.index.entry(*hash).or_default();

            if slot.len() < MAX_POSITIONS {
                slot.push((doc, *at));
            } else {
                self.cap_hits += 1;
            }
        }

        self.originals.push(Doc {
            path: path.to_owned(),
            tokens,
            fingerprints,
        });
    }

    /// Original files indexed
    #[must_use]
    pub const fn original_files(&self) -> usize {
        self.originals.len()
    }

    /// Fingerprint positions dropped at the per-fingerprint limit
    #[must_use]
    pub const fn cap_hits(&self) -> usize {
        self.cap_hits
    }

    /// Compare one rebuild file with the index; the pairs found, in original file order
    pub fn compare(&mut self, path: &str, text: &str) -> Vec<ClonePair> {
        let Some((tokens, weak)) = normalize(path, text, &mut self.interner) else {
            return Vec::new();
        };
        let prints = fingerprints(&tokens);
        let own_distinct: HashSet<u64> = prints.iter().map(|print| print.0).collect();
        let mut shared: HashMap<usize, HashSet<u64>> = HashMap::new();
        let mut runs: HashMap<usize, Run> = HashMap::new();
        // Furthest rebuild position already measured on a diagonal, so one run is measured once
        let mut measured: HashMap<(usize, isize), usize> = HashMap::new();

        for (hash, at) in &prints {
            for &(doc, there) in self.index.get(hash).into_iter().flatten() {
                let original = &self.originals[doc];

                // The window itself must match token for token
                if original.tokens[there..there + K] != tokens[*at..*at + K] {
                    continue;
                }

                // A window that is nearly all punctuation and import words is shared by every
                // project on a stack, so it does not raise the similarity
                if weak_share(&weak[*at..*at + K]) <= WEAK_SHARE {
                    shared.entry(doc).or_default().insert(*hash);
                }

                let diagonal =
                    isize::try_from(there).unwrap_or(0) - isize::try_from(*at).unwrap_or(0);

                if measured.get(&(doc, diagonal)).is_some_and(|end| *at < *end) {
                    continue;
                }

                let (start, len) = extend(&tokens, *at, &original.tokens, there);

                measured.insert((doc, diagonal), start + len);

                if len >= FAIL_RUN {
                    let span = start..start + len;
                    let needed = if weak_share(&weak[span.clone()]) > WEAK_SHARE {
                        MIN_DISTINCT_WEAK
                    } else {
                        MIN_DISTINCT
                    };

                    if distinct(&tokens[span]) < needed {
                        continue;
                    }
                }

                let better = runs.get(&doc).is_none_or(|best| len > best.2);

                if better {
                    runs.insert(doc, (start, there + start - *at, len));
                }
            }
        }

        let mut pairs = Vec::new();

        for (doc, original) in self.originals.iter().enumerate() {
            let Some(hashes) = shared.get(&doc) else {
                continue;
            };
            let original_distinct: HashSet<u64> =
                original.fingerprints.iter().map(|print| print.0).collect();
            let scored =
                tokens.len() >= MIN_RATIO_TOKENS && original.tokens.len() >= MIN_RATIO_TOKENS;
            let smaller = own_distinct.len().min(original_distinct.len());
            #[allow(clippy::cast_precision_loss)]
            let similarity = if scored && smaller > 0 {
                hashes.len() as f64 / smaller as f64
            } else {
                0.0
            };
            let longest_run = runs.get(&doc).map_or(0, |run| run.2);

            if similarity > REPORT_ABOVE || longest_run >= FAIL_RUN {
                pairs.push(ClonePair {
                    rebuild_file: path.to_owned(),
                    original_file: original.path.clone(),
                    similarity: round(similarity),
                    shared_fingerprints: hashes.len(),
                    longest_run,
                    rebuild_tokens: tokens.len(),
                    original_tokens: original.tokens.len(),
                });
            }
        }

        pairs
    }
}

fn round(value: f64) -> f64 {
    (value * 10_000.0).round() / 10_000.0
}

fn distinct(tokens: &[u32]) -> usize {
    tokens.iter().collect::<HashSet<_>>().len()
}

/// Grow the match of `a` at `a_at` and `b` at `b_at` both ways; the run's start in `a` and its
/// length
const fn extend(a: &[u32], a_at: usize, b: &[u32], b_at: usize) -> (usize, usize) {
    let mut back = 0;

    while back < a_at && back < b_at {
        let (x, y) = (a_at - back - 1, b_at - back - 1);

        if a[x] != b[y] {
            break;
        }

        back += 1;
    }

    let mut forward = 0;

    while a_at + forward < a.len()
        && b_at + forward < b.len()
        && a[a_at + forward] == b[b_at + forward]
    {
        forward += 1;
    }

    (a_at - back, back + forward)
}

/// Compare every rebuild file with every original file, through the index
///
/// Both lists are `(path, text)` pairs. Files that are not source code are skipped
#[must_use]
pub fn detect<P: AsRef<str>, T: AsRef<str>>(
    original: &[(P, T)],
    rebuild: &[(P, T)],
) -> CloneReport {
    detect_with(original, rebuild, &HashSet::new())
}

/// [`detect`] with the stack scaffolding of the rebuild left out of the comparison
///
/// A rebuild file named like tool configuration (`vite.config.ts`, `tsconfig.json`,
/// `Dockerfile`, ...) or a short `index.*` re-export shim is not compared, since every project
/// on the same stack writes it alike, unless its path is in `text_failed`: a scaffold file that
/// fails the text check loses the exemption. The original's files are all indexed
#[must_use]
#[allow(clippy::cast_precision_loss)]
pub fn detect_with<P: AsRef<str>, T: AsRef<str>, S: std::hash::BuildHasher>(
    original: &[(P, T)],
    rebuild: &[(P, T)],
    text_failed: &HashSet<String, S>,
) -> CloneReport {
    let mut detector = Detector::new();

    for (path, text) in original {
        detector.add_original(path.as_ref(), text.as_ref());
    }

    let mut report = CloneReport {
        original_files: detector.original_files(),
        ..CloneReport::default()
    };

    for (path, text) in rebuild {
        let (path, text) = (path.as_ref(), text.as_ref());

        if super::text::token_family(path).is_none() {
            continue;
        }

        report.rebuild_files += 1;

        let pairs = detector.compare(path, text);
        let candidate = ((is_scaffold_name(path) && scaffold_sized(text)) || is_shim(path, text))
            && !text_failed.contains(path);

        if candidate {
            // An exempt file still fails when it shares a long run with any original file, so a
            // copy renamed to a scaffold name does not pass
            let copied: Vec<ClonePair> = pairs
                .into_iter()
                .filter(|pair| pair.longest_run >= FAIL_RUN)
                .collect();

            if copied.is_empty() {
                report.scaffold_exempt.add(path);
            } else {
                report.pairs.extend(copied);
            }

            continue;
        }

        report.pairs.extend(pairs);
    }

    report.position_cap_hits = detector.cap_hits();
    report.pairs.sort_by(|a, b| {
        b.similarity
            .total_cmp(&a.similarity)
            .then(b.longest_run.cmp(&a.longest_run))
            .then_with(|| a.rebuild_file.cmp(&b.rebuild_file))
            .then_with(|| a.original_file.cmp(&b.original_file))
    });
    report.max_similarity = report
        .pairs
        .iter()
        .map(|pair| pair.similarity)
        .fold(0.0, f64::max);
    report.max_run = report
        .pairs
        .iter()
        .map(|pair| pair.longest_run)
        .max()
        .unwrap_or(0);
    report.failing = report.pairs.iter().filter(|pair| pair.fails()).count();

    report
}

#[cfg(test)]
mod tests {
    use super::{CloneReport, FAIL_RUN, detect, fingerprints};

    fn one(original: &str, rebuild: &str) -> CloneReport {
        detect(
            &[("orig/a.js".to_owned(), original.to_owned())],
            &[("new/b.js".to_owned(), rebuild.to_owned())],
        )
    }

    /// Distinct-looking statements: each line has its own shape, so identifiers renaming
    /// cannot make two different programs look alike
    fn program(seed: u32) -> String {
        let mut text = String::new();

        for n in 0..40 {
            let shape = (n * 7 + seed) % 6;
            let line = match shape {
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

    #[test]
    fn identical_files_score_one() {
        let text = program(1);
        let report = one(&text, &text);

        assert_eq!(report.pairs.len(), 1, "{report:?}");
        assert!((report.pairs[0].similarity - 1.0).abs() < 1e-9);
        assert!(!report.passed());
    }

    #[test]
    fn renamed_identifiers_still_score_high() {
        let original = program(1);
        let renamed = original
            .replace("value", "amount")
            .replace("total", "result")
            .replace("queue", "line")
            .replace("item", "entry")
            .replace("sum", "acc");
        let report = one(&original, &renamed);

        assert!(report.max_similarity > 0.9, "{report:?}");
        assert!(!report.passed());
    }

    #[test]
    fn whitespace_and_comments_do_not_matter() {
        let original = program(2);
        let changed = original
            .lines()
            .map(|line| format!("  // note\n\t{}   /* tail */", line.replace(' ', "  ")))
            .collect::<Vec<_>>()
            .join("\n\n");
        let report = one(&original, &changed);

        assert!(report.max_similarity > 0.95, "{report:?}");
    }

    #[test]
    fn unrelated_files_score_near_zero() {
        let rebuild = "
            class Greeter {
              constructor(name) { this.name = name; }
              greet() { return `hello ${this.name}`; }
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
        let report = one(&program(3), rebuild);

        assert!(report.passed(), "{report:?}");
        assert!(report.max_similarity <= 0.15, "{report:?}");
    }

    #[test]
    fn a_shared_run_of_25_tokens_fails_even_in_a_small_file() {
        // 26 varied tokens, copied verbatim into an otherwise different small file
        let shared = "if (a > 1) { return a + 2 * b - c; } else { while (d < 3) { d += 4; } }";
        let original = format!("{shared}\nfoo(1);");
        let rebuild = format!("const q = [];\nlog(q);\n{shared}\nexport {{ q }};");
        let report = one(&original, &rebuild);

        assert_eq!(report.pairs.len(), 1, "{report:?}");
        assert!(report.pairs[0].longest_run >= FAIL_RUN, "{report:?}");
        assert!(
            report.pairs[0].similarity.abs() < f64::EPSILON,
            "tiny files are not scored"
        );
        assert!(!report.passed());
    }

    #[test]
    fn a_shorter_shared_run_passes() {
        let original = "if (a > 1) { return a + 2 * b - c; } foo(1); bar(2); baz(3);";
        let rebuild = "import x from 'x'; if (a > 1) { return a + 2 * b - c; } qux();";
        let report = one(original, rebuild);

        assert!(report.passed(), "{report:?}");
    }

    #[test]
    fn a_run_of_one_repeated_token_does_not_count() {
        let original = format!("start(1, 2);\n{}\nend();", "}\n".repeat(60));
        let rebuild = format!("if (x) {{ y = 3; }}\n{}\nfinish(1);", "}\n".repeat(60));
        let report = one(&original, &rebuild);

        assert!(report.max_run < FAIL_RUN, "{report:?}");
    }

    #[test]
    fn other_languages_are_normalized_too() {
        let template = "def NAME(ARG, other):\n    # note\n    if ARG > 1:\n        return other * 2\n    return ARG - 3\n";
        let python = template
            .replace("NAME", "total")
            .replace("ARG", "value")
            .repeat(8);
        let renamed = template
            .replace("NAME", "calc")
            .replace("ARG", "count")
            .repeat(8);
        let report = detect(
            &[("o/a.py".to_owned(), python)],
            &[("n/b.py".to_owned(), renamed)],
        );

        assert!(report.max_similarity > 0.9, "{report:?}");
    }

    #[test]
    fn non_code_files_are_skipped() {
        let text = program(1);
        let report = detect(
            &[("a.md".to_owned(), text.clone())],
            &[("b.md".to_owned(), text)],
        );

        assert_eq!(report.original_files, 0);
        assert_eq!(report.rebuild_files, 0);
        assert!(report.passed());
    }

    #[test]
    fn winnowing_picks_a_fingerprint_from_every_window() {
        let tokens: Vec<u32> = (0..200_u64)
            .map(|n| u32::try_from(n * 2_654_435_761 % 97).unwrap())
            .collect();
        let prints = fingerprints(&tokens);
        let positions: Vec<usize> = prints.iter().map(|print| print.1).collect();

        // No two consecutive picks are further apart than the window
        assert!(
            positions
                .windows(2)
                .all(|pair| pair[1] - pair[0] <= super::W)
        );
        assert!(positions.first().is_some_and(|first| *first < super::W));
    }

    #[test]
    fn import_declarations_do_not_count() {
        let imports = (0..40)
            .map(|n| format!("import {{ part{n} }} from './parts/part{n}';\n"))
            .collect::<Vec<_>>()
            .concat();
        let multi = "import {\n  alpha,\n  beta,\n} from './x';\nuse std::{\n    fmt,\n    io,\n};\nfrom a import (\n b,\n)\n";
        let a = format!("{imports}{multi}export const a = 1;\n");
        let b = format!("{imports}{multi}export const b = \"two\";\n");

        assert!(one(&a, &b).passed());
        assert!(!super::strip_declarations(&a, super::Family::CLike).contains("part3"));

        // Code on the same line as an import stays
        let mixed = "import x from 'y'; function f() { return 1; }\n";

        assert_eq!(
            super::strip_declarations(mixed, super::Family::CLike),
            mixed
        );

        // An unfinished block is code, not an import
        let open = "import {\n  not_a_declaration(1);\n";

        assert_eq!(super::strip_declarations(open, super::Family::CLike), open);
    }

    #[test]
    fn scaffold_names_are_recognized() {
        for name in [
            "vite.config.ts",
            "web/next.config.mjs",
            "tsconfig.app.json",
            "build.rs",
            "Dockerfile",
            "docker-compose.dev.yml",
            ".eslintrc.cjs",
            "tailwind.config.js",
            ".env.example",
        ] {
            assert!(super::is_scaffold_name(name), "{name}");
        }

        for name in ["src/main.ts", "config.ts", "src/vite_helpers.ts"] {
            assert!(!super::is_scaffold_name(name), "{name}");
        }
    }

    #[test]
    fn a_run_of_mostly_punctuation_needs_more_distinct_tokens() {
        // A long table of the same few token kinds is shared by many projects
        let table = "f({}, [], {}, [], ());\n".repeat(8);

        assert!(one(&table, &table).passed(), "{:?}", one(&table, &table));
    }

    #[test]
    fn a_repetitive_original_records_the_position_cap() {
        let repeated = "if (a) { run(); }\n".repeat(200);
        let report = one(&repeated, "export const x = 1;\n");

        assert!(report.position_cap_hits > 0);
    }
}
