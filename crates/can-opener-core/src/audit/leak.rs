//! Deterministic leak checks for the clean spec
//!
//! Filter rewrites the raw spec; these checks then look for what must never reach Build: code
//! blocks, long runs of text shared with the original, the original's names, and planted
//! canaries. Text is compared as normalized tokens (lowercase alphanumeric words), so spacing,
//! punctuation, and case changes do not hide a copy

use std::collections::{HashMap, HashSet};
use std::path::Path;

use regex::{Regex, RegexBuilder};

use crate::Result;
use crate::run::{Run, Stage};
use crate::stages::spec::{SECTIONS, Spec, fence_of};
use crate::target::{Target, registrable_domain};

/// Tokens in the shortest shared run that counts as copied text
pub const MIN_RUN: usize = 12;

/// Most characters of an excerpt
const MAX_EXCERPT: usize = 120;

/// Fenced blocks with more content lines than this are code
const MAX_FENCE_LINES: usize = 3;

/// Most shared runs reported per file
const MAX_RUNS_PER_FILE: usize = 3;

/// Most spec positions kept per window hash, so a repetitive spec cannot make a scan quadratic
const MAX_POSITIONS: usize = 16;

/// Largest source file read, in bytes
const MAX_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Most source text read in total, in bytes
const MAX_CORPUS_BYTES: usize = 64 * 1024 * 1024;

/// Bytes sniffed for a NUL to detect binary files
const SNIFF_BYTES: usize = 8 * 1024;

/// Product of token counts up to which [`longest_common_run`] compares every pair exactly
const EXACT_LIMIT: usize = 4_000_000;

/// Base of the rolling window hash
const BASE: u64 = 0x0100_0000_01b3;

/// Words too generic to forbid as names
const GENERIC: [&str; 24] = [
    "app", "web", "www", "api", "docs", "doc", "site", "blog", "cli", "lib", "core", "server",
    "client", "main", "home", "mail", "dev", "test", "tests", "tool", "tools", "code", "project",
    "src",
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
}

/// One leak found in a spec file
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LeakFinding {
    /// Spec section file name
    pub file: String,
    /// Kind of leak
    pub kind: LeakKind,
    /// Short excerpt, at most 120 characters
    pub excerpt: String,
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
/// in the source plus the lengths of the runs found
fn find_runs<'a>(docs: &[Vec<u64>], sources: impl IntoIterator<Item = &'a str>) -> Vec<SharedRun> {
    let mut index: HashMap<u64, Vec<(usize, usize)>> = HashMap::new();

    for (doc, hashes) in docs.iter().enumerate() {
        for_each_window(hashes, MIN_RUN, |start, window| {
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

    for source in sources {
        let mut hashes = Vec::new();

        scan(source, |token| hashes.push(token.hash));

        for_each_window(&hashes, MIN_RUN, |at, window| {
            let Some(candidates) = index.get(&window) else {
                return;
            };

            for &(doc, start) in candidates {
                let spec = &docs[doc];

                // Only a run's first aligned token starts an extension, so each run is measured once
                if start > 0 && at > 0 && spec[start - 1] == hashes[at - 1] {
                    continue;
                }

                let len = spec[start..]
                    .iter()
                    .zip(&hashes[at..])
                    .take_while(|(a, b)| a == b)
                    .count();

                if len >= MIN_RUN {
                    runs.push(SharedRun { doc, start, len });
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
    let a: Vec<u64> = tokens(a).iter().map(|token| token.hash).collect();
    let b: Vec<u64> = tokens(b).iter().map(|token| token.hash).collect();

    if a.len().saturating_mul(b.len()) <= EXACT_LIMIT {
        let mut best = 0;
        let mut row = vec![0_usize; b.len() + 1];

        for x in &a {
            let mut diagonal = 0;

            for (j, y) in b.iter().enumerate() {
                let above = row[j + 1];

                row[j + 1] = if x == y { diagonal + 1 } else { 0 };
                best = best.max(row[j + 1]);
                diagonal = above;
            }
        }

        return best;
    }

    // Index the shorter side and stream the longer one past it
    let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
    let mut index: HashMap<u64, Vec<usize>> = HashMap::new();

    for_each_window(&small, MIN_RUN, |start, window| {
        let slot = index.entry(window).or_default();

        if slot.len() < MAX_POSITIONS {
            slot.push(start);
        }
    });

    let mut best = 0;

    for_each_window(&large, MIN_RUN, |at, window| {
        for &start in index.get(&window).into_iter().flatten() {
            if start > 0 && at > 0 && small[start - 1] == large[at - 1] {
                continue;
            }

            let len = small[start..]
                .iter()
                .zip(&large[at..])
                .take_while(|(x, y)| x == y)
                .count();

            if len >= MIN_RUN {
                best = best.max(len);
            }
        }
    });

    best
}

/// Cut `text` to the excerpt limit on a character boundary, with newlines flattened
fn excerpt(text: &str) -> String {
    let flat: String = text
        .chars()
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect();
    let flat = flat.trim();

    flat.chars().take(MAX_EXCERPT).collect()
}

/// A short stretch of `text` around the byte range `start..end`
fn context(text: &str, start: usize, end: usize) -> String {
    let mut from = start.saturating_sub(40);
    let mut to = (end + 40).min(text.len());

    while !text.is_char_boundary(from) {
        from -= 1;
    }

    while !text.is_char_boundary(to) {
        to += 1;
    }

    excerpt(&text[from..to])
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
                    found.push(excerpt(first));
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
        found.push(excerpt(&first));
    }

    found
}

/// Case-insensitive whole-word matcher for a name
fn name_pattern(name: &str) -> Option<Regex> {
    let name = name.trim();

    if name.is_empty() {
        return None;
    }

    RegexBuilder::new(&format!(
        r"(?:^|[^\p{{L}}\p{{N}}])({})(?:$|[^\p{{L}}\p{{N}}])",
        regex::escape(name)
    ))
    .case_insensitive(true)
    .build()
    .ok()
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

/// Check a spec against the study material, the forbidden names, and the canaries
///
/// Findings come in outline order of the files. Shared text is reported at most three times per
/// file, longest runs first
#[must_use]
pub fn check_spec(
    spec: &Spec,
    source_texts: &[String],
    names: &[String],
    canaries: &[String],
) -> Vec<LeakFinding> {
    let name_patterns: Vec<Regex> = names.iter().filter_map(|name| name_pattern(name)).collect();
    let canary_patterns: Vec<Regex> = canaries
        .iter()
        .filter_map(|canary| substring_pattern(canary))
        .collect();
    let files: Vec<(&str, &str)> = SECTIONS
        .iter()
        .filter_map(|name| {
            spec.sections
                .get(*name)
                .map(|content| (*name, content.as_str()))
        })
        .filter(|(_, content)| !content.trim().is_empty())
        .collect();
    let spec_tokens: Vec<Vec<Token>> = files.iter().map(|(_, content)| tokens(content)).collect();
    let docs: Vec<Vec<u64>> = spec_tokens
        .iter()
        .map(|list| list.iter().map(|token| token.hash).collect())
        .collect();
    let mut runs = find_runs(&docs, source_texts.iter().map(String::as_str));
    let mut findings = Vec::new();

    runs.sort_by(|a, b| b.len.cmp(&a.len).then(a.start.cmp(&b.start)));

    for (doc, (file, content)) in files.iter().enumerate() {
        for block in code_blocks(content) {
            findings.push(LeakFinding {
                file: (*file).to_owned(),
                kind: LeakKind::CodeLike,
                excerpt: block,
            });
        }

        let mut taken: Vec<(usize, usize)> = Vec::new();

        for run in runs.iter().filter(|run| run.doc == doc) {
            let end = run.start + run.len;

            if taken.len() >= MAX_RUNS_PER_FILE
                || taken.iter().any(|&(s, e)| run.start < e && s < end)
            {
                continue;
            }

            taken.push((run.start, end));

            let doc_tokens = &spec_tokens[doc];
            let shown_end = doc_tokens[run.start + run.len.min(MIN_RUN) - 1].end;

            findings.push(LeakFinding {
                file: (*file).to_owned(),
                kind: LeakKind::SharedText,
                excerpt: excerpt(&format!(
                    "{} tokens: {}",
                    run.len,
                    &content[doc_tokens[run.start].start..shown_end]
                )),
            });
        }

        for pattern in &name_patterns {
            if let Some(found) = pattern.captures(content).and_then(|caps| caps.get(1)) {
                findings.push(LeakFinding {
                    file: (*file).to_owned(),
                    kind: LeakKind::Name,
                    excerpt: context(content, found.start(), found.end()),
                });
            }
        }

        for pattern in &canary_patterns {
            if let Some(found) = pattern.find(content) {
                findings.push(LeakFinding {
                    file: (*file).to_owned(),
                    kind: LeakKind::Canary,
                    excerpt: context(content, found.start(), found.end()),
                });
            }
        }
    }

    findings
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
            };

            format!("{} ({kind}): {}", finding.file, finding.excerpt)
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// Whether a name is worth forbidding: long enough and not a generic word
fn usable(name: &str, min: usize) -> bool {
    name.chars().count() >= min && !GENERIC.contains(&name.to_ascii_lowercase().as_str())
}

/// Names the clean spec must not contain: the target's names, its package names, and the run's
/// extra list
///
/// Covers the target's display name, repo owner and name for repositories, the domain and its
/// registrable label for web apps, package names from the root manifests of a repository, and
/// `extra_forbidden_names`. Short or generic words are skipped, and duplicates (ignoring case)
/// are dropped
#[must_use]
pub fn forbidden_names(run: &Run) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut add = |name: &str, min: usize| {
        let name = name.trim();

        if usable(name, min)
            && !names
                .iter()
                .any(|existing| existing.eq_ignore_ascii_case(name))
        {
            names.push(name.to_owned());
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
    }

    for name in &run.state.options.extra_forbidden_names {
        add(name, 1);
    }

    names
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

fn read_small(path: &Path) -> Option<String> {
    let meta = std::fs::metadata(path).ok()?;

    if meta.len() > MAX_FILE_BYTES {
        return None;
    }

    std::fs::read_to_string(path).ok()
}

/// The study material to compare the spec against
///
/// For a repository, the text files under `study/source`; for a web app, the page text saved in
/// `study/pages`. `.git` folders, symlinks, binary files, non-UTF-8 files, and files over 2 MB
/// are skipped, and reading stops after 64 MB
///
/// # Errors
///
/// Returns an error when the material folder is missing or cannot be read
pub fn collect_source_texts(run: &Run) -> Result<Vec<String>> {
    let study = run.dir(Stage::Study)?;
    let root = match run.state.target {
        Target::Repo { .. } => study.join("source"),
        Target::Web { .. } => study.join("pages"),
    };
    let walker = ignore::WalkBuilder::new(&root)
        .standard_filters(false)
        .sort_by_file_path(Ord::cmp)
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();
    let mut texts = Vec::new();
    let mut total = 0_usize;

    for entry in walker {
        let entry = entry.map_err(|err| std::io::Error::other(err.to_string()))?;

        if !entry.file_type().is_some_and(|kind| kind.is_file()) {
            continue;
        }

        let Ok(meta) = entry.metadata() else {
            continue;
        };

        if meta.len() > MAX_FILE_BYTES
            || usize::try_from(meta.len()).map_or(true, |len| total + len > MAX_CORPUS_BYTES)
        {
            continue;
        }

        let Ok(bytes) = std::fs::read(entry.path()) else {
            continue;
        };

        if bytes.iter().take(SNIFF_BYTES).any(|byte| *byte == 0) {
            continue;
        }

        if let Ok(text) = String::from_utf8(bytes) {
            total += text.len();
            texts.push(text);
        }
    }

    Ok(texts)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        LeakKind, check_spec, collect_source_texts, forbidden_names, longest_common_run, shingles,
    };
    use crate::model::ModelConfig;
    use crate::run::{Run, RunOptions, RunState};
    use crate::stages::spec::Spec;
    use crate::stages::stacks::StackChoice;
    use crate::target::Target;
    use crate::terms::TERMS_VERSION;

    const TWELVE: &str = "one two three four five six seven eight nine ten eleven twelve";

    fn assert_clean(findings: &[super::LeakFinding]) {
        assert_eq!(findings.len(), 0, "{findings:?}");
    }

    fn spec_of(file: &str, text: &str) -> Spec {
        let mut spec = Spec::default();

        spec.sections.insert(file.to_owned(), text.to_owned());

        spec
    }

    fn check(
        text: &str,
        sources: &[&str],
        names: &[&str],
        canaries: &[&str],
    ) -> Vec<super::LeakFinding> {
        let sources: Vec<String> = sources.iter().map(|s| (*s).to_owned()).collect();
        let names: Vec<String> = names.iter().map(|s| (*s).to_owned()).collect();
        let canaries: Vec<String> = canaries.iter().map(|s| (*s).to_owned()).collect();

        check_spec(
            &spec_of("00-overview.md", text),
            &sources,
            &names,
            &canaries,
        )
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
        assert!(findings[0].excerpt.contains("WidgetCo"));
        assert_clean(&check("widgetcorp and awidgetco", &[], &["widgetco"], &[]));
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
        let findings = check_spec(&spec, &[], &["widgetco".to_owned()], &[]);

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
                },
                completed: Vec::new(),
                terms_version: TERMS_VERSION.to_owned(),
                attestations: Vec::new(),
                created_at: "2026-12-17T15:30:00Z".to_owned(),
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
                names.iter().any(|n| n == expected),
                "{expected} in {names:?}"
            );
        }

        assert_eq!(
            names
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

        assert!(named.iter().any(|n| n == "example"));
        assert!(named.iter().any(|n| n == "example.com"));
        assert!(named.iter().any(|n| n == "app.example.com"));
        assert!(!named.iter().any(|n| n == "app"));

        let generic = forbidden_names(&run_for(
            Target::Web {
                url: "https://docs.com/".to_owned(),
            },
            dir.path(),
        ));

        assert!(!generic.iter().any(|n| n == "docs"));

        let short = forbidden_names(&run_for(
            Target::Web {
                url: "https://abc.io/".to_owned(),
            },
            dir.path(),
        ));

        assert!(!short.iter().any(|n| n == "abc"));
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

        assert!(names.iter().any(|n| n == "widgetry"));
        assert!(!names.iter().any(|n| n == "someone"));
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

        assert_eq!(collect_source_texts(&run).unwrap(), ["kept text"]);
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

        assert_eq!(
            collect_source_texts(&run).unwrap(),
            ["page one", "page two"]
        );
    }
}
