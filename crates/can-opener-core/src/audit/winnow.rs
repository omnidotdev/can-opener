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

use std::collections::{HashMap, HashSet};

use super::lex::{Family, family_of, lex, normal};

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

fn normalize(path: &str, text: &str, interner: &mut Interner) -> Option<Vec<u32>> {
    let family = family_of(path)?;
    let rust = path.to_ascii_lowercase().ends_with(".rs");
    let tokens = lex(text, family, rust && family == Family::CLike)
        .iter()
        .map(|lexeme| interner.id(&normal(lexeme)))
        .collect();

    Some(tokens)
}

/// A shared run: `(rebuild start, original start, length)`
type Run = (usize, usize, usize);

/// The original's fingerprint index
pub struct Detector {
    interner: Interner,
    originals: Vec<Doc>,
    index: HashMap<u64, Vec<(usize, usize)>>,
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
        }
    }

    /// Add one original file; files that are not source code are ignored
    pub fn add_original(&mut self, path: &str, text: &str) {
        let Some(tokens) = normalize(path, text, &mut self.interner) else {
            return;
        };
        let fingerprints = fingerprints(&tokens);
        let doc = self.originals.len();

        for (hash, at) in &fingerprints {
            let slot = self.index.entry(*hash).or_default();

            if slot.len() < MAX_POSITIONS {
                slot.push((doc, *at));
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

    /// Compare one rebuild file with the index; the pairs found, in original file order
    pub fn compare(&mut self, path: &str, text: &str) -> Vec<ClonePair> {
        let Some(tokens) = normalize(path, text, &mut self.interner) else {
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

                shared.entry(doc).or_default().insert(*hash);

                let diagonal =
                    isize::try_from(there).unwrap_or(0) - isize::try_from(*at).unwrap_or(0);

                if measured.get(&(doc, diagonal)).is_some_and(|end| *at < *end) {
                    continue;
                }

                let (start, len) = extend(&tokens, *at, &original.tokens, there);

                measured.insert((doc, diagonal), start + len);

                if len >= FAIL_RUN && distinct(&tokens[start..start + len]) < MIN_DISTINCT {
                    continue;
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
pub fn detect(original: &[(String, String)], rebuild: &[(String, String)]) -> CloneReport {
    let mut detector = Detector::new();

    for (path, text) in original {
        detector.add_original(path, text);
    }

    let mut report = CloneReport {
        original_files: detector.original_files(),
        ..CloneReport::default()
    };

    for (path, text) in rebuild {
        if family_of(path).is_none() {
            continue;
        }

        report.rebuild_files += 1;
        report.pairs.extend(detector.compare(path, text));
    }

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
}
