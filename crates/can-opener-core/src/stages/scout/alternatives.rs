//! Open alternatives lookup: dataset fetch and cache, scoring, and web page hints
//!
//! Scoring is simple and deterministic. An entry whose name equals the target name (compared
//! lowercase, letters and digits only) scores 1.0. Otherwise the score is
//! `0.5 * name_overlap + 0.5 * context_overlap`, rounded to three decimals, where
//!
//! - `name_overlap` is the Jaccard overlap between the target's name words and the entry's name
//!   words
//! - `context_overlap` is the number of context words found in the entry, divided by the smaller
//!   of three and the number of context words (so three hits saturate it); a web target's context
//!   words are the page title and description words, searched in the entry's name, tags, and
//!   description, while a repo's are its name words, searched in the entry's name and tags only
//!
//! Only scores above [`THRESHOLD`] are kept, best first with ties broken by name, at most
//! [`MAX_ALTERNATIVES`]. Words are lowercase alphanumeric runs of two or more characters with
//! common filler words removed; there is no stemming

use std::collections::BTreeSet;
use std::io::Read as _;
use std::path::Path;

use regex::Regex;

use super::{Alternative, ScoutConfig};

/// Scores at or below this are dropped
pub(super) const THRESHOLD: f64 = 0.3;

/// Alternatives reported per run
pub(super) const MAX_ALTERNATIVES: usize = 5;

/// How long a cached dataset stays fresh
const CACHE_TTL_SECS: i64 = 7 * 24 * 60 * 60;

/// Largest dataset tarball accepted
const MAX_DATASET_BYTES: usize = 64 * 1024 * 1024;

/// Largest single dataset entry file read
const MAX_ENTRY_BYTES: u64 = 1024 * 1024;

/// Most decompressed bytes read from the dataset tarball
const MAX_DECOMPRESSED_BYTES: u64 = 256 * 1024 * 1024;

/// Most tarball entries examined
const MAX_TAR_ENTRIES: usize = 20_000;

/// Largest robots.txt body read
const MAX_ROBOTS_BYTES: usize = 512 * 1024;

/// Largest page body read
const MAX_PAGE_BYTES: usize = 512 * 1024;

/// Most context words taken from a page
const MAX_CONTEXT_WORDS: usize = 50;

const STOPWORDS: [&str; 22] = [
    "the", "and", "for", "with", "app", "web", "your", "you", "our", "are", "from", "that", "this",
    "all", "any", "can", "has", "its", "not", "out", "use", "using",
];

/// One software entry from the alternatives dataset
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub(super) struct Entry {
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub website_url: String,
    #[serde(default)]
    pub source_code_url: String,
    #[serde(default)]
    pub licenses: Vec<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct CacheFile {
    fetched_at: i64,
    entries: Vec<Entry>,
}

/// Title and description hints read from a web page
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub(super) struct PageInfo {
    pub title: Option<String>,
    pub description: Option<String>,
}

/// Load the dataset from a fresh cache, else the network; never fails
///
/// Returns the entries and any warnings. A stale cache is used when the network fails
pub(super) async fn load(
    client: &reqwest::Client,
    config: &ScoutConfig,
) -> (Vec<Entry>, Vec<String>) {
    let cache_path = config.cache_dir.join("alternatives.json");
    let now = config.now.unix_timestamp();
    let cached = read_cache(&cache_path);

    if let Some(cache) = &cached
        && now - cache.fetched_at < CACHE_TTL_SECS
    {
        return (cache.entries.clone(), Vec::new());
    }

    let mut warnings = Vec::new();
    match fetch(client, &config.alternatives_url).await {
        Ok(entries) => {
            let file = CacheFile {
                fetched_at: now,
                entries,
            };
            if write_cache(&cache_path, &file).is_err() {
                warnings.push("could not cache the alternatives dataset".to_owned());
            }
            (file.entries, warnings)
        }
        Err(reason) => {
            if let Some(cache) = cached {
                warnings.push(format!(
                    "alternatives dataset unavailable ({reason}); using a stale cache"
                ));
                return (cache.entries, warnings);
            }
            warnings.push(format!("alternatives dataset unavailable ({reason})"));
            (Vec::new(), warnings)
        }
    }
}

fn read_cache(path: &Path) -> Option<CacheFile> {
    let bytes = std::fs::read(path).ok()?;
    let file: CacheFile = serde_json::from_slice(&bytes).ok()?;
    // an empty cache can only come from a bad fetch, so it is never trusted
    (!file.entries.is_empty()).then_some(file)
}

fn write_cache(path: &Path, file: &CacheFile) -> crate::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    crate::util::write_json_atomic(path, file)
}

async fn fetch(client: &reqwest::Client, url: &str) -> Result<Vec<Entry>, String> {
    let response = client
        .get(url)
        .send()
        .await
        .map_err(|err| err.without_url().to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }

    let body = read_body(response, MAX_DATASET_BYTES)
        .await?
        .ok_or_else(|| "dataset too large".to_owned())?;

    let entries = tokio::task::spawn_blocking(move || parse_tarball(&body))
        .await
        .map_err(|err| err.to_string())??;
    if entries.is_empty() {
        return Err("dataset contained no entries".to_owned());
    }
    Ok(entries)
}

/// Read a response body; `Ok(None)` means it exceeded `max` bytes
async fn read_body(mut response: reqwest::Response, max: usize) -> Result<Option<Vec<u8>>, String> {
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| err.without_url().to_string())?
    {
        if body.len() + chunk.len() > max {
            return Ok(None);
        }
        body.extend_from_slice(&chunk);
    }
    Ok(Some(body))
}

/// Extract `software/*.yml` entries from a gzipped tarball
///
/// Bounded in decompressed size and entry count; entries with absolute or `..` paths, links, and
/// oversize files are ignored
pub(super) fn parse_tarball(bytes: &[u8]) -> Result<Vec<Entry>, String> {
    let decoder = flate2::read::GzDecoder::new(bytes).take(MAX_DECOMPRESSED_BYTES);
    let mut archive = tar::Archive::new(decoder);
    let mut entries = Vec::new();

    for (index, item) in archive
        .entries()
        .map_err(|err| err.to_string())?
        .enumerate()
    {
        if index >= MAX_TAR_ENTRIES {
            return Err("dataset has too many entries".to_owned());
        }
        let file = item.map_err(|err| err.to_string())?;
        if !file.header().entry_type().is_file() || file.size() > MAX_ENTRY_BYTES {
            continue;
        }
        let Ok(path) = file.path() else { continue };
        let components: Vec<_> = path.components().collect();
        let escapes = components.iter().any(|c| {
            matches!(
                c,
                std::path::Component::RootDir
                    | std::path::Component::ParentDir
                    | std::path::Component::Prefix(_)
            )
        });
        let is_software_yaml = !escapes
            && components.len() == 3
            && components[1].as_os_str() == "software"
            && path.extension().is_some_and(|ext| ext == "yml");
        if !is_software_yaml {
            continue;
        }

        let mut text = String::new();
        if file
            .take(MAX_ENTRY_BYTES)
            .read_to_string(&mut text)
            .is_err()
        {
            continue;
        }
        if let Ok(entry) = serde_norway::from_str::<Entry>(&text)
            && !entry.name.trim().is_empty()
        {
            entries.push(entry);
        }
    }

    entries.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(entries)
}

fn words(text: &str) -> BTreeSet<String> {
    text.split(|c: char| !c.is_alphanumeric())
        .map(str::to_lowercase)
        .filter(|word| word.chars().count() >= 2 && !STOPWORDS.contains(&word.as_str()))
        .collect()
}

fn squash(text: &str) -> String {
    text.chars()
        .filter(|c| c.is_alphanumeric())
        .flat_map(char::to_lowercase)
        .collect()
}

#[allow(clippy::cast_precision_loss)]
fn jaccard(a: &BTreeSet<String>, b: &BTreeSet<String>) -> f64 {
    let union = a.union(b).count();
    if union == 0 {
        return 0.0;
    }
    a.intersection(b).count() as f64 / union as f64
}

/// Context hits, saturating at three matching words
#[allow(clippy::cast_precision_loss)]
fn context_share(context: &BTreeSet<String>, pool: &BTreeSet<String>) -> f64 {
    let denominator = context.len().min(3);
    if denominator == 0 {
        return 0.0;
    }
    context.intersection(pool).count() as f64 / denominator as f64
}

fn round3(value: f64) -> f64 {
    (value * 1000.0).round() / 1000.0
}

/// Score and rank `entries` against the target name and optional page hints
pub(super) fn rank(entries: &[Entry], name: &str, page: Option<&PageInfo>) -> Vec<Alternative> {
    let target_squashed = squash(name);
    let name_words = words(name);
    let context_words = page.map_or_else(
        || name_words.clone(),
        |page| {
            let text = format!(
                "{} {}",
                page.title.as_deref().unwrap_or_default(),
                page.description.as_deref().unwrap_or_default()
            );
            words(&text).into_iter().take(MAX_CONTEXT_WORDS).collect()
        },
    );

    let mut scored: Vec<Alternative> = entries
        .iter()
        .filter_map(|entry| {
            let entry_name_words = words(&entry.name);
            let score = if !target_squashed.is_empty() && squash(&entry.name) == target_squashed {
                1.0
            } else {
                let mut pool = entry_name_words.clone();
                pool.extend(entry.tags.iter().flat_map(|tag| words(tag)));
                if page.is_some() {
                    pool.extend(words(&entry.description));
                }
                round3(0.5f64.mul_add(
                    jaccard(&name_words, &entry_name_words),
                    0.5 * context_share(&context_words, &pool),
                ))
            };
            (score > THRESHOLD).then(|| Alternative {
                name: entry.name.clone(),
                description: entry.description.clone(),
                website_url: entry.website_url.clone(),
                source_code_url: entry.source_code_url.clone(),
                licenses: entry.licenses.clone(),
                score,
            })
        })
        .collect();

    scored.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.name.cmp(&b.name))
    });
    scored.truncate(MAX_ALTERNATIVES);
    scored
}

/// One robots.txt rule: `allow` or disallow of a path pattern
struct Rule {
    allow: bool,
    pattern: String,
}

/// Rules that apply to Can-Opener: its own group when present, else the `*` groups
fn robots_rules(robots: &str) -> Vec<Rule> {
    let robots = robots.strip_prefix('\u{feff}').unwrap_or(robots);
    let mut groups: Vec<(Vec<String>, Vec<Rule>)> = Vec::new();
    let mut in_rules = false;

    for line in robots.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        let Some((field, value)) = line.split_once(':') else {
            continue;
        };
        let field = field.trim().to_ascii_lowercase();
        let value = value.trim();

        match field.as_str() {
            "user-agent" => {
                if in_rules || groups.is_empty() {
                    groups.push((Vec::new(), Vec::new()));
                    in_rules = false;
                }
                if let Some(group) = groups.last_mut() {
                    group.0.push(value.to_ascii_lowercase());
                }
            }
            "allow" | "disallow" => {
                in_rules = true;
                if let Some(group) = groups.last_mut() {
                    group.1.push(Rule {
                        allow: field == "allow",
                        pattern: value.to_owned(),
                    });
                }
            }
            _ => {}
        }
    }

    let own = groups
        .iter()
        .any(|(agents, _)| agents.iter().any(|a| a == "can-opener"));
    let wanted = if own { "can-opener" } else { "*" };
    groups
        .into_iter()
        .filter(|(agents, _)| agents.iter().any(|a| a == wanted))
        .flat_map(|(_, rules)| rules)
        .collect()
}

/// Length of `pattern` when it matches the start of `path`, honoring `*` and a final `$`
fn rule_match_len(pattern: &str, path: &str) -> Option<usize> {
    let (body, anchored) = pattern
        .strip_suffix('$')
        .map_or((pattern, false), |body| (body, true));
    let mut expr = String::from("^");
    for (index, part) in body.split('*').enumerate() {
        if index > 0 {
            expr.push_str(".*");
        }
        expr.push_str(&regex::escape(part));
    }
    if anchored {
        expr.push('$');
    }
    Regex::new(&expr).ok()?.is_match(path).then_some(body.len())
}

/// Whether robots.txt content lets Can-Opener fetch `path` (with any query)
///
/// The longest matching rule wins and `Allow` wins a tie; empty `Disallow` rules are ignored
pub(super) fn robots_allows(robots: &str, path: &str) -> bool {
    let mut best: Option<(usize, bool)> = None;
    for rule in robots_rules(robots) {
        if rule.pattern.is_empty() {
            continue;
        }
        let Some(len) = rule_match_len(&rule.pattern, path) else {
            continue;
        };
        best = match best {
            Some((best_len, best_allow))
                if best_len > len || (best_len == len && best_allow && !rule.allow) =>
            {
                Some((best_len, best_allow))
            }
            _ => Some((len, rule.allow)),
        };
    }
    best.is_none_or(|(_, allow)| allow)
}

/// Read `<title>` and `<meta name="description">` out of page HTML
pub(super) fn extract_page_info(html: &str) -> PageInfo {
    let title = Regex::new(r"(?is)<title[^>]*>(.*?)</title>")
        .ok()
        .and_then(|re| re.captures(html))
        .map(|caps| decode(caps[1].trim()))
        .filter(|text| !text.is_empty());

    let mut description = None;
    if let (Ok(meta), Ok(name), Ok(content)) = (
        Regex::new(r"(?is)<meta\s[^>]*>"),
        Regex::new(r#"(?is)\bname\s*=\s*["']description["']"#),
        Regex::new(r#"(?is)\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')"#),
    ) {
        for tag in meta.find_iter(html) {
            let tag = tag.as_str();
            if !name.is_match(tag) {
                continue;
            }
            if let Some(caps) = content.captures(tag) {
                let text = caps
                    .get(1)
                    .or_else(|| caps.get(2))
                    .map_or("", |m| m.as_str());
                let text = decode(text.trim());
                if !text.is_empty() {
                    description = Some(text);
                    break;
                }
            }
        }
    }

    PageInfo { title, description }
}

fn decode(text: &str) -> String {
    text.replace("&quot;", "\"")
        .replace("&#39;", "'")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&amp;", "&")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
}

/// Fetch the target page logged out, honoring robots.txt
///
/// A robots.txt that answers 5xx blocks the fetch, one that answers 4xx or is unreachable allows
/// it. Returns the hints (when fetched) and any warnings
pub(super) async fn fetch_page(
    client: &reqwest::Client,
    raw_url: &str,
) -> (Option<PageInfo>, Vec<String>) {
    let Ok(url) = url::Url::parse(raw_url) else {
        return (None, vec!["web target URL could not be parsed".to_owned()]);
    };
    let Ok(robots_url) = url.join("/robots.txt") else {
        return (None, Vec::new());
    };

    let mut page_path = url.path().to_owned();
    if let Some(query) = url.query() {
        page_path.push('?');
        page_path.push_str(query);
    }

    let blocked = vec!["robots.txt blocks fetching the page; matched by name only".to_owned()];
    if let Ok(response) = client.get(robots_url).send().await {
        let status = response.status();
        if status.is_server_error() {
            return (None, blocked);
        }
        if status.is_success() {
            let Ok(Some(body)) = read_body(response, MAX_ROBOTS_BYTES).await else {
                return (None, blocked);
            };
            if !robots_allows(&String::from_utf8_lossy(&body), &page_path) {
                return (None, blocked);
            }
        }
    }

    match fetch_html(client, url).await {
        Ok(html) => (Some(extract_page_info(&html)), Vec::new()),
        Err(reason) => (None, vec![format!("could not fetch the page ({reason})")]),
    }
}

async fn fetch_html(client: &reqwest::Client, url: url::Url) -> Result<String, String> {
    let mut response = client
        .get(url)
        .send()
        .await
        .map_err(|err| err.without_url().to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }

    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|err| err.without_url().to_string())?
    {
        body.extend_from_slice(&chunk);
        if body.len() >= MAX_PAGE_BYTES {
            body.truncate(MAX_PAGE_BYTES);
            break;
        }
    }

    Ok(String::from_utf8_lossy(&body).into_owned())
}
