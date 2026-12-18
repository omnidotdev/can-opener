//! The user-facing text of a file, for the shared-text comparison
//!
//! Documents count whole, markup counts as its visible text and descriptive attributes, data
//! files (JSON, YAML, TOML, gettext, properties, Fluent) as their string values, and other code
//! as its string literals. The rebuild's canonical legal and community files are exempt only
//! while they are exactly what the post-step writes

use std::borrow::Cow;
use std::sync::LazyLock;

use regex::Regex;

use super::lex::{family_of, string_literals};
use super::winnow::{is_scaffold_name, strip_declarations};
use crate::stages::build::post::Expected;

/// Extensions of code files with markup in them, whose visible text is compared as well
const TEMPLATES: [&str; 5] = ["jsx", "tsx", "vue", "svelte", "astro"];

/// Extensions of documents compared as a whole
const DOCUMENTS: [&str; 6] = ["md", "mdx", "txt", "rst", "adoc", "markdown"];

/// Extensions of data files whose string values are compared
const DATA: [&str; 8] = [
    "json",
    "jsonc",
    "yaml",
    "yml",
    "toml",
    "po",
    "properties",
    "ftl",
];

/// Names (lowercase) of extensionless files that are documents
const BARE_DOCUMENTS: [&str; 13] = [
    "license",
    "licence",
    "copying",
    "notice",
    "authors",
    "contributors",
    "readme",
    "changelog",
    "news",
    "history",
    "todo",
    "notes",
    "thanks",
];

/// Data files at the rebuild's root that are manifests or tool settings, written alike by every
/// project on a stack; elsewhere a data file is always compared
const DATA_SKIPPED: [&str; 13] = [
    "package.json",
    "package-lock.json",
    "composer.json",
    "deno.json",
    "biome.json",
    "pnpm-workspace.yaml",
    "pnpm-lock.yaml",
    "cargo.toml",
    "pyproject.toml",
    "rustfmt.toml",
    "clippy.toml",
    "renovate.json",
    "components.json",
];

/// Root manifests whose prose fields are still compared
const MANIFESTS: [&str; 3] = ["package.json", "cargo.toml", "pyproject.toml"];

/// Keys of a manifest that hold prose about the project
const PROSE_KEYS: [&str; 6] = [
    "description",
    "keywords",
    "homepage",
    "summary",
    "title",
    "tagline",
];

static TEXT_NODE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r">([^<>]{3,})<").expect("static pattern"));

static ATTRIBUTE_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)\b(?:alt|title|placeholder|aria-label)\s*=\s*"([^"]{3,})""#)
        .expect("static pattern")
});

static PLACEHOLDER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\$\{[^}]*\}|\{\{.*?\}\}|\{[^{}]*\}").expect("static pattern"));

static QUOTED: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r#""((?:[^"\\]|\\.)*)""#).expect("static pattern"));

static PO_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*(?:msgid|msgstr|msgid_plural|msgctxt|msgstr\[\d+\])?\s*"((?:[^"\\]|\\.)*)"\s*$"#,
    )
    .expect("static pattern")
});

static PROPERTY_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^\s*[^#!\s=:][^=:]*?\s*[=:]\s*(.+?)\s*$").expect("static pattern")
});

static FLUENT_LINE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\s*\.?[\w-]+\s*=\s*(.+?)\s*$").expect("static pattern"));

static YAML_LINE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"^\s*(?:-\s+)*(?:[\w.\-'"/ ]+?:\s+)?(.+?)\s*$"#).expect("static pattern")
});

/// Lowercase extension of a path, empty when there is none
#[must_use]
pub fn extension(path: &str) -> String {
    path.rsplit('/')
        .next()
        .and_then(|name| name.rsplit_once('.'))
        .map(|(_, ext)| ext.to_ascii_lowercase())
        .unwrap_or_default()
}

/// Extensions that never take the generic token family: documents, markup, and data files have
/// their own text extraction, and `lock`, `map`, `csv`, `tsv`, `po`, and `svg` are not code
const NOT_GENERIC: [&str; 6] = ["lock", "map", "csv", "tsv", "svg", "po"];

/// The family a file is tokenized by for clone detection
///
/// A file's own family, or the generic word family for any other file that is not a document,
/// markup, or data file (a stylesheet, a template, an unknown extension, a stack scaffold such
/// as `tsconfig.json` or `Dockerfile`)
#[must_use]
pub fn token_family(path: &str) -> Option<super::lex::Family> {
    if let Some(family) = family_of(path) {
        return Some(family);
    }

    if is_scaffold_name(path) {
        return Some(super::lex::Family::Words);
    }

    let ext = extension(path);
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();
    let document = DOCUMENTS.contains(&ext.as_str())
        || (ext.is_empty() && BARE_DOCUMENTS.contains(&name.as_str()));

    (!document
        && !DATA.contains(&ext.as_str())
        && !NOT_GENERIC.contains(&ext.as_str())
        && ext != "html"
        && ext != "htm")
        .then_some(super::lex::Family::Words)
}

/// The user-facing text of a file: documents whole, markup as visible text and attributes, data
/// files as their string values, other code as its string literals; `None` for everything else
#[must_use]
pub fn text_of<'a>(path: &str, text: &'a str) -> Option<Cow<'a, str>> {
    let ext = extension(path);
    let name = path.rsplit('/').next().unwrap_or(path).to_ascii_lowercase();

    if DOCUMENTS.contains(&ext.as_str())
        || (ext.is_empty() && BARE_DOCUMENTS.contains(&name.as_str()))
    {
        return Some(Cow::Borrowed(text));
    }

    let mut parts: Vec<String> = Vec::new();

    if ext == "html" || ext == "htm" {
        parts.extend(markup_text(text));
    } else if DATA.contains(&ext.as_str()) {
        if data_skipped(path) {
            parts.extend(manifest_prose(path, &ext, text));
        } else {
            parts.extend(data_strings(&ext, text));
        }
    } else {
        let Some(family) = family_of(path) else {
            // A list-style scaffold dotfile is exempt from the prose check; the clone check
            // still compares it
            if is_scaffold_name(path) {
                return None;
            }

            // A text file with no known family (a stylesheet, a template, an unknown extension)
            // counts whole, as prose; SVG is compared by the image check
            return (ext != "svg" && !text.trim().is_empty()).then_some(Cow::Borrowed(text));
        };

        // Import paths are not user-facing text, and every project on a stack shares many
        parts.extend(string_literals(
            &strip_declarations(text, family),
            family,
            ext == "rs",
        ));

        if TEMPLATES.contains(&ext.as_str()) {
            parts.extend(markup_text(text));
        }
    }

    (!parts.is_empty()).then(|| Cow::Owned(parts.join("\n")))
}

/// Whether a data file is a root manifest or tool setting that is left out of the text check:
/// only a file at the root of the tree, or a workflow directly under `.github/workflows`
fn data_skipped(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();

    if let Some(rest) = lower.strip_prefix(".github/workflows/") {
        return !rest.contains('/');
    }

    !lower.contains('/')
        && (DATA_SKIPPED.contains(&lower.as_str())
            || is_scaffold_name(&lower)
            || lower.starts_with("docker-compose"))
}

fn collect_prose_json(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::Object(map) => {
            for (key, item) in map {
                if PROSE_KEYS.contains(&key.as_str()) {
                    let mut found = Vec::new();

                    collect_json(item, &mut found);

                    if item.is_array() {
                        out.push(found.join(" "));
                    } else {
                        out.extend(found);
                    }
                } else if item.is_object() {
                    collect_prose_json(item, out);
                }
            }
        }
        serde_json::Value::Array(items) => {
            for item in items {
                collect_prose_json(item, out);
            }
        }
        _ => {}
    }
}

/// The `description`, `keywords`, `homepage`, and similar prose fields of a root manifest
fn manifest_prose(path: &str, ext: &str, text: &str) -> Vec<String> {
    if !MANIFESTS.contains(&path.to_ascii_lowercase().as_str()) {
        return Vec::new();
    }

    let value = match ext {
        "json" => serde_json::from_str::<serde_json::Value>(text).ok(),
        "toml" => toml::from_str::<toml::Value>(text)
            .ok()
            .and_then(|value| serde_json::to_value(value).ok()),
        _ => None,
    };
    let mut out = Vec::new();

    if let Some(value) = value {
        collect_prose_json(&value, &mut out);
    }

    out.retain(|found| keep(found));

    out
}

/// Visible text nodes and descriptive attributes of markup
///
/// A text node with interpolation (`{x}`, `{{x}}`, `${x}`) is split on the placeholders, and
/// each piece is kept. A node that looks like code in braces is left out
#[must_use]
pub fn markup_text(text: &str) -> Vec<String> {
    let mut out = Vec::new();

    for caps in TEXT_NODE.captures_iter(text) {
        let node = caps.get(1).map_or("", |found| found.as_str());

        if node.contains(['{', '}'])
            && [";", "=>", "&&", "||", "=="]
                .iter()
                .any(|code| node.contains(code))
        {
            continue;
        }

        let words = PLACEHOLDER.replace_all(node, " ");

        if words.split_whitespace().count() < 2 {
            continue;
        }

        out.extend(
            PLACEHOLDER
                .split(node)
                .map(str::trim)
                .filter(|piece| !piece.is_empty() && !piece.contains(['{', '}']))
                .map(str::to_owned),
        );
    }

    for caps in ATTRIBUTE_TEXT.captures_iter(text) {
        let attribute = caps.get(1).map_or("", |found| found.as_str()).trim();

        if attribute.split_whitespace().count() >= 2 {
            out.push(attribute.to_owned());
        }
    }

    out
}

/// A string value is user-facing text when it has a space, or is one plain word (a label)
fn keep(value: &str) -> bool {
    let value = value.trim();

    value.chars().any(char::is_alphabetic)
        && (value.split_whitespace().count() >= 2
            || (value.len() <= 30 && value.chars().all(char::is_alphabetic)))
}

fn collect_json(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(text) => out.push(text.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|item| collect_json(item, out)),
        serde_json::Value::Object(map) => map.values().for_each(|item| collect_json(item, out)),
        _ => {}
    }
}

fn collect_toml(value: &toml::Value, out: &mut Vec<String>) {
    match value {
        toml::Value::String(text) => out.push(text.clone()),
        toml::Value::Array(items) => items.iter().for_each(|item| collect_toml(item, out)),
        toml::Value::Table(map) => map.values().for_each(|item| collect_toml(item, out)),
        _ => {}
    }
}

/// The string values of a data file, keys ignored
///
/// A file that does not parse is read line by line instead, so a broken file does not hide its
/// text
#[must_use]
pub fn data_strings(ext: &str, text: &str) -> Vec<String> {
    let mut values: Vec<String> = Vec::new();
    let parsed = match ext {
        "json" | "jsonc" => serde_json::from_str::<serde_json::Value>(text)
            .map(|value| collect_json(&value, &mut values))
            .is_ok(),
        "yaml" | "yml" => serde_norway::from_str::<serde_json::Value>(text)
            .map(|value| collect_json(&value, &mut values))
            .is_ok(),
        "toml" => toml::from_str::<toml::Value>(text)
            .map(|value| collect_toml(&value, &mut values))
            .is_ok(),
        _ => false,
    };

    if !parsed {
        values.clear();
        values.extend(line_values(ext, text));
    }

    values.retain(|value| keep(value));

    values
}

/// String values of a data file by line
fn line_values(ext: &str, text: &str) -> Vec<String> {
    let mut out = Vec::new();

    for line in text.lines() {
        let trimmed = line.trim_start();

        match ext {
            "po" => {
                if let Some(caps) = PO_LINE.captures(line) {
                    out.push(caps[1].to_owned());
                }
            }
            "properties" => {
                if let Some(caps) = PROPERTY_LINE.captures(line) {
                    out.push(caps[1].to_owned());
                }
            }
            "ftl" => {
                if trimmed.starts_with('#') {
                    continue;
                }

                if let Some(caps) = FLUENT_LINE.captures(line) {
                    out.push(caps[1].to_owned());
                } else if line.starts_with([' ', '\t']) && !trimmed.is_empty() {
                    out.push(trimmed.to_owned());
                }
            }
            "json" | "jsonc" => {
                out.extend(QUOTED.captures_iter(line).map(|caps| caps[1].to_owned()));
            }
            _ => {
                if trimmed.starts_with('#') || trimmed.is_empty() {
                    continue;
                }

                if let Some(caps) = YAML_LINE.captures(line) {
                    let value = caps[1]
                        .trim()
                        .trim_matches(|c| c == '"' || c == '\'')
                        .to_owned();

                    if value != "|" && value != ">" {
                        out.push(value);
                    }
                }
            }
        }
    }

    out
}

fn normalized(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// What the rebuild's file is exempt from
#[derive(Debug, PartialEq, Eq)]
pub enum Exempt {
    /// Compared as it is
    No,
    /// Not compared: exactly the canonical content
    Whole,
    /// Compared with the canonical README sections removed
    Stripped(String),
}

/// Whether a rebuild file is canonical post-step content that is not compared
///
/// Exempt: the `LICENSE` file when its text is the canonical license text (whitespace aside),
/// `NOTICE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md` and `SECURITY.md` when they are what the
/// post-step writes, and in `README.md` the Disclaimer and License sections when each holds
/// exactly the canonical text. Anything else is compared
#[must_use]
pub fn rebuild_exemption(path: &str, text: &str, expected: Option<&Expected>) -> Exempt {
    let Some(expected) = expected else {
        return Exempt::No;
    };

    if path.contains('/') {
        return Exempt::No;
    }

    let lower = path.to_ascii_lowercase();
    let same = |canonical: &str| normalized(text) == normalized(canonical);

    let whole = match lower.as_str() {
        "license" | "license.md" | "license.txt" => same(&expected.license),
        "notice" | "notice.md" | "notice.txt" => same(&expected.notice),
        _ => expected
            .community
            .iter()
            .any(|(name, content)| name.eq_ignore_ascii_case(path) && same(content)),
    };

    if whole {
        return Exempt::Whole;
    }

    if lower == "readme.md" {
        return Exempt::Stripped(strip_canonical_sections(text, expected));
    }

    Exempt::No
}

/// `text` without the `## Disclaimer` and `## License` sections that hold exactly the canonical
/// text; a section with anything else in it, or a deeper heading, stays
#[must_use]
pub fn strip_canonical_sections(text: &str, expected: &Expected) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let mut out = String::new();
    let mut at = 0;

    while at < lines.len() {
        let line = lines[at];
        let canonical = section_of(line).and_then(|(level, title)| match title.as_str() {
            "disclaimer" if level >= 2 => Some((level, &expected.readme_disclaimer)),
            "license" if level >= 2 => Some((level, &expected.readme_license)),
            _ => None,
        });

        if let Some((level, body)) = canonical {
            let end = (at + 1..lines.len())
                .find(|next| section_of(lines[*next]).is_some_and(|(deeper, _)| deeper <= level))
                .unwrap_or(lines.len());

            if normalized(&lines[at + 1..end].join("\n")) == normalized(body) {
                at = end;

                continue;
            }
        }

        out.push_str(line);
        out.push('\n');
        at += 1;
    }

    out
}

/// Heading level and lowercase title of a Markdown heading line at level 2 or deeper, and any
/// other heading as its own level (so it ends a section)
fn section_of(line: &str) -> Option<(usize, String)> {
    if !line.starts_with('#') {
        return None;
    }

    let level = line.chars().take_while(|c| *c == '#').count();

    Some((
        level,
        line.trim_start_matches('#').trim().to_ascii_lowercase(),
    ))
}

#[cfg(test)]
mod tests {
    use super::{data_strings, text_of};

    #[test]
    fn data_values_are_taken_and_keys_are_not() {
        let found = data_strings(
            "json",
            r#"{"menuTitleKey": {"help": "Open the settings page now", "n": 3, "ok": "OK", "v": "^1.2.3"}}"#,
        );

        assert_eq!(found, ["Open the settings page now", "OK"]);
        assert_eq!(
            data_strings(
                "yml",
                "en:\n  # note\n  help: \"Press save to keep it\"\n  items:\n    - Add an item\n"
            ),
            ["Press save to keep it", "Add an item"]
        );
        assert_eq!(
            data_strings("po", "msgid \"\"\nmsgstr \"\"\n\"Press save to keep it\"\n"),
            ["Press save to keep it"]
        );
    }

    #[test]
    fn manifests_and_ci_files_are_not_text() {
        for path in ["package.json", ".github/workflows/ci.yml", "tsconfig.json"] {
            assert!(
                text_of(path, r#"{"scripts": {"build": "tsc && vite build"}}"#).is_none(),
                "{path}"
            );
        }

        assert!(text_of("locales/en.json", r#"{"a": "Two words"}"#).is_some());

        // Nested manifests and settings are compared
        for path in [
            "a/tsconfig.json",
            "src/package.json",
            ".github/x.json",
            ".github/workflows/sub/ci.yml",
        ] {
            assert!(
                text_of(path, r#"{"scripts": {"build": "tsc && vite build"}}"#).is_some(),
                "{path}"
            );
        }

        let manifest = text_of(
            "package.json",
            r#"{"name": "x", "description": "A tool that does the thing", "keywords": ["fast", "small"]}"#,
        )
        .unwrap();

        assert_eq!(manifest, "A tool that does the thing\nfast small");
    }
}
