//! The spec format shared by Study (raw spec), Filter (clean spec), and Build and Verify
//!
//! A spec is a folder of Markdown files with a fixed outline. Feature headings look like
//! `## F<n>: <title>`; `###` headings, `-`, en dash, or em dash separators, up to three spaces of
//! indent, and a bold id or title are accepted too.
//! Feature ids are unique: when an id repeats, the first occurrence wins and later ones are
//! dropped, body included

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;

use crate::Result;
use crate::util::write_bytes_atomic;

/// Section file names, in outline order
pub const SECTIONS: [&str; 9] = [
    "00-overview.md",
    "05-stack.md",
    "10-features.md",
    "20-flows.md",
    "30-data-model.md",
    "40-api.md",
    "50-formats.md",
    "60-ui.md",
    "90-open-questions.md",
];

/// The file holding the numbered features
const FEATURES: &str = "10-features.md";

static FEATURE_HEADING: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"^ {0,3}(#{2,3})\s+(\*\*|__)?F(\d+)\b(?:\*\*|__)?\s*(?:[:\-\x{2013}\x{2014}]\s*)?(.*)$",
    )
    .expect("feature heading pattern is valid")
});

static ANY_HEADING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^ {0,3}(#{1,6})\s").expect("heading pattern is valid"));

/// One numbered feature of a spec
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feature {
    /// Id such as `F3`
    pub id: String,
    /// Title after the id
    pub title: String,
    /// Everything under the heading, trimmed
    pub body: String,
    /// Whether the body has an `Acceptance` line (any case, optionally bold or in a list)
    pub has_acceptance: bool,
}

/// An open code fence: its character and the length of its opening run
#[derive(Clone, Copy)]
pub(crate) struct Fence {
    pub(crate) marker: char,
    pub(crate) length: usize,
}

/// The fence a line opens or closes, with whether the rest of the line is blank
pub(crate) fn fence_of(line: &str) -> Option<(Fence, bool)> {
    let indent = line.len() - line.trim_start_matches(' ').len();

    if indent > 3 {
        return None;
    }

    let rest = &line[indent..];
    let marker = rest.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let length = rest.chars().take_while(|c| *c == marker).count();

    if length < 3 {
        return None;
    }

    let tail = &rest[length..];

    Some((Fence { marker, length }, tail.trim().is_empty()))
}

/// Drop a closing run of `#` only when whitespace precedes it, so `C#` keeps its `#`
fn strip_closing_hashes(title: &str) -> &str {
    let title = title.trim_end();
    let without = title.trim_end_matches('#');

    if without.len() == title.len() {
        return title;
    }

    if without.is_empty() {
        return "";
    }

    if without.ends_with(char::is_whitespace) {
        without.trim_end()
    } else {
        title
    }
}

/// Whether a line is an `Acceptance` line, ignoring list markers, emphasis, and case
fn is_acceptance_line(line: &str) -> bool {
    let mut text = line.trim_start();

    for marker in ["- ", "* ", "+ "] {
        if let Some(rest) = text.strip_prefix(marker) {
            text = rest.trim_start();
            break;
        }
    }

    let text = text.trim_start_matches(['*', '_', '#', ' ']);

    text.get(..10)
        .is_some_and(|word| word.eq_ignore_ascii_case("acceptance"))
        && !text[10..].starts_with(|c: char| c.is_alphanumeric())
}

/// Finish the open feature heading: store its trimmed body when it was kept, and reset the body
fn close(features: &mut [Feature], open: &mut Option<(usize, bool)>, body: &mut String) {
    if let Some((_, true)) = open.take()
        && let Some(last) = features.last_mut()
    {
        body.trim().clone_into(&mut last.body);
        last.has_acceptance = last.body.lines().any(is_acceptance_line);
    }

    body.clear();
}

/// A spec: section file name to Markdown content
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Spec {
    /// Content per section, keyed by file name; always holds every entry of [`SECTIONS`]
    pub sections: BTreeMap<String, String>,
}

impl Spec {
    /// Read a spec folder; a missing file reads as an empty section
    ///
    /// # Errors
    ///
    /// Returns an error when a file exists but cannot be read as UTF-8 text
    pub fn read(dir: &Path) -> Result<Self> {
        let mut sections = BTreeMap::new();

        for name in SECTIONS {
            let content = match std::fs::read_to_string(dir.join(name)) {
                Ok(content) => content,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => String::new(),
                Err(err) => return Err(err.into()),
            };

            sections.insert(name.to_owned(), content);
        }

        Ok(Self { sections })
    }

    /// Write every section into `dir`, creating it; each file is replaced atomically
    ///
    /// # Errors
    ///
    /// Returns an error when the folder or a file cannot be written
    pub fn write(&self, dir: &Path) -> Result<()> {
        std::fs::create_dir_all(dir)?;

        for name in SECTIONS {
            let content = self.sections.get(name).map_or("", String::as_str);

            write_bytes_atomic(&dir.join(name), content.as_bytes())?;
        }

        Ok(())
    }

    /// Copy only the section files from the spec folder `src` into `dst`, creating it
    ///
    /// Anything else in `src` (reviewer notes, check reports, stray files) stays behind, so
    /// `dst` holds exactly the material Build may see. A missing section is not created
    ///
    /// # Errors
    ///
    /// Returns an error when a section cannot be read or `dst` cannot be written
    pub fn export_sections(src: &Path, dst: &Path) -> Result<()> {
        std::fs::create_dir_all(dst)?;

        for name in SECTIONS {
            match std::fs::read(src.join(name)) {
                Ok(bytes) => write_bytes_atomic(&dst.join(name), &bytes)?,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                Err(err) => return Err(err.into()),
            }
        }

        Ok(())
    }

    /// Features parsed from the features section, in document order
    #[must_use]
    pub fn features(&self) -> Vec<Feature> {
        self.parse_features().0
    }

    /// Feature ids that appear on more than one heading, each once, in first-seen order
    #[must_use]
    pub fn duplicate_feature_ids(&self) -> Vec<String> {
        self.parse_features().1
    }

    fn parse_features(&self) -> (Vec<Feature>, Vec<String>) {
        let mut duplicates: Vec<String> = Vec::new();
        let text = self.sections.get(FEATURES).map_or("", String::as_str);
        let mut features: Vec<Feature> = Vec::new();
        // Level of the open feature heading and whether it is a kept one
        let mut open: Option<(usize, bool)> = None;
        let mut body = String::new();
        let mut fence: Option<Fence> = None;

        for line in text.lines() {
            let was_fenced = fence.is_some();

            if let Some((seen, blank)) = fence_of(line) {
                match fence {
                    None => fence = Some(seen),
                    Some(open_fence)
                        if seen.marker == open_fence.marker
                            && seen.length >= open_fence.length
                            && blank =>
                    {
                        fence = None;
                    }
                    Some(_) => {}
                }
            }

            if !was_fenced && fence.is_none() {
                if let Some(found) = FEATURE_HEADING.captures(line)
                    && let Ok(number) = found[3].parse::<u64>()
                {
                    close(&mut features, &mut open, &mut body);

                    let id = format!("F{number}");
                    let keep = !features.iter().any(|feature| feature.id == id);

                    if !keep && !duplicates.contains(&id) {
                        duplicates.push(id.clone());
                    }

                    if keep {
                        let mut title = strip_closing_hashes(found[4].trim());

                        // `**F1: title**`: the bold run opened before the id closes after the title
                        if let Some(bold) = found.get(2)
                            && let Some(inner) = title.strip_suffix(bold.as_str())
                        {
                            title = inner.trim_end();
                        }

                        features.push(Feature {
                            id,
                            title: title.to_owned(),
                            body: String::new(),
                            has_acceptance: false,
                        });
                    }

                    open = Some((found[1].len(), keep));
                    continue;
                }

                if let Some((level, _)) = open
                    && let Some(heading) = ANY_HEADING.captures(line)
                    && heading[1].len() <= level
                {
                    close(&mut features, &mut open, &mut body);
                    continue;
                }
            }

            if open.is_some() {
                body.push_str(line);
                body.push('\n');
            }
        }

        close(&mut features, &mut open, &mut body);

        (features, duplicates)
    }

    /// Sections whose content is empty or whitespace, in outline order
    #[must_use]
    pub fn missing_sections(&self) -> Vec<&'static str> {
        SECTIONS
            .into_iter()
            .filter(|name| {
                self.sections
                    .get(*name)
                    .is_none_or(|content| content.trim().is_empty())
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::{SECTIONS, Spec};

    fn spec_with_features(text: &str) -> Spec {
        let mut spec = Spec::default();

        spec.sections
            .insert("10-features.md".to_owned(), text.to_owned());

        spec
    }

    #[test]
    fn export_sections_copies_only_the_section_files() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();

        std::fs::write(src.path().join("00-overview.md"), "overview").unwrap();
        std::fs::write(src.path().join("10-features.md"), "features").unwrap();
        std::fs::write(src.path().join("REVIEW.md"), "notes").unwrap();
        std::fs::write(src.path().join("leak-check.json"), "{}").unwrap();
        std::fs::write(src.path().join("stray.md"), "stray").unwrap();

        let out = dst.path().join("build-spec");

        Spec::export_sections(src.path(), &out).unwrap();

        let mut found: Vec<String> = std::fs::read_dir(&out)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();

        found.sort();

        assert_eq!(found, ["00-overview.md", "10-features.md"]);
        assert_eq!(
            std::fs::read_to_string(out.join("00-overview.md")).unwrap(),
            "overview"
        );
    }

    #[test]
    fn round_trips_through_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let mut spec = Spec::default();

        for (index, name) in SECTIONS.iter().enumerate() {
            spec.sections
                .insert((*name).to_owned(), format!("# section {index}\n"));
        }

        spec.write(&dir.path().join("spec")).unwrap();

        assert_eq!(Spec::read(&dir.path().join("spec")).unwrap(), spec);
    }

    #[test]
    fn missing_files_read_as_empty_and_are_reported() {
        let dir = tempfile::tempdir().unwrap();

        std::fs::write(dir.path().join("00-overview.md"), "what it is\n").unwrap();
        std::fs::write(dir.path().join("20-flows.md"), "  \n").unwrap();

        let spec = Spec::read(dir.path()).unwrap();

        assert_eq!(spec.sections.len(), SECTIONS.len());
        assert_eq!(spec.sections["05-stack.md"], "");

        let missing = spec.missing_sections();

        assert!(!missing.contains(&"00-overview.md"));
        assert!(missing.contains(&"20-flows.md"));
        assert_eq!(missing.len(), SECTIONS.len() - 1);
        assert_eq!(missing[0], "05-stack.md");
    }

    #[test]
    fn parses_heading_variants() {
        let spec = spec_with_features(
            "# Features\n\nintro\n\n\
             ## F1: Create widgets\nmakes one\nAcceptance: it exists\n\n\
             ### F2 - Share widgets\nsends one\n\n\
             ## F03 \u{2013} Archive widgets\nhides one\n\n\
             ## F4\nno title\n",
        );
        let features = spec.features();
        let ids: Vec<&str> = features.iter().map(|f| f.id.as_str()).collect();
        let titles: Vec<&str> = features.iter().map(|f| f.title.as_str()).collect();

        assert_eq!(ids, ["F1", "F2", "F3", "F4"]);
        assert_eq!(
            titles,
            ["Create widgets", "Share widgets", "Archive widgets", ""]
        );
        assert_eq!(features[0].body, "makes one\nAcceptance: it exists");
        assert_eq!(features[1].body, "sends one");
    }

    #[test]
    fn body_stops_at_the_next_peer_heading_but_keeps_subheadings() {
        let spec = spec_with_features(
            "## F1: One\nfirst\n### Detail\nmore\n## Notes\nnot a feature\n## F2: Two\nsecond\n",
        );
        let features = spec.features();

        assert_eq!(features.len(), 2);
        assert_eq!(features[0].body, "first\n### Detail\nmore");
        assert_eq!(features[1].body, "second");
    }

    #[test]
    fn duplicate_ids_keep_the_first_occurrence() {
        let spec =
            spec_with_features("## F1: Original\nkept\n## F1: Again\ndropped\n## F2: Next\nok\n");
        let features = spec.features();

        assert_eq!(spec.duplicate_feature_ids(), ["F1"]);

        assert_eq!(features.len(), 2);
        assert_eq!(features[0].title, "Original");
        assert_eq!(features[0].body, "kept");
        assert_eq!(features[1].id, "F2");
    }

    #[test]
    fn headings_inside_code_fences_are_ignored() {
        let spec = spec_with_features("## F1: Real\n```\n## F2: Fake\n```\n");

        assert_eq!(spec.features().len(), 1);
    }

    #[test]
    fn keeps_a_trailing_hash_that_belongs_to_the_title() {
        let spec =
            spec_with_features("## F1: Parse C#\nx\n## F2: Closed ##\ny\n## F3: Plain#\nz\n");
        let titles: Vec<String> = spec.features().into_iter().map(|f| f.title).collect();

        assert_eq!(titles, ["Parse C#", "Closed", "Plain#"]);
    }

    #[test]
    fn tilde_and_longer_fences_hide_headings() {
        let spec = spec_with_features(
            "## F1: Real\n~~~\n## F2: Fake\n~~~\n\
             ````\n```\n## F3: Still fake\n```\n````\n\
             ```\n~~~\n## F4: Fake too\n```\n## F5: After\nok\n",
        );
        let ids: Vec<String> = spec.features().into_iter().map(|f| f.id).collect();

        assert_eq!(ids, ["F1", "F5"]);
    }

    #[test]
    fn indented_and_bold_headings_parse() {
        let spec = spec_with_features(
            "  ## F1: Indented\na\n## **F2**: Bold id\nb\n## **F3: Bold all**\nc\n    ## F4: code block\n",
        );
        let features = spec.features();
        let pairs: Vec<(&str, &str)> = features
            .iter()
            .map(|f| (f.id.as_str(), f.title.as_str()))
            .collect();

        assert_eq!(
            pairs,
            [("F1", "Indented"), ("F2", "Bold id"), ("F3", "Bold all")]
        );
        assert!(features[2].body.contains("## F4"));
    }

    #[test]
    fn acceptance_lines_are_detected() {
        let spec = spec_with_features(
            "## F1: A\nAcceptance: ok\n## F2: B\n**Acceptance**: ok\n## F3: C\n- acceptance criteria:\n## F4: D\njust prose\n## F5: E\nAcceptances of x\n## F6: F\n",
        );
        let flags: Vec<bool> = spec.features().iter().map(|f| f.has_acceptance).collect();

        assert_eq!(flags, [true, true, true, false, false, false]);
    }

    #[test]
    fn no_features_means_an_empty_list() {
        assert_eq!(Spec::default().features().len(), 0);
        assert_eq!(spec_with_features("just prose\n").features().len(), 0);
    }
}
