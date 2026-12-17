//! The spec format shared by Study (raw spec), Filter (clean spec), and Build and Verify
//!
//! A spec is a folder of Markdown files with a fixed outline. Feature headings look like
//! `## F<n>: <title>`; `###` headings and `-`, en dash, or em dash separators are accepted too.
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
    Regex::new(r"^(#{2,3})\s+F(\d+)\b\s*(?:[:\-\x{2013}\x{2014}]\s*)?(.*)$")
        .expect("feature heading pattern is valid")
});

static ANY_HEADING: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^(#{1,6})\s").expect("heading pattern is valid"));

/// One numbered feature of a spec
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Feature {
    /// Id such as `F3`
    pub id: String,
    /// Title after the id
    pub title: String,
    /// Everything under the heading, trimmed
    pub body: String,
}

/// Finish the open feature heading: store its trimmed body when it was kept, and reset the body
fn close(features: &mut [Feature], open: &mut Option<(usize, bool)>, body: &mut String) {
    if let Some((_, true)) = open.take()
        && let Some(last) = features.last_mut()
    {
        body.trim().clone_into(&mut last.body);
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

    /// Features parsed from the features section, in document order
    #[must_use]
    pub fn features(&self) -> Vec<Feature> {
        let text = self.sections.get(FEATURES).map_or("", String::as_str);
        let mut features: Vec<Feature> = Vec::new();
        // Level of the open feature heading and whether it is a kept one
        let mut open: Option<(usize, bool)> = None;
        let mut body = String::new();
        let mut fenced = false;

        for line in text.lines() {
            if line.trim_start().starts_with("```") {
                fenced = !fenced;
            }

            if !fenced {
                if let Some(found) = FEATURE_HEADING.captures(line)
                    && let Ok(number) = found[2].parse::<u64>()
                {
                    close(&mut features, &mut open, &mut body);

                    let id = format!("F{number}");
                    let keep = !features.iter().any(|feature| feature.id == id);

                    if keep {
                        features.push(Feature {
                            id,
                            title: found[3].trim().trim_end_matches('#').trim().to_owned(),
                            body: String::new(),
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

        features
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
    fn no_features_means_an_empty_list() {
        assert_eq!(Spec::default().features().len(), 0);
        assert_eq!(spec_with_features("just prose\n").features().len(), 0);
    }
}
