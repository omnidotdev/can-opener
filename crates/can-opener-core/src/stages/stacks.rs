//! Rebuild stack choice

/// Curated, tested stack profiles
const PROFILES: [&str; 4] = ["typescript", "rust", "python", "go"];

/// Which stack the rebuild uses
#[derive(Debug, Clone, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum StackChoice {
    /// Match the original's detected stack as closely as possible (default)
    #[default]
    Mirror,
    /// A curated, tested profile
    Profile {
        /// Profile id, for example `rust`
        id: String,
    },
    /// Free-form description, for example "Go + htmx + SQLite"
    Custom {
        /// The user's description of the stack
        description: String,
    },
}

impl StackChoice {
    /// Parse a `--stack` value: "mirror", a profile id (typescript, rust, python, go), or anything else as a custom description
    #[must_use]
    pub fn parse(value: &str) -> Self {
        let trimmed = value.trim();
        let lowered = trimmed.to_ascii_lowercase();

        if lowered.is_empty() || lowered == "mirror" {
            Self::Mirror
        } else if PROFILES.contains(&lowered.as_str()) {
            Self::Profile { id: lowered }
        } else {
            Self::Custom {
                description: trimmed.to_owned(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::StackChoice;

    #[test]
    fn mirror_is_default_and_parses() {
        assert_eq!(StackChoice::default(), StackChoice::Mirror);
        assert_eq!(StackChoice::parse("mirror"), StackChoice::Mirror);
        assert_eq!(StackChoice::parse(" Mirror "), StackChoice::Mirror);
        assert_eq!(StackChoice::parse(""), StackChoice::Mirror);
    }

    #[test]
    fn profile_ids_parse_case_insensitively() {
        for (input, id) in [
            ("rust", "rust"),
            ("Rust", "rust"),
            ("TYPESCRIPT", "typescript"),
            ("python", "python"),
            (" go ", "go"),
        ] {
            assert_eq!(
                StackChoice::parse(input),
                StackChoice::Profile { id: id.to_owned() },
                "{input:?}"
            );
        }
    }

    #[test]
    fn anything_else_is_custom() {
        assert_eq!(
            StackChoice::parse("Go + htmx + SQLite"),
            StackChoice::Custom {
                description: "Go + htmx + SQLite".to_owned()
            }
        );
    }

    #[test]
    fn serializes_with_kind_tag() {
        let json = serde_json::to_value(StackChoice::Profile {
            id: "rust".to_owned(),
        })
        .unwrap();

        assert_eq!(json, serde_json::json!({ "kind": "profile", "id": "rust" }));
    }
}
