//! Terms acceptance and attestations

use std::path::{Path, PathBuf};

/// Version of the embedded terms; a change requires accepting again
pub const TERMS_VERSION: &str = "2027-01-01";

/// Embedded copy of the terms shown by the CLI
pub const TERMS_TEXT: &str = include_str!("terms/TERMS.md");

/// Disclaimer printed at the top of every audit report
pub const REPORT_DISCLAIMER: &str = "AI-assisted independent reimplementation. This report records the process used; it is not legal advice and does not guarantee the absence of infringement. The user who ran this process is responsible for its use.";

/// Disclaimer in the README of every rebuild
pub const README_DISCLAIMER: &str = "This project is an independent reimplementation created with AI assistance. It is not affiliated with, endorsed by, or derived from the source code of any other product. It is provided as is, without warranty of any kind, and nothing here is legal advice. Whoever runs, modifies or distributes it is responsible for their use.";

/// Notice shipped with every rebuild
pub const NOTICE_TEXT: &str = "Independent reimplementation. Not affiliated with, endorsed by, or derived from the source code of any other product. Provided as is, without warranty of any kind.";

/// Environment variable that overrides the config directory
pub const CONFIG_DIR_ENV: &str = "CAN_OPENER_CONFIG_DIR";

const ACCEPTANCE_FILE: &str = "acceptance.json";

/// A stored acceptance of the terms
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Acceptance {
    /// Terms version that was accepted
    pub version: String,
    /// When the terms were accepted (RFC 3339 UTC)
    pub accepted_at: String,
}

/// Directory holding Can Opener's user config: `CAN_OPENER_CONFIG_DIR` if set, else the platform config dir
///
/// # Errors
///
/// Returns an I/O error when no home directory can be determined
pub fn config_dir() -> crate::Result<PathBuf> {
    config_dir_from(std::env::var_os(CONFIG_DIR_ENV))
}

/// The config dir given an optional override; an empty override counts as unset
fn config_dir_from(override_dir: Option<std::ffi::OsString>) -> crate::Result<PathBuf> {
    if let Some(dir) = override_dir.filter(|dir| !dir.is_empty()) {
        return Ok(PathBuf::from(dir));
    }

    directories::ProjectDirs::from("dev", "omni", "can-opener")
        .map(|dirs| dirs.config_dir().to_path_buf())
        .ok_or_else(|| {
            std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("no config directory found (set {CONFIG_DIR_ENV})"),
            )
            .into()
        })
}

/// The stored acceptance, if any (of any terms version); an unreadable record counts as none
///
/// # Errors
///
/// Returns an error when the config dir cannot be found or the stored file cannot be read
pub fn accepted() -> crate::Result<Option<Acceptance>> {
    accepted_in(&config_dir()?)
}

/// Accept the current terms and store the acceptance
///
/// # Errors
///
/// Returns an error when the config dir cannot be found or written
pub fn accept() -> crate::Result<Acceptance> {
    accept_in(&config_dir()?)
}

/// The acceptance of the current terms version
///
/// # Errors
///
/// Returns [`crate::Error::TermsNotAccepted`] when the terms were never accepted or a
/// different version was accepted, or an error when the stored file cannot be read
pub fn require() -> crate::Result<Acceptance> {
    require_in(&config_dir()?)
}

fn accepted_in(dir: &Path) -> crate::Result<Option<Acceptance>> {
    match std::fs::read(dir.join(ACCEPTANCE_FILE)) {
        // A corrupt record means the terms must be accepted again, not a hard failure
        Ok(bytes) => Ok(serde_json::from_slice(&bytes).ok()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err.into()),
    }
}

fn accept_in(dir: &Path) -> crate::Result<Acceptance> {
    let acceptance = Acceptance {
        version: TERMS_VERSION.to_owned(),
        accepted_at: crate::util::now_rfc3339(),
    };

    std::fs::create_dir_all(dir)?;
    crate::util::write_json_atomic(&dir.join(ACCEPTANCE_FILE), &acceptance)?;
    Ok(acceptance)
}

fn require_in(dir: &Path) -> crate::Result<Acceptance> {
    accepted_in(dir)?
        .filter(|acceptance| acceptance.version == TERMS_VERSION)
        .ok_or(crate::Error::TermsNotAccepted)
}

/// What the user attests to before a run
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AttestationKind {
    /// Required for every run
    Standard,
    /// Required when the target is already open source
    OpenSourceTarget,
    /// Required when studying a web app behind a login
    LoggedInStudy,
}

impl AttestationKind {
    /// Exact text the user confirms
    #[must_use]
    pub const fn text(self) -> &'static str {
        match self {
            Self::Standard => {
                "I have the right to study this target and to use what I build. I will not use Can Opener to bypass DRM, license checks, paywalls, or access controls, and I will not use the original's name, logos, or other trademarks. I am solely responsible for how I use the output."
            }
            Self::OpenSourceTarget => {
                "This target is already open source. I have reviewed the existing project and its forks and still want an independent reimplementation."
            }
            Self::LoggedInStudy => {
                "I am authorized to access this target with the account I provide, and its terms permit studying how it works."
            }
        }
    }
}

/// A confirmed attestation, recorded in the run state
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Attestation {
    /// Which attestation was confirmed
    pub kind: AttestationKind,
    /// Lowercase hex SHA-256 of the exact text confirmed
    pub text_sha256: String,
    /// When it was confirmed (RFC 3339 UTC)
    pub confirmed_at: String,
}

impl Attestation {
    /// Record that the user confirmed `kind` now
    #[must_use]
    pub fn confirm(kind: AttestationKind) -> Self {
        let text_sha256 = crate::util::sha256_hex(kind.text().as_bytes());

        Self {
            kind,
            text_sha256,
            confirmed_at: crate::util::now_rfc3339(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        ACCEPTANCE_FILE, Acceptance, Attestation, AttestationKind, NOTICE_TEXT, README_DISCLAIMER,
        REPORT_DISCLAIMER, TERMS_TEXT, TERMS_VERSION, accept_in, accepted_in, config_dir_from,
        require_in,
    };
    use crate::Error;
    use crate::util::sha256_hex;

    fn parse_rfc3339(value: &str) {
        time::OffsetDateTime::parse(value, &time::format_description::well_known::Rfc3339)
            .unwrap_or_else(|err| panic!("{value:?} is not RFC 3339: {err}"));
    }

    #[test]
    fn terms_text_is_embedded() {
        assert!(TERMS_TEXT.contains("Can Opener Terms of Use"));
        assert!(TERMS_TEXT.contains(&format!("Version {TERMS_VERSION}")));
        assert!(TERMS_TEXT.contains("https://omni.dev/legal/can-opener"));
    }

    #[test]
    fn require_fails_before_accept() {
        let dir = tempfile::tempdir().unwrap();

        assert!(accepted_in(dir.path()).unwrap().is_none());
        assert!(matches!(
            require_in(dir.path()),
            Err(Error::TermsNotAccepted)
        ));
    }

    #[test]
    fn require_succeeds_after_accept() {
        let dir = tempfile::tempdir().unwrap();
        let config = dir.path().join("nested").join("config");

        let accepted = accept_in(&config).unwrap();
        let required = require_in(&config).unwrap();

        assert_eq!(accepted, required);
        assert_eq!(required.version, TERMS_VERSION);
        parse_rfc3339(&required.accepted_at);
        assert!(!config.join("acceptance.json.tmp").exists());
    }

    #[test]
    fn require_fails_when_stored_version_differs() {
        let dir = tempfile::tempdir().unwrap();
        let stale = Acceptance {
            version: "2020-01-old".to_owned(),
            accepted_at: "2020-01-01T00:00:00Z".to_owned(),
        };
        std::fs::write(
            dir.path().join(ACCEPTANCE_FILE),
            serde_json::to_string(&stale).unwrap(),
        )
        .unwrap();

        assert_eq!(accepted_in(dir.path()).unwrap(), Some(stale));
        assert!(matches!(
            require_in(dir.path()),
            Err(Error::TermsNotAccepted)
        ));
    }

    #[test]
    fn attestation_hashes_its_text() {
        for kind in [
            AttestationKind::Standard,
            AttestationKind::OpenSourceTarget,
            AttestationKind::LoggedInStudy,
        ] {
            let expected = crate::util::sha256_hex(kind.text().as_bytes());

            let first = Attestation::confirm(kind);
            let second = Attestation::confirm(kind);

            assert_eq!(first.kind, kind);
            assert_eq!(first.text_sha256, expected);
            assert_eq!(first.text_sha256, second.text_sha256);
            assert_eq!(first.text_sha256.len(), 64);
            parse_rfc3339(&first.confirmed_at);
        }
    }

    #[test]
    fn attestation_texts_are_distinct() {
        assert_ne!(
            AttestationKind::Standard.text(),
            AttestationKind::OpenSourceTarget.text()
        );
        assert_ne!(
            AttestationKind::OpenSourceTarget.text(),
            AttestationKind::LoggedInStudy.text()
        );
    }

    #[test]
    fn legal_texts_change_only_deliberately() {
        // Update a hash only together with a reviewed wording change
        for (name, text, expected) in [
            (
                "standard",
                AttestationKind::Standard.text(),
                "4de3fab20924c9af37149ef34d68119af0d1f52aa27a8621370f3f472fef09e9",
            ),
            (
                "open source target",
                AttestationKind::OpenSourceTarget.text(),
                "4b955d1469c70c86b218dc10731eeef853bc4aed7bf0ddb85a7c8d03fc398c13",
            ),
            (
                "logged-in study",
                AttestationKind::LoggedInStudy.text(),
                "7ecfb5640f8a30a9ff23402eb85682747356834d33ac918e43dabfc6762cedeb",
            ),
            (
                "report disclaimer",
                REPORT_DISCLAIMER,
                "00937ceee2c951bdeeb59f54dde1bdef172820ba990793b7e6b2c4eeb9b5267c",
            ),
            (
                "readme disclaimer",
                README_DISCLAIMER,
                "2d629e0538d16644dafa9b552958aaa5ed59882754fd836231b8e17f43cca6ac",
            ),
            (
                "notice",
                NOTICE_TEXT,
                "8d8f1f1afccadc0bdd8bc9aa1caaf932132f3a2853453b1cac8bc060a6aca5ad",
            ),
        ] {
            assert_eq!(sha256_hex(text.as_bytes()), expected, "{name} text changed");
        }
    }

    #[test]
    fn corrupt_acceptance_is_not_accepted() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(ACCEPTANCE_FILE), "{ not json").unwrap();

        assert!(accepted_in(dir.path()).unwrap().is_none());
        assert!(matches!(
            require_in(dir.path()),
            Err(Error::TermsNotAccepted)
        ));
        accept_in(dir.path()).unwrap();
        require_in(dir.path()).unwrap();
    }

    #[test]
    fn config_dir_override_wins_when_set() {
        let dir = config_dir_from(Some("/tmp/acme-config".into())).unwrap();

        assert_eq!(dir, std::path::Path::new("/tmp/acme-config"));
    }

    #[test]
    fn config_dir_falls_back_to_platform_dir() {
        let unset = config_dir_from(None).unwrap();
        let empty = config_dir_from(Some(std::ffi::OsString::new())).unwrap();

        assert!(unset.is_absolute(), "{}", unset.display());
        assert_eq!(unset, empty);
    }

    #[test]
    fn attestation_compares_by_value() {
        let attestation = Attestation::confirm(AttestationKind::Standard);

        assert_eq!(attestation.clone(), attestation);
    }
}
