//! `can-opener.json`: how Verify starts the rebuilt app
//!
//! The Build agent writes it at the root of the build folder. Verify runs the commands in the
//! sandbox only, never on the host

use std::io::Read as _;
use std::path::Path;

use super::tools::{confine, open_nofollow};

/// File name, relative to the build folder
pub const MANIFEST_FILE: &str = "can-opener.json";

/// Largest manifest read, in bytes
const MAX_BYTES: u64 = 64 * 1024;

/// Longest command or path the manifest may hold, in bytes
const MAX_FIELD: usize = 2000;

/// How Verify starts, probes, and feeds the rebuilt app
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AppManifest {
    /// Shell command that starts the app in the foreground, run from the build folder
    pub start_cmd: String,
    /// Port the app listens on, on the loopback interface
    pub port: u16,
    /// Path that answers 2xx or 3xx once the app is up, for example `/health`
    pub health_path: String,
    /// Command that loads the sample export mounted read-only at `/sample`; it runs while the app
    /// is up and prints a final line `imported: <n>`
    #[serde(default)]
    pub importer_cmd: Option<String>,
    /// Command that prints the number of records the app stores now
    #[serde(default)]
    pub count_cmd: Option<String>,
    /// Path whose JSON response has a numeric `count` field, used when there is no `count_cmd`
    #[serde(default)]
    pub count_path: Option<String>,
    /// Seconds the app gets to answer `health_path` after it starts; 120 when unset, at most 600
    #[serde(default)]
    pub health_timeout_secs: Option<u64>,
}

/// Seconds the app gets to become healthy when the manifest does not say
pub const DEFAULT_HEALTH_SECS: u64 = 120;

/// Most seconds the manifest may ask for
pub const MAX_HEALTH_SECS: u64 = 600;

impl AppManifest {
    /// Seconds the app gets to answer its health path
    #[must_use]
    pub fn health_secs(&self) -> u64 {
        self.health_timeout_secs.unwrap_or(DEFAULT_HEALTH_SECS)
    }

    /// Read and validate the manifest of a build folder
    ///
    /// Returns `Ok(None)` when there is no manifest
    ///
    /// # Errors
    ///
    /// Returns a message when the file is unreadable, too large, not JSON, or holds an invalid
    /// value
    pub fn load(build: &Path) -> Result<Option<Self>, String> {
        let path = match confine(build, MANIFEST_FILE, true) {
            Ok(path) => path,
            Err(message) if message.contains("does not exist") => return Ok(None),
            Err(message) => return Err(message),
        };
        let file = open_nofollow(&path).map_err(|err| format!("cannot read it: {err}"))?;
        let mut bytes = Vec::new();

        file.take(MAX_BYTES + 1)
            .read_to_end(&mut bytes)
            .map_err(|err| format!("cannot read it: {err}"))?;

        if bytes.len() as u64 > MAX_BYTES {
            return Err("it is larger than 64 KB".to_owned());
        }

        let manifest: Self = serde_json::from_slice(&bytes)
            .map_err(|err| format!("it is not the expected JSON: {err}"))?;

        manifest.validate()?;

        Ok(Some(manifest))
    }

    /// Check every field
    ///
    /// # Errors
    ///
    /// Returns a message for the first invalid field
    pub fn validate(&self) -> Result<(), String> {
        command("start_cmd", &self.start_cmd)?;

        if self.port == 0 {
            return Err("port must be between 1 and 65535".to_owned());
        }

        url_path("health_path", &self.health_path)?;

        if self
            .health_timeout_secs
            .is_some_and(|secs| !(1..=MAX_HEALTH_SECS).contains(&secs))
        {
            return Err(format!(
                "health_timeout_secs must be between 1 and {MAX_HEALTH_SECS}"
            ));
        }

        for (name, value) in [
            ("importer_cmd", &self.importer_cmd),
            ("count_cmd", &self.count_cmd),
        ] {
            if let Some(value) = value {
                command(name, value)?;
            }
        }

        if let Some(path) = &self.count_path {
            url_path("count_path", path)?;
        }

        Ok(())
    }
}

fn command(name: &str, value: &str) -> Result<(), String> {
    if value.trim().is_empty() {
        return Err(format!("{name} is empty"));
    }

    if value.len() > MAX_FIELD || value.contains('\0') {
        return Err(format!("{name} is too long or holds a NUL character"));
    }

    Ok(())
}

/// Whether `value` is a path for a request: absolute, with no whitespace, quotes, or control
/// characters
pub(crate) fn url_path(name: &str, value: &str) -> Result<(), String> {
    if !value.starts_with('/') || value.starts_with("//") {
        return Err(format!("{name} must start with a single `/`"));
    }

    if value.len() > 300
        || value.chars().any(|ch| {
            ch.is_whitespace() || ch.is_control() || matches!(ch, '\'' | '"' | '\\' | '`')
        })
    {
        return Err(format!(
            "{name} is too long or holds whitespace, quotes, or control characters"
        ));
    }

    Ok(())
}

/// Warnings for the build report: the manifest is missing or invalid, or an importer is missing
/// while the formats section describes something to import
pub(crate) fn warnings(build: &Path, formats_section: &str) -> Vec<String> {
    match AppManifest::load(build) {
        Ok(None) => vec![format!(
            "{MANIFEST_FILE} is missing, so Verify cannot start the app or run the importer"
        )],
        Err(message) => vec![format!("{MANIFEST_FILE} is invalid: {message}")],
        Ok(Some(manifest)) => {
            let mut out = Vec::new();

            if !formats_section.trim().is_empty() && manifest.importer_cmd.is_none() {
                out.push(format!(
                    "the formats section is not empty but {MANIFEST_FILE} has no importer_cmd"
                ));
            }

            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{AppManifest, MANIFEST_FILE, warnings};

    fn write(dir: &std::path::Path, text: &str) {
        std::fs::write(dir.join(MANIFEST_FILE), text).unwrap();
    }

    #[test]
    fn a_valid_manifest_loads() {
        let dir = tempfile::tempdir().unwrap();

        write(
            dir.path(),
            r#"{"start_cmd":"bun src/server.ts","port":3000,"health_path":"/health"}"#,
        );

        let manifest = AppManifest::load(dir.path()).unwrap().unwrap();

        assert_eq!(manifest.port, 3000);
        assert!(manifest.importer_cmd.is_none());
        assert_eq!(warnings(dir.path(), "").len(), 0);
    }

    #[test]
    fn a_missing_manifest_is_a_warning_not_an_error() {
        let dir = tempfile::tempdir().unwrap();

        assert_eq!(AppManifest::load(dir.path()).unwrap(), None);
        assert!(warnings(dir.path(), "")[0].contains("missing"));
    }

    #[test]
    fn invalid_values_are_rejected() {
        let dir = tempfile::tempdir().unwrap();

        for bad in [
            "not json",
            r#"{"start_cmd":"","port":3000,"health_path":"/h"}"#,
            r#"{"start_cmd":"x","port":0,"health_path":"/h"}"#,
            r#"{"start_cmd":"x","port":1,"health_path":"h"}"#,
            r#"{"start_cmd":"x","port":1,"health_path":"//evil.test/h"}"#,
            r#"{"start_cmd":"x","port":1,"health_path":"/a b"}"#,
        ] {
            write(dir.path(), bad);

            assert!(AppManifest::load(dir.path()).is_err(), "{bad}");
            assert!(warnings(dir.path(), "")[0].contains("invalid"), "{bad}");
        }
    }

    #[test]
    fn a_formats_section_without_an_importer_warns() {
        let dir = tempfile::tempdir().unwrap();

        write(
            dir.path(),
            r#"{"start_cmd":"x","port":1,"health_path":"/h"}"#,
        );

        assert_eq!(warnings(dir.path(), "CSV export with columns a,b").len(), 1);

        write(
            dir.path(),
            r#"{"start_cmd":"x","port":1,"health_path":"/h","importer_cmd":"y"}"#,
        );

        assert_eq!(warnings(dir.path(), "CSV export").len(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_symlinked_manifest_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();

        std::fs::write(outside.path().join("m.json"), "{}").unwrap();
        std::os::unix::fs::symlink(
            outside.path().join("m.json"),
            dir.path().join(MANIFEST_FILE),
        )
        .unwrap();

        assert!(AppManifest::load(dir.path()).is_err());
    }
}
