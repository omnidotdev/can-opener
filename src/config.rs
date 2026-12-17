//! `.can-opener.toml` configuration

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

/// Default config file name, relative to the project root
pub const DEFAULT_CONFIG: &str = ".can-opener.toml";

/// Full pipeline configuration
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub project: ProjectConfig,
    pub license: LicenseConfig,
    pub sanitize: SanitizeConfig,
    pub redact: RedactConfig,
    pub community: CommunityConfig,
    pub history: HistoryConfig,
    pub ci: CiConfig,
    pub readme: ReadmeConfig,
    pub check: CheckConfig,
}

/// Project metadata overrides (detected from manifests when unset)
#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProjectConfig {
    pub name: Option<String>,
    pub description: Option<String>,
    pub repository: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct LicenseConfig {
    /// SPDX license identifier
    pub spdx: String,
    /// Copyright holder
    pub holder: Option<String>,
    /// Copyright year or range, e.g. "2026" or "2019-2026"
    pub year: Option<String>,
    /// Inject SPDX headers into source files
    pub headers: bool,
    /// Globs excluded from header injection
    pub header_exclude: Vec<String>,
}

impl Default for LicenseConfig {
    fn default() -> Self {
        Self {
            spdx: "Apache-2.0".into(),
            holder: None,
            year: None,
            headers: true,
            header_exclude: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct SanitizeConfig {
    /// Extra secret regexes (capture group 1 is the secret when present)
    pub patterns: Vec<String>,
    /// Globs never scanned or rewritten
    pub exclude_paths: Vec<String>,
    /// Extra env file globs, on top of `.env` and `.env.*`
    pub env_files: Vec<String>,
    /// Internal domains to replace with `public_domain`
    pub internal_domains: Vec<String>,
    /// Domain that replaces internal domains
    pub public_domain: String,
    /// Text that replaces a redacted secret
    pub replacement: String,
}

impl Default for SanitizeConfig {
    fn default() -> Self {
        Self {
            patterns: Vec::new(),
            exclude_paths: Vec::new(),
            env_files: Vec::new(),
            internal_domains: Vec::new(),
            public_domain: "example.com".into(),
            replacement: "REDACTED".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct RedactConfig {
    /// Markers that flag proprietary code (`<marker>`, `<marker>-start`, `<marker>-end`)
    pub markers: Vec<String>,
    /// Directories removed entirely
    pub exclude_dirs: Vec<String>,
}

impl Default for RedactConfig {
    fn default() -> Self {
        Self {
            markers: vec!["@proprietary".into()],
            exclude_dirs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
#[allow(clippy::struct_excessive_bools)]
pub struct CommunityConfig {
    pub code_of_conduct: bool,
    pub contributing: bool,
    pub security: bool,
    /// Issue and pull request templates
    pub templates: bool,
    /// Contact for conduct and security reports
    pub contact: Option<String>,
}

impl Default for CommunityConfig {
    fn default() -> Self {
        Self {
            code_of_conduct: true,
            contributing: true,
            security: true,
            templates: true,
            contact: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryConfig {
    /// Redact secrets from every commit
    pub clean_secrets: bool,
    /// Author remapping: `"old@corp.com" = "Name <new@example.com>"`, or `"@corp.com" = "@example.com"`
    pub author_map: BTreeMap<String, String>,
    /// Paths removed from every commit
    pub drop_paths: Vec<String>,
    /// Replace history with a single fresh commit
    pub fresh: bool,
    /// Commit message used for the fresh commit
    pub fresh_message: String,
}

impl Default for HistoryConfig {
    fn default() -> Self {
        Self {
            clean_secrets: true,
            author_map: BTreeMap::new(),
            drop_paths: Vec::new(),
            fresh: false,
            fresh_message: "Initial public release".into(),
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CiConfig {
    /// CI provider (only `github-actions` today)
    pub provider: String,
    /// Add a workflow that runs `can-opener check` on every pull request
    pub readiness_gate: bool,
}

impl Default for CiConfig {
    fn default() -> Self {
        Self {
            provider: "github-actions".into(),
            readiness_gate: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReadmeConfig {
    /// Include a license badge
    pub badges: bool,
}

impl Default for ReadmeConfig {
    fn default() -> Self {
        Self { badges: true }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct CheckConfig {
    /// Minimum readiness score for `check` to pass
    pub min_score: u8,
    /// Scan full git history for secrets
    pub history: bool,
}

impl Default for CheckConfig {
    fn default() -> Self {
        Self {
            min_score: 80,
            history: true,
        }
    }
}

/// A loaded config and where it came from
#[derive(Debug)]
pub struct Loaded {
    pub config: Config,
    /// Config path relative to the root, when the file exists
    pub path: Option<PathBuf>,
}

/// Load config from `path` (relative to `root`), falling back to defaults when absent.
pub fn load(root: &Path, path: Option<&Path>) -> Result<Loaded> {
    let explicit = path.is_some();
    let rel = path.map_or_else(|| PathBuf::from(DEFAULT_CONFIG), Path::to_path_buf);
    let full = if rel.is_absolute() {
        rel.clone()
    } else {
        root.join(&rel)
    };

    if !full.exists() {
        anyhow::ensure!(!explicit, "config file not found: {}", full.display());
        return Ok(Loaded {
            config: Config::default(),
            path: None,
        });
    }

    let text = std::fs::read_to_string(&full)
        .with_context(|| format!("failed to read {}", full.display()))?;
    let config: Config =
        toml::from_str(&text).with_context(|| format!("invalid config in {}", full.display()))?;
    let rel = full.strip_prefix(root).map_or(rel, Path::to_path_buf);

    Ok(Loaded {
        config,
        path: Some(rel),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_design_example() {
        let config: Config = toml::from_str(
            r#"
[license]
spdx = "MIT"
holder = "Acme Corp"
year = "2026"
headers = true

[sanitize]
patterns = ["ACME_[A-Z0-9]{16}"]
internal_domains = ["corp.acme.com"]

[redact]
markers = ["@proprietary", "@internal"]
exclude_dirs = ["src/internal/"]

[history]
author_map = { "dev@corp.acme.com" = "Dev <dev@acme.dev>" }
fresh = false
"#,
        )
        .unwrap();

        assert_eq!(config.license.spdx, "MIT");
        assert_eq!(config.redact.markers.len(), 2);
        assert_eq!(config.sanitize.replacement, "REDACTED");
        assert!(config.community.contributing);
    }

    #[test]
    fn rejects_unknown_fields() {
        assert!(toml::from_str::<Config>("[license]\nspdxx = \"MIT\"").is_err());
    }
}
