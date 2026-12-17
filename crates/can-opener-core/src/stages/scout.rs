//! Scout stage: fetch the target, detect its license, and look for open alternatives
//!
//! Scout is deterministic (no model). It only reports; the CLI decides what to ask the user

mod alternatives;

use std::path::{Path, PathBuf};
use std::time::Duration;

use crate::license::{self, LicenseKind};
use crate::run::{Run, Stage};
use crate::target::Target;
use crate::{Error, Result};

/// Reads a license out of one manifest file
type Extract = fn(&str) -> Option<String>;

/// Where fetched sources land, relative to the study folder
const SOURCE_DIR: &str = "source";

/// Largest license file read
const MAX_LICENSE_BYTES: u64 = 256 * 1024;

/// Largest git stderr kept in an error
const MAX_STDERR_BYTES: usize = 2048;

/// Forks reported per run
const MAX_FORKS: usize = 5;

const CLONE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const DATASET_TIMEOUT: Duration = Duration::from_secs(60);
const PAGE_TIMEOUT: Duration = Duration::from_secs(10);

/// Where Scout looks things up; tests point these at a mock server
#[derive(Clone)]
pub struct ScoutConfig {
    /// Tarball of the self-hosted alternatives dataset
    pub alternatives_url: String,
    /// GitHub API base URL
    pub github_api: String,
    /// Optional GitHub token, sent only to `github_api`
    pub github_token: Option<String>,
    /// Folder holding `alternatives.json`
    pub cache_dir: PathBuf,
    /// Current time, used to age the cache
    pub now: time::OffsetDateTime,
}

impl std::fmt::Debug for ScoutConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScoutConfig")
            .field("alternatives_url", &self.alternatives_url)
            .field("github_api", &self.github_api)
            .field("github_token", &self.github_token.as_ref().map(|_| "<set>"))
            .field("cache_dir", &self.cache_dir)
            .field("now", &self.now)
            .finish()
    }
}

impl Default for ScoutConfig {
    fn default() -> Self {
        Self {
            alternatives_url: "https://codeload.github.com/awesome-selfhosted/awesome-selfhosted-data/tar.gz/refs/heads/master"
                .to_owned(),
            github_api: "https://api.github.com".to_owned(),
            github_token: std::env::var("GITHUB_TOKEN")
                .ok()
                .filter(|token| !token.is_empty()),
            cache_dir: default_cache_dir(),
            now: time::OffsetDateTime::now_utc(),
        }
    }
}

/// `CAN_OPENER_CACHE_DIR`, else the platform cache dir
fn default_cache_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("CAN_OPENER_CACHE_DIR").filter(|dir| !dir.is_empty()) {
        return PathBuf::from(dir);
    }
    directories::ProjectDirs::from("dev", "omni", "can-opener").map_or_else(
        || std::env::temp_dir().join("can-opener-cache"),
        |dirs| dirs.cache_dir().to_path_buf(),
    )
}

/// The detected license of the target
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct LicenseInfo {
    /// SPDX id or expression, when one was found
    pub id: Option<String>,
    /// File name or manifest the id came from
    pub source: Option<String>,
    /// How the license treats the code
    pub kind: LicenseKind,
}

impl LicenseInfo {
    const fn unknown() -> Self {
        Self {
            id: None,
            source: None,
            kind: LicenseKind::ProprietaryOrUnknown,
        }
    }

    fn found(id: String, source: &str) -> Self {
        let kind = license::classify(&id);
        Self {
            id: Some(id),
            source: Some(source.to_owned()),
            kind,
        }
    }
}

/// An existing open alternative to the target
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Alternative {
    /// Product name
    pub name: String,
    /// Short description
    pub description: String,
    /// Project website
    pub website_url: String,
    /// Source code location
    pub source_code_url: String,
    /// SPDX license ids
    pub licenses: Vec<String>,
    /// Match score from 0 to 1
    pub score: f64,
}

/// A popular fork of a GitHub target
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Fork {
    /// `owner/repo`
    pub full_name: String,
    /// Fork page
    pub html_url: String,
    /// Star count
    pub stars: u64,
}

/// What Scout found, saved as `scout/report.json`
#[derive(Debug, Clone, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ScoutReport {
    /// Detected license
    pub license: LicenseInfo,
    /// Whether the target is already open source
    pub is_open_source: bool,
    /// Up to five matching open alternatives, best first
    pub alternatives: Vec<Alternative>,
    /// Up to five forks by stars (GitHub targets only)
    pub forks: Vec<Fork>,
    /// Non-fatal problems, for example an unreachable dataset
    pub warnings: Vec<String>,
}

/// Run the scout stage and write `scout/report.json`
///
/// Lookup failures (dataset, page, forks) become warnings; only fetching the source or writing
/// the report can fail the stage
///
/// # Errors
///
/// Returns [`Error::Stage`] when the repository cannot be fetched, or an I/O error when the run
/// folder cannot be written
pub async fn run(run: &Run, config: &ScoutConfig) -> Result<ScoutReport> {
    let target = &run.state.target;
    let scout_dir = run.dir(Stage::Scout)?;
    let mut warnings = Vec::new();

    let license = match target {
        Target::Repo { location } => {
            let source = run.dir(Stage::Study)?.join(SOURCE_DIR);
            fetch_source(location, &source).await?;
            detect_license(&source)
        }
        Target::Web { .. } => LicenseInfo::unknown(),
    };

    let client = client(DATASET_TIMEOUT)?;
    let (entries, mut dataset_warnings) = alternatives::load(&client, config).await;
    warnings.append(&mut dataset_warnings);

    let page = match target {
        Target::Web { url } => {
            let page_client = self::client(PAGE_TIMEOUT)?;
            let (page, mut page_warnings) = alternatives::fetch_page(&page_client, url).await;
            warnings.append(&mut page_warnings);
            page
        }
        Target::Repo { .. } => None,
    };

    let alternatives = alternatives::rank(&entries, &target.display_name(), page.as_ref());

    let forks = match target {
        Target::Repo { location } => match github_slug(location) {
            Some((owner, repo)) => {
                let (forks, mut fork_warnings) = fetch_forks(&client, config, &owner, &repo).await;
                warnings.append(&mut fork_warnings);
                forks
            }
            None => Vec::new(),
        },
        Target::Web { .. } => Vec::new(),
    };

    let report = ScoutReport {
        is_open_source: license.kind == LicenseKind::OpenSource,
        license,
        alternatives,
        forks,
        warnings,
    };
    crate::util::write_json_atomic(&scout_dir.join("report.json"), &report)?;
    Ok(report)
}

fn client(timeout: Duration) -> Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
        .timeout(timeout)
        .build()?)
}

fn stage_error(reason: impl Into<String>) -> Error {
    Error::Stage {
        stage: "scout",
        reason: reason.into(),
    }
}

/// Fetch the repository into `source`, unless a previous run already did
async fn fetch_source(location: &str, source: &Path) -> Result<()> {
    if source.exists() {
        return Ok(());
    }

    let partial = source.with_extension("partial");
    if partial.exists() {
        std::fs::remove_dir_all(&partial)?;
    }

    if is_remote(location) {
        clone(location, &partial).await?;
    } else {
        let from = PathBuf::from(location);
        let to = partial.clone();
        tokio::task::spawn_blocking(move || copy_local(&from, &to))
            .await
            .map_err(|err| stage_error(err.to_string()))??;
    }

    std::fs::rename(&partial, source)?;
    Ok(())
}

/// Whether `location` is a URL or SSH remote rather than a local path
fn is_remote(location: &str) -> bool {
    location.contains("://") || location.starts_with("git@")
}

async fn clone(url: &str, dest: &Path) -> Result<()> {
    let child = tokio::process::Command::new("git")
        .args([
            "-c",
            "protocol.ext.allow=never",
            "clone",
            "--depth",
            "1",
            "--quiet",
            "--",
        ])
        .arg(url)
        .arg(dest)
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|err| stage_error(format!("could not run git: {err}")))?;

    let output = tokio::time::timeout(CLONE_TIMEOUT, child.wait_with_output())
        .await
        .map_err(|_| stage_error("git clone timed out"))?
        .map_err(|err| stage_error(format!("git clone failed: {err}")))?;

    if output.status.success() {
        return Ok(());
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(stage_error(trim_bytes(stderr.trim(), MAX_STDERR_BYTES)))
}

/// Cut `text` to at most `max` bytes on a character boundary
fn trim_bytes(text: &str, max: usize) -> String {
    let mut end = text.len().min(max);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].to_owned()
}

/// Copy a local checkout, honoring `.gitignore` and skipping `.git/` and symlinks
fn copy_local(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;

    let walker = ignore::WalkBuilder::new(from)
        .hidden(false)
        .parents(false)
        .git_global(false)
        .require_git(false)
        .filter_entry(|entry| entry.file_name() != ".git")
        .build();

    for entry in walker {
        let entry = entry.map_err(|err| stage_error(err.to_string()))?;
        let Ok(relative) = entry.path().strip_prefix(from) else {
            continue;
        };
        if relative.as_os_str().is_empty() {
            continue;
        }
        let dest = to.join(relative);
        match entry.file_type() {
            Some(kind) if kind.is_dir() => std::fs::create_dir_all(&dest)?,
            Some(kind) if kind.is_file() => {
                if let Some(parent) = dest.parent() {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::copy(entry.path(), &dest)?;
            }
            _ => {}
        }
    }
    Ok(())
}

/// Detect the license of a fetched source tree: license files first, then manifests
fn detect_license(source: &Path) -> LicenseInfo {
    let mut names: Vec<String> = std::fs::read_dir(source)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| license::is_license_file_name(name))
        .collect();
    names.sort();

    for name in &names {
        if let Some(text) = read_capped(&source.join(name))
            && let Some(id) = license::detect(&text)
        {
            return LicenseInfo::found(id.to_owned(), name);
        }
    }

    let manifests: [(&str, Extract); 4] = [
        ("package.json", package_json_license),
        ("Cargo.toml", cargo_toml_license),
        ("pyproject.toml", pyproject_license),
        ("composer.json", composer_license),
    ];
    for (file, extract) in manifests {
        if let Ok(text) = std::fs::read_to_string(source.join(file))
            && let Some(id) = extract(&text).filter(|id| !id.trim().is_empty())
        {
            return LicenseInfo::found(id.trim().to_owned(), file);
        }
    }

    LicenseInfo::unknown()
}

fn read_capped(path: &Path) -> Option<String> {
    use std::io::Read as _;

    let file = std::fs::File::open(path).ok()?;
    let mut bytes = Vec::new();
    file.take(MAX_LICENSE_BYTES).read_to_end(&mut bytes).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn package_json_license(text: &str) -> Option<String> {
    let json: serde_json::Value = serde_json::from_str(text).ok()?;
    match json.get("license")? {
        serde_json::Value::String(id) => Some(id.clone()),
        // legacy form: { "type": "MIT" }
        serde_json::Value::Object(object) => object.get("type")?.as_str().map(str::to_owned),
        _ => None,
    }
}

fn composer_license(text: &str) -> Option<String> {
    let json: serde_json::Value = serde_json::from_str(text).ok()?;
    match json.get("license")? {
        serde_json::Value::String(id) => Some(id.clone()),
        serde_json::Value::Array(ids) => {
            let ids: Vec<&str> = ids.iter().filter_map(serde_json::Value::as_str).collect();
            (!ids.is_empty()).then(|| ids.join(" OR "))
        }
        _ => None,
    }
}

fn cargo_toml_license(text: &str) -> Option<String> {
    let doc: toml::Table = text.parse().ok()?;
    let direct = doc.get("package")?.get("license");
    match direct {
        Some(toml::Value::String(id)) => Some(id.clone()),
        // `license.workspace = true` inherits from the workspace root manifest
        Some(toml::Value::Table(_)) => doc
            .get("workspace")?
            .get("package")?
            .get("license")?
            .as_str()
            .map(str::to_owned),
        _ => None,
    }
}

fn pyproject_license(text: &str) -> Option<String> {
    let doc: toml::Table = text.parse().ok()?;
    match doc.get("project")?.get("license")? {
        toml::Value::String(id) => Some(id.clone()),
        toml::Value::Table(table) => table.get("text")?.as_str().map(str::to_owned),
        _ => None,
    }
}

/// `owner` and `repo` of a GitHub remote, when `location` is one
fn github_slug(location: &str) -> Option<(String, String)> {
    let path = if let Some(rest) = location.strip_prefix("git@github.com:") {
        rest.to_owned()
    } else if location.contains("://") {
        let url = url::Url::parse(location).ok()?;
        if !matches!(url.host_str(), Some("github.com" | "www.github.com")) {
            return None;
        }
        url.path().trim_start_matches('/').to_owned()
    } else {
        return None;
    };

    let mut parts = path.trim_end_matches('/').split('/');
    let owner = parts.next().filter(|part| !part.is_empty())?;
    let repo = parts.next().filter(|part| !part.is_empty())?;
    let repo = repo.strip_suffix(".git").unwrap_or(repo);
    Some((owner.to_owned(), repo.to_owned()))
}

#[derive(serde::Deserialize)]
struct RawFork {
    full_name: String,
    html_url: String,
    #[serde(default)]
    stargazers_count: u64,
}

async fn fetch_forks(
    client: &reqwest::Client,
    config: &ScoutConfig,
    owner: &str,
    repo: &str,
) -> (Vec<Fork>, Vec<String>) {
    let url = format!(
        "{}/repos/{owner}/{repo}/forks?sort=stargazers&per_page={MAX_FORKS}",
        config.github_api.trim_end_matches('/')
    );
    let mut request = client
        .get(url)
        .header("Accept", "application/vnd.github+json");
    if let Some(token) = &config.github_token {
        request = request.bearer_auth(token);
    }

    let result = async {
        let response = request
            .send()
            .await
            .map_err(|err| err.without_url().to_string())?;
        if !response.status().is_success() {
            return Err(format!("HTTP {}", response.status().as_u16()));
        }
        response
            .json::<Vec<RawFork>>()
            .await
            .map_err(|err| err.without_url().to_string())
    }
    .await;

    match result {
        Ok(raw) => {
            let mut forks: Vec<Fork> = raw
                .into_iter()
                .map(|fork| Fork {
                    full_name: fork.full_name,
                    html_url: fork.html_url,
                    stars: fork.stargazers_count,
                })
                .collect();
            forks.sort_by(|a, b| {
                b.stars
                    .cmp(&a.stars)
                    .then_with(|| a.full_name.cmp(&b.full_name))
            });
            forks.truncate(MAX_FORKS);
            (forks, Vec::new())
        }
        Err(reason) => (Vec::new(), vec![format!("could not list forks ({reason})")]),
    }
}

#[cfg(test)]
mod tests;
