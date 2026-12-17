//! Rebuild target parsing

/// What Can-Opener rebuilds: a git repository or a live web app
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Target {
    /// A git repository, as a clone URL or a canonical local path
    Repo {
        /// Clone URL, SSH remote, or canonical local path
        location: String,
    },
    /// A live web app
    Web {
        /// Entry URL of the app
        url: String,
    },
}

/// Hosts whose `<owner>/<repo>` paths are always treated as git repositories
const FORGE_HOSTS: [&str; 4] = [
    "github.com",
    "www.github.com",
    "gitlab.com",
    "www.gitlab.com",
];

/// Common two-part public suffixes, so `example.co.uk` names `example` rather than `co`
const TWO_PART_SUFFIXES: [&str; 4] = ["co.uk", "com.au", "co.jp", "com.br"];

impl Target {
    /// Classify a user-supplied target string
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidTarget`] when the input is empty, uses an
    /// unsupported URL scheme, or is neither a URL nor an existing git checkout
    pub fn parse(input: &str) -> crate::Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(invalid("empty target"));
        }

        if let Some(rest) = input.strip_prefix("git@") {
            return parse_scp_remote(input, rest);
        }

        if input.contains("://") {
            return parse_url(input);
        }

        let lowered = input.to_ascii_lowercase();
        if FORGE_HOSTS
            .iter()
            .any(|host| lowered.starts_with(&format!("{host}/")))
        {
            return parse_url(&format!("https://{input}"));
        }

        parse_local(input)
    }

    /// Short human name used to scan names out of the rebuild (repo name or host label)
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Repo { location } => repo_name(location),
            Self::Web { url } => web_name(url),
        }
    }
}

fn invalid(reason: impl Into<String>) -> crate::Error {
    crate::Error::InvalidTarget(reason.into())
}

/// Parse an SCP-style SSH remote such as `git@host:owner/repo.git`
fn parse_scp_remote(input: &str, rest: &str) -> crate::Result<Target> {
    match rest.split_once(':') {
        Some((host, path)) if !host.is_empty() && !host.contains('/') && !path.is_empty() => {
            Ok(Target::Repo {
                location: input.to_owned(),
            })
        }
        _ => Err(invalid(format!(
            "{input}: expected an SSH remote like git@host:owner/repo.git"
        ))),
    }
}

fn parse_url(input: &str) -> crate::Result<Target> {
    let url = url::Url::parse(input).map_err(|err| invalid(format!("{input}: {err}")))?;
    let host = url
        .host_str()
        .ok_or_else(|| invalid(format!("{input}: URL has no host")))?
        .to_ascii_lowercase();

    match url.scheme() {
        // The target is persisted in the run state, so never accept a secret inside it
        "http" | "https" if !url.username().is_empty() || url.password().is_some() => {
            return Err(invalid(format!(
                "{host}: remove the credentials from the URL and sign in separately"
            )));
        }
        "http" | "https" => {}
        // SSH and git-protocol URLs only ever point at repositories
        "ssh" | "git" => {
            return Ok(Target::Repo {
                location: input.to_owned(),
            });
        }
        scheme => {
            return Err(invalid(format!(
                "{input}: unsupported scheme `{scheme}` (use http, https, or a git remote)"
            )));
        }
    }

    let segments: Vec<&str> = url
        .path_segments()
        .map(|segments| segments.filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();

    if FORGE_HOSTS.contains(&host.as_str()) {
        return forge_repo(&url, &host, &segments);
    }

    if has_git_suffix(url.path()) {
        return Ok(Target::Repo {
            location: input.to_owned(),
        });
    }

    Ok(Target::Web {
        url: input.to_owned(),
    })
}

/// Normalize a forge URL to the repository root, dropping deep links like `/tree/main`
fn forge_repo(url: &url::Url, host: &str, segments: &[&str]) -> crate::Result<Target> {
    let repo_segments: &[&str] = if host.ends_with("github.com") {
        segments.get(..2).unwrap_or(segments)
    } else {
        // GitLab allows nested groups, and marks the end of the project path with `-`
        let end = segments
            .iter()
            .position(|s| *s == "-")
            .unwrap_or(segments.len());
        &segments[..end]
    };

    if repo_segments.len() < 2 {
        return Err(invalid(format!("{url}: expected {host}/<owner>/<repo>")));
    }

    Ok(Target::Repo {
        location: format!("{}://{host}/{}", url.scheme(), repo_segments.join("/")),
    })
}

fn parse_local(input: &str) -> crate::Result<Target> {
    let path = std::path::Path::new(input);
    if !path.is_dir() {
        return Err(invalid(format!(
            "{input}: not a URL, git remote, or existing directory"
        )));
    }
    if !path.join(".git").exists() {
        return Err(invalid(format!(
            "{input}: directory is not a git repository"
        )));
    }

    let canonical = path.canonicalize()?;
    let location = canonical
        .into_os_string()
        .into_string()
        .map_err(|_| invalid(format!("{input}: path is not valid UTF-8")))?;

    Ok(Target::Repo { location })
}

fn has_git_suffix(path: &str) -> bool {
    path.trim_end_matches('/')
        .rsplit_once('.')
        .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("git"))
}

fn repo_name(location: &str) -> String {
    let last = location
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\', ':'])
        .next()
        .unwrap_or(location);

    last.strip_suffix(".git").unwrap_or(last).to_owned()
}

fn web_name(raw: &str) -> String {
    let Ok(url) = url::Url::parse(raw) else {
        return raw.to_owned();
    };

    match url.host() {
        Some(url::Host::Domain(domain)) => registrable_label(domain),
        Some(host) => host.to_string(),
        None => raw.to_owned(),
    }
}

/// The label just left of the public suffix: `app.example.co.uk` gives `example`
fn registrable_label(domain: &str) -> String {
    let labels: Vec<&str> = domain
        .trim_end_matches('.')
        .split('.')
        .filter(|label| !label.is_empty())
        .collect();

    let suffix_len = match labels.as_slice() {
        [.., second, last] if labels.len() > 2 => {
            let suffix = format!("{second}.{last}").to_ascii_lowercase();
            if TWO_PART_SUFFIXES.contains(&suffix.as_str()) {
                2
            } else {
                1
            }
        }
        [_, _] => 1,
        _ => 0,
    };

    labels
        .len()
        .checked_sub(suffix_len + 1)
        .and_then(|index| labels.get(index))
        .map_or_else(|| domain.to_owned(), |label| (*label).to_ascii_lowercase())
}

#[cfg(test)]
mod tests {
    use super::Target;
    use crate::Error;

    fn repo(location: &str) -> Target {
        Target::Repo {
            location: location.to_owned(),
        }
    }

    fn web(url: &str) -> Target {
        Target::Web {
            url: url.to_owned(),
        }
    }

    fn assert_invalid(input: &str) {
        let result = Target::parse(input);

        assert!(
            matches!(result, Err(Error::InvalidTarget(_))),
            "expected invalid target for {input:?}, got {result:?}"
        );
    }

    #[test]
    fn github_https_url_is_repo() {
        assert_eq!(
            Target::parse("https://github.com/acme/widget").unwrap(),
            repo("https://github.com/acme/widget")
        );
    }

    #[test]
    fn schemeless_github_is_normalized_to_https() {
        assert_eq!(
            Target::parse("github.com/acme/widget").unwrap(),
            repo("https://github.com/acme/widget")
        );
    }

    #[test]
    fn schemeless_gitlab_is_normalized_to_https() {
        assert_eq!(
            Target::parse("gitlab.com/acme/tools/widget").unwrap(),
            repo("https://gitlab.com/acme/tools/widget")
        );
    }

    #[test]
    fn github_deep_link_is_trimmed_to_repo() {
        assert_eq!(
            Target::parse("https://github.com/acme/widget/tree/main/src").unwrap(),
            repo("https://github.com/acme/widget")
        );
    }

    #[test]
    fn github_without_repo_is_invalid() {
        assert_invalid("https://github.com/acme");
    }

    #[test]
    fn ssh_remote_is_repo() {
        assert_eq!(
            Target::parse("git@github.com:acme/widget.git").unwrap(),
            repo("git@github.com:acme/widget.git")
        );
    }

    #[test]
    fn ssh_url_is_repo() {
        assert_eq!(
            Target::parse("ssh://git@git.example.com/acme/widget").unwrap(),
            repo("ssh://git@git.example.com/acme/widget")
        );
    }

    #[test]
    fn any_url_ending_in_dot_git_is_repo() {
        assert_eq!(
            Target::parse("https://git.example.com/acme/widget.git").unwrap(),
            repo("https://git.example.com/acme/widget.git")
        );
    }

    #[test]
    fn local_checkout_is_repo_with_canonical_path() {
        let dir = tempfile::tempdir().unwrap();
        let checkout = dir.path().join("widget");
        std::fs::create_dir_all(checkout.join(".git")).unwrap();
        let canonical = checkout.canonicalize().unwrap();

        let target = Target::parse(checkout.to_str().unwrap()).unwrap();

        assert_eq!(target, repo(canonical.to_str().unwrap()));
        assert_eq!(target.display_name(), "widget");
    }

    #[test]
    fn local_dir_without_git_is_invalid() {
        let dir = tempfile::tempdir().unwrap();

        assert_invalid(dir.path().to_str().unwrap());
    }

    #[test]
    fn web_url_is_web() {
        assert_eq!(
            Target::parse("https://app.example.com/login").unwrap(),
            web("https://app.example.com/login")
        );
    }

    #[test]
    fn surrounding_whitespace_is_ignored() {
        assert_eq!(
            Target::parse("  https://app.example.com  ").unwrap(),
            web("https://app.example.com")
        );
    }

    #[test]
    fn unsupported_scheme_is_invalid() {
        assert_invalid("ftp://x");
    }

    #[test]
    fn credentials_in_url_are_invalid() {
        let result = Target::parse("https://user:hunter2@app.example.com/login");

        let Err(Error::InvalidTarget(message)) = result else {
            panic!("expected invalid target, got {result:?}");
        };
        assert!(!message.contains("hunter2"));
        assert_invalid("https://token@github.com/acme/widget");
    }

    #[test]
    fn empty_input_is_invalid() {
        assert_invalid("");
        assert_invalid("   ");
    }

    #[test]
    fn missing_local_path_is_invalid() {
        assert_invalid("/definitely/not/a/real/path/widget");
        assert_invalid("app.example.com");
    }

    #[test]
    fn display_name_of_repo_strips_dot_git() {
        assert_eq!(
            repo("https://github.com/acme/widget").display_name(),
            "widget"
        );
        assert_eq!(
            repo("git@github.com:acme/widget.git").display_name(),
            "widget"
        );
        assert_eq!(
            repo("https://git.example.com/acme/widget.git/").display_name(),
            "widget"
        );
    }

    #[test]
    fn display_name_of_web_is_registrable_label() {
        assert_eq!(
            web("https://app.example.com/login").display_name(),
            "example"
        );
        assert_eq!(web("https://example.com").display_name(), "example");
        assert_eq!(
            web("https://shop.example.co.uk/cart").display_name(),
            "example"
        );
        assert_eq!(web("https://example.com.au").display_name(), "example");
    }

    #[test]
    fn display_name_of_web_handles_single_label_and_ip_hosts() {
        assert_eq!(web("http://localhost:3000").display_name(), "localhost");
        assert_eq!(web("http://127.0.0.1:8080/app").display_name(), "127.0.0.1");
    }

    #[test]
    fn target_serializes_with_kind_tag() {
        let json = serde_json::to_value(web("https://app.example.com")).unwrap();

        assert_eq!(json["kind"], "web");
        assert_eq!(json["url"], "https://app.example.com");
    }
}
