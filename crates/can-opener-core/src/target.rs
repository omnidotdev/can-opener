//! Rebuild target parsing

/// What Can Opener rebuilds: a git repository, a live web app, or any software described by a
/// folder of material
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
    /// A folder of material the user collected about any software (screenshots, help pages,
    /// notes, exports)
    Folder {
        /// Canonical local path
        location: String,
        /// Name of the original software, which the rebuild must never carry
        name: String,
    },
}

/// Forge hosts whose `<owner>/<repo>` paths are always git repositories
const FORGE_HOSTS: [&str; 2] = ["github.com", "gitlab.com"];

impl Target {
    /// Classify a user-supplied target string
    ///
    /// Error messages never repeat credentials from the input
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidTarget`] when the input is empty, carries credentials, uses
    /// an unsupported URL scheme, or is neither a URL nor an existing git checkout
    pub fn parse(input: &str) -> crate::Result<Self> {
        let input = input.trim();
        if input.is_empty() {
            return Err(invalid("empty target"));
        }

        if input.contains("://") {
            return parse_url(input);
        }

        if let Some(rest) = input.strip_prefix("git@") {
            return parse_scp_remote(input, rest);
        }

        parse_schemeless(input)
    }

    /// Short human name used to scan names out of the rebuild (repo name or host label)
    #[must_use]
    pub fn display_name(&self) -> String {
        match self {
            Self::Repo { location } => repo_name(location),
            Self::Web { url } => web_name(url),
            Self::Folder { name, .. } => name.clone(),
        }
    }

    /// Set the original's name on a folder target
    ///
    /// A folder name says nothing reliable about the software, and the name drives the checks
    /// that keep the original's brand out of the rebuild, so a folder target needs it from the
    /// user. Other targets carry their own name and refuse one
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::InvalidTarget`] when a folder target gets no usable name, or
    /// another kind of target gets one
    pub fn with_original_name(self, original: Option<&str>) -> crate::Result<Self> {
        let original = original.map(str::trim).filter(|name| !name.is_empty());

        match (self, original) {
            (Self::Folder { location, .. }, Some(name)) => {
                let length = name.chars().filter(|c| c.is_alphanumeric()).count();

                if !(2..=100).contains(&length) || name.chars().any(char::is_control) {
                    return Err(invalid(
                        "the original's name must have 2 to 100 letters or digits",
                    ));
                }

                Ok(Self::Folder {
                    location,
                    name: name.to_owned(),
                })
            }
            (Self::Folder { .. }, None) => Err(invalid(
                "a folder of material needs --original-name <NAME>, the name of the software it \
                 describes (to rebuild from source instead, point at a git repository)",
            )),
            (_, Some(_)) => Err(invalid("--original-name is only for a folder of material")),
            (target, None) => Ok(target),
        }
    }

    /// Whether the original's material is a local tree copied to `study/source`
    #[must_use]
    pub const fn has_source_tree(&self) -> bool {
        matches!(self, Self::Repo { .. } | Self::Folder { .. })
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
        _ => Err(invalid(
            "expected an SSH remote like git@host:owner/repo.git",
        )),
    }
}

fn parse_url(input: &str) -> crate::Result<Target> {
    // The parse error text and the raw authority can both carry secrets, so neither is echoed
    let url = url::Url::parse(input)
        .map_err(|_| invalid(format!("{}: not a valid URL", redact_raw(input))))?;

    let scheme = url.scheme();
    let is_web = matches!(scheme, "http" | "https");
    if !is_web && !matches!(scheme, "ssh" | "git") {
        return Err(invalid(format!(
            "unsupported scheme `{scheme}` (use http, https, or a git remote)"
        )));
    }

    let host = url
        .host_str()
        .ok_or_else(|| invalid(format!("{scheme} URL has no host")))?
        .to_ascii_lowercase();

    // The target is persisted in the run state, so never accept a secret inside it
    if url.password().is_some() || (is_web && !url.username().is_empty()) {
        return Err(invalid(format!(
            "{scheme}://{host}: remove the credentials from the URL and sign in separately"
        )));
    }

    if !is_web {
        // SSH and git-protocol URLs only ever point at repositories
        return Ok(Target::Repo {
            location: input.to_owned(),
        });
    }

    let host = host.strip_prefix("www.").unwrap_or(&host);
    if FORGE_HOSTS.contains(&host) {
        return forge_repo(&url, host);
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

/// Normalize a forge URL to `https://<host>/<owner>/<repo>`, dropping `www.`, `.git`, and deep links
fn forge_repo(url: &url::Url, host: &str) -> crate::Result<Target> {
    let segments: Vec<&str> = url
        .path_segments()
        .map(|segments| segments.filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();

    let mut repo_segments: Vec<&str> = if host == "github.com" {
        segments.into_iter().take(2).collect()
    } else {
        // GitLab allows nested groups, and marks the end of the project path with `-`
        segments.into_iter().take_while(|s| *s != "-").collect()
    };

    if repo_segments.len() < 2 {
        return Err(invalid(format!(
            "https://{host}{}: expected {host}/<owner>/<repo>",
            url.path()
        )));
    }

    if let Some(last) = repo_segments.last_mut() {
        *last = strip_git_suffix(last);
    }

    Ok(Target::Repo {
        location: format!("https://{host}/{}", repo_segments.join("/")),
    })
}

/// Classify input without a scheme: a bare forge path, a local folder, or a bare web address
///
/// An existing path wins over a web address. A bare domain is only taken as one when it ends in a
/// real public suffix, so a mistyped file name (`config.json`) is still an error
fn parse_schemeless(input: &str) -> crate::Result<Target> {
    let head = input.split('/').next().unwrap_or(input);
    let (has_userinfo, host_port) = head
        .rsplit_once('@')
        .map_or((false, head), |(_, host)| (true, host));
    let host = host_port
        .split(':')
        .next()
        .unwrap_or(host_port)
        .to_ascii_lowercase();
    let looks_like_host = is_host_like(&host);

    if looks_like_host && FORGE_HOSTS.contains(&host.strip_prefix("www.").unwrap_or(&host)) {
        return parse_url(&format!("https://{input}"));
    }

    if std::path::Path::new(input).exists() {
        return parse_local(input);
    }

    if looks_like_host {
        if has_userinfo {
            return Err(invalid(format!(
                "{}: remove the credentials from the URL and sign in separately",
                redact_raw(input)
            )));
        }
        if is_literal_local(&host) {
            return parse_url(&format!("http://{input}"));
        }

        if has_known_suffix(&host) {
            return parse_url(&format!("https://{input}"));
        }

        return Err(invalid(format!(
            "{input}: not a URL or existing directory (did you mean https://{input}?)"
        )));
    }

    Err(invalid(format!(
        "{}: not a URL, git remote, or existing directory",
        redact_raw(input)
    )))
}

/// Whether `host` ends in a suffix on the Public Suffix List and has a label before it
fn has_known_suffix(host: &str) -> bool {
    psl::domain(host.as_bytes()).is_some_and(|domain| domain.suffix().is_known())
}

/// Whether `host` looks like a domain name (`app.example.com`) or `localhost`
fn is_host_like(host: &str) -> bool {
    host == "localhost"
        || (host.contains('.')
            && !host.starts_with(['.', '-'])
            && host
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.'))
}

fn parse_local(input: &str) -> crate::Result<Target> {
    let path = std::path::Path::new(input);
    if !path.is_dir() {
        return Err(invalid(format!("{}: not a directory", redact_raw(input))));
    }
    let canonical = path.canonicalize()?;
    let location = canonical
        .into_os_string()
        .into_string()
        .map_err(|_| invalid(format!("{}: path is not valid UTF-8", redact_raw(input))))?;

    if path.join(".git").exists() {
        return Ok(Target::Repo { location });
    }

    let name = canonical_name(&location);

    Ok(Target::Folder { location, name })
}

/// Last part of a local path, a placeholder until [`Target::with_original_name`] sets the real one
fn canonical_name(location: &str) -> String {
    std::path::Path::new(location)
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Input safe to show in an error: a URL with a scheme shows only `<scheme>://`, and anything
/// before an `@` in a schemeless authority is hidden
fn redact_raw(input: &str) -> String {
    if let Some((scheme, _)) = input.split_once("://") {
        return format!("{scheme}://");
    }

    let authority_end = input.find(['/', '?', '#']).unwrap_or(input.len());
    let (authority, tail) = input.split_at(authority_end);

    match authority.rsplit_once('@') {
        Some((_, host)) => format!("***@{host}{tail}"),
        None => input.to_owned(),
    }
}

fn has_git_suffix(path: &str) -> bool {
    let path = path.trim_end_matches('/');
    strip_git_suffix(path).len() < path.len()
}

/// `value` without a trailing `.git`, matched case-insensitively
fn strip_git_suffix(value: &str) -> &str {
    value
        .len()
        .checked_sub(4)
        .filter(|&start| {
            value.is_char_boundary(start) && value[start..].eq_ignore_ascii_case(".git")
        })
        .map_or(value, |start| &value[..start])
}

fn repo_name(location: &str) -> String {
    let last = location
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\', ':'])
        .next()
        .unwrap_or(location);

    strip_git_suffix(last).to_owned()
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

/// The registrable domain of a host: `app.example.co.uk` gives `example.co.uk`
///
/// Uses the Public Suffix List, private section included, so `a.github.io` and `b.github.io` are
/// different sites. The host is lowercased, stripped of a trailing dot, and converted to
/// punycode. IP addresses are returned as the exact host, and so are hosts that are themselves a
/// public suffix (including `localhost`)
#[must_use]
pub fn registrable_domain(host: &str) -> String {
    let host = host.trim().trim_end_matches('.');

    match url::Host::parse(host) {
        Ok(url::Host::Domain(domain)) => {
            let domain = domain.trim_end_matches('.').to_owned();

            psl::domain_str(&domain).map_or_else(|| domain.clone(), str::to_owned)
        }
        Ok(ip) => ip.to_string(),
        Err(_) => host.to_ascii_lowercase(),
    }
}

/// The label just left of the public suffix: `app.example.co.uk` gives `example`
fn registrable_label(domain: &str) -> String {
    let registrable = registrable_domain(domain);

    registrable
        .split('.')
        .next()
        .filter(|label| !label.is_empty())
        .map_or_else(|| domain.to_owned(), str::to_owned)
}

/// Whether `host` is literally `localhost`, `127.0.0.1`, or `::1`, the only names a local dev
/// target may use to reach this machine
#[must_use]
pub fn is_literal_local(host: &str) -> bool {
    let host = host.trim().trim_start_matches('[').trim_end_matches(']');
    let host = host.trim_end_matches('.').to_ascii_lowercase();

    matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1")
}

/// Whether `ip` is loopback, private, link-local, carrier-grade NAT, unspecified, multicast, or
/// otherwise not a public address
#[must_use]
pub fn is_internal_ip(ip: std::net::IpAddr) -> bool {
    use std::net::IpAddr;

    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();

            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                // Carrier-grade NAT, 100.64.0.0/10
                || (a == 100 && (64..=127).contains(&b))
                // Benchmarking, 198.18.0.0/15, and the IETF protocol block, 192.0.0.0/24
                || (a == 198 && (b == 18 || b == 19))
                || (a == 192 && b == 0 && c == 0)
                || a == 0
                || a >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_internal_ip(IpAddr::V4(v4));
            }

            let first = v6.segments()[0];

            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Unique local fc00::/7 and link-local fe80::/10
                || (first & 0xfe00) == 0xfc00
                || (first & 0xffc0) == 0xfe80
        }
    }
}

/// Turns a host name into addresses; tests supply a fake
#[async_trait::async_trait]
pub trait HostResolver: std::fmt::Debug + Send + Sync {
    /// Every address `host` resolves to
    ///
    /// # Errors
    ///
    /// Returns an error when the name does not resolve
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<std::net::IpAddr>>;
}

/// The system resolver
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemResolver;

#[async_trait::async_trait]
impl HostResolver for SystemResolver {
    async fn resolve(&self, host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
        use std::net::ToSocketAddrs as _;

        let host = host.to_owned();

        tokio::task::spawn_blocking(move || {
            (host.as_str(), 443)
                .to_socket_addrs()
                .map(|addrs| addrs.map(|addr| addr.ip()).collect())
        })
        .await
        .map_err(|err| std::io::Error::other(err.to_string()))?
    }
}

/// Refuse a host that is not public
///
/// A literal IP or a name that resolves to a private, loopback, link-local, or carrier-grade NAT
/// address is refused. `localhost`, `127.0.0.1`, and `::1` written literally are allowed, so a
/// local dev target still works
///
/// # Errors
///
/// Returns a message for the user when the host is internal or does not resolve
pub async fn ensure_public_host(resolver: &dyn HostResolver, host: &str) -> Result<(), String> {
    if is_literal_local(host) {
        return Ok(());
    }

    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs = if let Ok(ip) = bare.parse::<std::net::IpAddr>() {
        vec![ip]
    } else {
        resolver
            .resolve(bare)
            .await
            .map_err(|_| format!("{host} could not be resolved"))?
    };

    if addrs.is_empty() {
        return Err(format!("{host} could not be resolved"));
    }

    addrs
        .into_iter()
        .find(|ip| is_internal_ip(*ip))
        .map_or(Ok(()), |ip| {
            Err(format!(
                "{host} resolves to a private or internal address ({ip}), which is never visited; \
                 use a public address, or `localhost` for an app on this machine"
            ))
        })
}

#[cfg(test)]
mod tests {
    use super::{Target, registrable_domain};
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
    fn local_dir_without_git_is_a_folder_that_needs_the_original_name() {
        let dir = tempfile::tempdir().unwrap();
        let target = Target::parse(dir.path().to_str().unwrap()).unwrap();

        assert!(matches!(target, Target::Folder { .. }));
        assert!(target.has_source_tree());

        for missing in [None, Some(""), Some("  "), Some("-"), Some("a\nb")] {
            assert!(target.clone().with_original_name(missing).is_err());
        }

        let named = target.with_original_name(Some(" Acme Draw ")).unwrap();

        assert_eq!(named.display_name(), "Acme Draw");
    }

    #[test]
    fn only_a_folder_takes_an_original_name() {
        let target = web("https://app.example.com/");

        assert!(target.clone().with_original_name(Some("Acme")).is_err());
        assert_eq!(target.clone().with_original_name(None).unwrap(), target);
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

    fn invalid_message(input: &str) -> String {
        match Target::parse(input) {
            Err(Error::InvalidTarget(message)) => message,
            other => panic!("expected invalid target for {input:?}, got {other:?}"),
        }
    }

    #[test]
    fn credentials_in_url_are_invalid_and_never_echoed() {
        for (input, secret) in [
            ("https://user:hunter2@app.example.com/login", "hunter2"),
            ("https://tok3n@github.com/acme/widget", "tok3n"),
            ("http://tok3n@app.example.com", "tok3n"),
            ("ssh://git:s3cret@git.example.com/acme/widget.git", "s3cret"),
            ("ftp://u:s3cret@files.example.com/x", "s3cret"),
            ("git://u:s3cret@git.example.com/acme/widget.git", "s3cret"),
        ] {
            let message = invalid_message(input);

            assert!(!message.contains(secret), "{input:?} leaked: {message}");
        }
    }

    #[test]
    fn schemeless_credentials_are_never_echoed() {
        for input in [
            "tok3n@github.com/acme/widget",
            "user:tok3n@app.example.com/login",
            "tok3n@app.example.com",
        ] {
            let message = invalid_message(input);

            assert!(!message.contains("tok3n"), "{input:?} leaked: {message}");
        }
    }

    #[test]
    fn unparseable_url_with_credentials_is_never_echoed() {
        let message = invalid_message("https://user:s3cret@[bad-host/path");

        assert!(!message.contains("s3cret"), "leaked: {message}");
    }

    #[test]
    fn unparseable_authority_is_never_echoed() {
        let message = invalid_message("https://user:pa/ss@host:99999");

        assert!(!message.contains("pa/ss"), "leaked: {message}");
        assert!(!message.contains("user"), "leaked: {message}");
        assert!(!message.contains("host"), "leaked: {message}");
    }

    #[test]
    fn ssh_username_without_password_is_allowed() {
        assert_eq!(
            Target::parse("ssh://git@git.example.com/acme/widget.git").unwrap(),
            repo("ssh://git@git.example.com/acme/widget.git")
        );
    }

    #[test]
    fn unsupported_scheme_is_reported_before_host() {
        let message = invalid_message("ftp://u:s3cret@files.example.com/x");

        assert!(message.contains("ftp"), "{message}");
        assert!(!message.contains("s3cret"), "{message}");

        let message = invalid_message("mailto:someone@example.com");
        assert!(!message.contains("someone"), "{message}");
    }

    #[test]
    fn forge_urls_are_normalized() {
        for input in [
            "https://www.github.com/acme/widget",
            "http://github.com/acme/widget",
            "https://github.com/acme/widget.git",
            "https://github.com/acme/widget.GIT",
            "github.com/acme/widget.git",
            "www.github.com/acme/widget",
        ] {
            assert_eq!(
                Target::parse(input).unwrap(),
                repo("https://github.com/acme/widget"),
                "{input:?}"
            );
        }
        assert_eq!(
            Target::parse("https://www.gitlab.com/acme/tools/widget.git/-/tree/main").unwrap(),
            repo("https://gitlab.com/acme/tools/widget")
        );
    }

    #[test]
    fn bare_domains_are_web_apps_over_https() {
        for input in [
            "x.com",
            "www.example.com/home",
            "app.example.co.uk/login?a=1",
        ] {
            assert_eq!(
                Target::parse(input).unwrap(),
                web(&format!("https://{input}")),
                "{input:?}"
            );
        }
        assert_eq!(
            Target::parse("git.example.com/acme/widget.git").unwrap(),
            repo("https://git.example.com/acme/widget.git")
        );
    }

    #[test]
    fn bare_local_addresses_are_web_apps_over_http() {
        for input in ["localhost:3000", "127.0.0.1:8080/app"] {
            assert_eq!(
                Target::parse(input).unwrap(),
                web(&format!("http://{input}")),
                "{input:?}"
            );
        }
    }

    #[test]
    fn mistyped_file_names_are_not_taken_as_domains() {
        for input in ["config.json", "notes.txt", "com"] {
            assert_invalid(input);
        }

        let message = invalid_message("wiki.corp.internal/start");

        assert!(
            message.contains("https://wiki.corp.internal/start"),
            "{message}"
        );
    }

    #[test]
    fn empty_input_is_invalid() {
        assert_invalid("");
        assert_invalid("   ");
    }

    #[test]
    fn missing_local_path_is_invalid() {
        assert_invalid("/definitely/not/a/real/path/widget");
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
        assert_eq!(
            repo("https://git.example.com/acme/widget.GIT").display_name(),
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

    #[test]
    fn registrable_domains() {
        assert_eq!(registrable_domain("app.Example.com"), "example.com");
        assert_eq!(registrable_domain("example.com."), "example.com");
        assert_eq!(registrable_domain("a.b.example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("example.co.uk"), "example.co.uk");
        assert_eq!(registrable_domain("127.0.0.1"), "127.0.0.1");
        assert_eq!(registrable_domain("localhost"), "localhost");
        assert_eq!(registrable_domain("[::1]"), "[::1]");
        assert_eq!(registrable_domain("EXAMPLE.com."), "example.com");
        assert_eq!(registrable_domain("a.b.example.com.cn"), "example.com.cn");
        assert_eq!(registrable_domain("a.b.example.com"), "example.com");
        assert_eq!(registrable_domain("shop.example.org.uk"), "example.org.uk");
        // The IDN host converts to punycode before the list lookup
        assert_eq!(
            registrable_domain("www.b\u{fc}cher.example"),
            "xn--bcher-kva.example"
        );
        assert_eq!(registrable_domain("a.b\u{fc}cher.de"), "xn--bcher-kva.de");
    }

    #[test]
    fn private_suffix_tenants_are_separate_sites() {
        for suffix in ["github.io", "vercel.app", "pages.dev", "herokuapp.com"] {
            let a = registrable_domain(&format!("a.{suffix}"));
            let b = registrable_domain(&format!("b.{suffix}"));

            assert_eq!(a, format!("a.{suffix}"));
            assert_ne!(a, b, "{suffix}");
            assert_eq!(registrable_domain(&format!("www.a.{suffix}")), a);
        }

        // A bare public suffix is its own host
        assert_eq!(registrable_domain("github.io"), "github.io");
        assert_eq!(registrable_domain("co.uk"), "co.uk");
    }

    #[test]
    fn display_name_of_private_suffix_tenant_is_the_tenant() {
        assert_eq!(web("https://acme.github.io/docs").display_name(), "acme");
    }

    #[derive(Debug)]
    struct Fake(Vec<std::net::IpAddr>);

    #[async_trait::async_trait]
    impl super::HostResolver for Fake {
        async fn resolve(&self, _host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
            Ok(self.0.clone())
        }
    }

    fn ips(list: &[&str]) -> Fake {
        Fake(list.iter().map(|ip| ip.parse().unwrap()).collect())
    }

    #[tokio::test]
    async fn internal_addresses_are_refused() {
        use super::ensure_public_host;

        for ip in [
            "10.0.0.5",
            "172.16.3.4",
            "192.168.1.1",
            "127.0.0.2",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.254",
            "0.0.0.0",
            "::1",
            "fe80::1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            let err = ensure_public_host(&ips(&[ip]), "app.example.com")
                .await
                .unwrap_err();

            assert!(err.contains("private or internal"), "{ip}: {err}");
        }

        // One internal answer among public ones is enough to refuse
        assert!(
            ensure_public_host(&ips(&["93.184.216.34", "10.0.0.1"]), "app.example.com")
                .await
                .is_err()
        );
        assert!(
            ensure_public_host(&ips(&["93.184.216.34", "2606:2800::1"]), "app.example.com")
                .await
                .is_ok()
        );
        assert!(
            ensure_public_host(&ips(&["100.128.0.1"]), "app.example.com")
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn literal_hosts_skip_the_resolver_and_ip_literals_are_judged() {
        use super::ensure_public_host;

        let internal = ips(&["10.0.0.1"]);

        for host in ["localhost", "LOCALHOST", "127.0.0.1", "::1", "[::1]"] {
            assert!(ensure_public_host(&internal, host).await.is_ok(), "{host}");
        }

        for host in [
            "10.1.2.3",
            "192.168.0.9",
            "169.254.169.254",
            "[fd00::2]",
            "localtest.me",
        ] {
            assert!(ensure_public_host(&internal, host).await.is_err(), "{host}");
        }

        assert!(
            ensure_public_host(&ips(&[]), "app.example.com")
                .await
                .is_err()
        );
    }
}
