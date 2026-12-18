//! Tools the Study agent uses to drive a browser on a public web app
//!
//! Every rule is enforced here in code, not left to the prompt: navigation stays on the target's
//! registrable domain, robots.txt is honored, login-like paths are refused, password and card
//! fields are never typed into, and nothing is submitted from a page with a password field.
//! Network logs carry shapes, never values

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use serde_json::{Value, json};
use std::sync::Mutex as StdMutex;
use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;

use super::browser::{BLOCKED_WRITE, BrowserSession, ElementInfo, NetRecord};
use super::repo_tools::{schema, spec_writer};
use super::web_robots::RobotsCache;
use crate::agent::{Tool, ToolOutput};
use crate::model::ToolSpec;
use crate::target::{HostResolver, SystemResolver, ensure_public_host, registrable_domain};

/// Most bytes of visible text one `read_page` returns
const MAX_TEXT_BYTES: usize = 50 * 1024;

/// Most interactive elements one `read_page` lists
const MAX_ELEMENTS: usize = 300;

/// Longest text `type_text` accepts, in characters
const MAX_TYPED_CHARS: usize = 500;

/// Deepest level of a JSON shape
const MAX_SHAPE_DEPTH: usize = 6;

/// Most keys an object may have before its keys are treated as data and collapsed
const MAX_SHAPE_KEYS: usize = 50;

/// Longest object key kept in a shape
const MAX_KEY_CHARS: usize = 64;

/// Most redirect hops the HTTP clients follow
const MAX_REDIRECTS: usize = 5;

/// Longest shape printed per request, in characters
const MAX_SHAPE_CHARS: usize = 4000;

/// Most requests one `network_log` lists
const MAX_NET_ROWS: usize = 100;

/// Fewest time between two navigations
const NAV_INTERVAL: Duration = Duration::from_secs(1);

/// Words that mean login, sign-up, payment, or account pages
///
/// `logout` is blocked too: a visitor has no session to end, and logout links can change state.
/// Spelled-out pairs such as `sign-in` and `log-in` are matched by joining adjacent words
const BLOCKED_SEGMENTS: [&str; 26] = [
    "login",
    "signin",
    "signup",
    "register",
    "auth",
    "oauth",
    "oauth2",
    "sso",
    "checkout",
    "billing",
    "payment",
    "account",
    "accounts",
    "password",
    "reset",
    "logout",
    "sessions",
    "session",
    "authorize",
    "authorization",
    "saml",
    "openid",
    "oidc",
    "mfa",
    "2fa",
    "otp",
];

const LOGIN_NOTE: &str = "logged-in study is not supported in this version; note anything behind \
                          a login as an open question instead";

/// Rules every navigation must pass, whether it came from a tool or from the page itself
#[derive(Debug, Clone)]
pub struct NavGuard {
    domain: String,
    resolver: Arc<dyn HostResolver>,
    /// Hosts already resolved, so each one is looked up once
    hosts: Arc<StdMutex<std::collections::HashMap<String, Result<(), String>>>>,
}

impl NavGuard {
    /// A guard that confines navigation to the registrable domain of `start`
    ///
    /// Returns `None` when the URL has no host or carries credentials
    #[must_use]
    pub fn new(start: &Url) -> Option<Self> {
        if has_userinfo(start) {
            return None;
        }

        start.host_str().map(|host| Self {
            domain: registrable_domain(host),
            resolver: Arc::new(SystemResolver),
            hosts: Arc::default(),
        })
    }

    /// The same guard with another resolver, for tests
    #[cfg(test)]
    #[must_use]
    pub fn with_resolver(mut self, resolver: Arc<dyn HostResolver>) -> Self {
        self.resolver = resolver;
        self
    }

    /// Refuse a host that is, or resolves to, a private, loopback, link-local, or carrier-grade
    /// NAT address; each host is resolved once. `localhost`, `127.0.0.1`, and `::1` written
    /// literally pass. Every navigation (each redirect hop and frame) goes through this in the
    /// browser, and the target is checked with it before a run starts
    ///
    /// # Errors
    ///
    /// Returns a message for the agent when the host is not public
    pub async fn check_host(&self, url: &Url) -> Result<(), String> {
        let Some(host) = url.host_str() else {
            return Err("this address has no host".to_owned());
        };
        let key = host.to_ascii_lowercase();
        let known = self
            .hosts
            .lock()
            .ok()
            .and_then(|hosts| hosts.get(&key).cloned());

        if let Some(known) = known {
            return known;
        }

        let verdict = ensure_public_host(self.resolver.as_ref(), host).await;

        if let Ok(mut hosts) = self.hosts.lock() {
            hosts.insert(key, verdict.clone());
        }

        verdict
    }

    /// Whether `url` is on the target's registrable domain (subdomains included)
    #[must_use]
    pub fn in_domain(&self, url: &Url) -> bool {
        url.host_str()
            .is_some_and(|host| registrable_domain(host) == self.domain)
    }

    /// Check scheme, credentials, domain, and path rules for a navigation to `url`
    ///
    /// # Errors
    ///
    /// Returns a message for the agent when the navigation is not allowed
    pub fn check(&self, url: &Url) -> Result<(), String> {
        if !matches!(url.scheme(), "http" | "https") {
            return Err(format!(
                "only http and https pages can be opened, not {}",
                url.scheme()
            ));
        }

        if has_userinfo(url) {
            return Err("addresses with a username or password are not opened".to_owned());
        }

        if !self.in_domain(url) {
            return Err(format!(
                "this page is outside the site under study ({}); only that site and its subdomains can be opened",
                self.domain
            ));
        }

        if let Some(segment) = blocked_segment(url) {
            return Err(format!(
                "the path contains `{segment}`, which is blocked: {LOGIN_NOTE}"
            ));
        }

        Ok(())
    }

    /// A redirect policy for HTTP clients: every hop passes [`NavGuard::check`], at most five
    /// hops
    #[must_use]
    pub fn redirect_policy(&self) -> reqwest::redirect::Policy {
        let guard = self.clone();

        reqwest::redirect::Policy::custom(move |attempt| {
            if attempt.previous().len() >= MAX_REDIRECTS {
                return attempt.error("too many redirects");
            }

            match guard.check(attempt.url()) {
                Ok(()) => attempt.follow(),
                Err(message) => attempt.error(message),
            }
        })
    }
}

fn has_userinfo(url: &Url) -> bool {
    !url.username().is_empty() || url.password().is_some()
}

/// The first word in the path, fragment, or query keys that marks a login, payment, or account
/// page
///
/// Each part is percent-decoded until it stops changing (three rounds at most), lowercased, and
/// split on every character that is not a letter or digit, so `/login;jsessionid=1`, `/login%2f`,
/// `/%6Cogin`, `/Sign-In`, and `/#/login` are all caught. `logout` is blocked as well
#[must_use]
pub fn blocked_segment(url: &Url) -> Option<String> {
    let mut parts: Vec<String> = vec![url.path().to_owned()];

    if let Some(fragment) = url.fragment() {
        parts.push(fragment.to_owned());
    }

    for (key, _) in url.query_pairs() {
        parts.push(key.into_owned());
    }

    parts.iter().find_map(|part| blocked_word(part))
}

fn blocked_word(part: &str) -> Option<String> {
    let mut decoded = part.to_owned();

    for _ in 0..3 {
        let next = percent_decode(&decoded);

        if next == decoded {
            break;
        }

        decoded = next;
    }

    let decoded = decoded.to_ascii_lowercase();
    let words: Vec<&str> = decoded
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|word| !word.is_empty())
        .collect();

    for (index, word) in words.iter().enumerate() {
        if BLOCKED_SEGMENTS.contains(word) {
            return Some((*word).to_owned());
        }

        if let Some(next) = words.get(index + 1) {
            let joined = format!("{word}{next}");

            if BLOCKED_SEGMENTS.contains(&joined.as_str()) {
                return Some(joined);
            }
        }
    }

    None
}

fn percent_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;

    while index < bytes.len() {
        let decoded = (bytes[index] == b'%')
            .then(|| bytes.get(index + 1..index + 3))
            .flatten()
            .and_then(|hex| std::str::from_utf8(hex).ok())
            .and_then(|hex| u8::from_str_radix(hex, 16).ok());

        if let Some(byte) = decoded {
            out.push(byte);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }

    String::from_utf8_lossy(&out).into_owned()
}

/// Why typing into `element` is refused, if it is
///
/// Password inputs, and fields whose name, id, label, or autocomplete hint suggests a password,
/// card number, security code, one-time code, or social security number. Username and email
/// fields are refused when the page or form also has a password field, since that is a login
#[must_use]
pub fn sensitive_field(element: &ElementInfo) -> Option<&'static str> {
    use std::sync::LazyLock;

    static HINT: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)(pass(word|wd|code|phrase)?\b|passw|\bcard|card\b|credit|cvc|cvv|\bcsc\b|\bssn\b|social[ _-]?security|cc-(number|csc|exp|name))",
        )
        .expect("sensitive pattern is valid")
    });

    if element.input_type.as_deref() == Some("password") {
        return Some("password fields are never filled in");
    }

    let tokens: Vec<String> = element
        .autocomplete
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .collect();

    if tokens.iter().any(|token| {
        matches!(
            token.as_str(),
            "current-password" | "new-password" | "one-time-code"
        ) || token.starts_with("cc-")
    }) {
        return Some(
            "this field takes a password, card detail, or one-time code, so it is never filled in",
        );
    }

    let login_context = element.form_has_password || element.page_has_password;

    if login_context
        && (tokens
            .iter()
            .any(|t| matches!(t.as_str(), "username" | "email"))
            || matches!(element.input_type.as_deref(), Some("email"))
            || element.name.iter().chain(element.id.iter()).any(|hint| {
                let hint = hint.to_ascii_lowercase();

                ["user", "email", "login"]
                    .iter()
                    .any(|word| hint.contains(word))
            }))
    {
        return Some("this looks like a login form, so its fields are never filled in");
    }

    let hints = [
        &element.name,
        &element.id,
        &element.label,
        &element.autocomplete,
    ];

    hints
        .iter()
        .filter_map(|hint| hint.as_deref())
        .any(|hint| HINT.is_match(hint))
        .then_some("this field looks like it takes a password, card number, or other secret, so it is never filled in")
}

/// The shape of a JSON value: keys and value types, never values
///
/// Objects keep their keys, arrays are summarized by the shape of their first element, and
/// anything deeper than six levels becomes `"..."`. An object whose keys are themselves data
/// (an email, UUID, long hex or base64 token, a number, or more than 50 keys at once) collapses
/// to one `"<key>"` entry, so identifiers used as keys never reach the agent
#[must_use]
pub fn json_shape(value: &Value) -> Value {
    shape_at(value, 0)
}

fn shape_at(value: &Value, depth: usize) -> Value {
    match value {
        Value::Null => json!("null"),
        Value::Bool(_) => json!("boolean"),
        Value::Number(_) => json!("number"),
        Value::String(_) => json!("string"),
        Value::Array(items) => {
            if depth >= MAX_SHAPE_DEPTH {
                return json!("...");
            }

            Value::Array(
                items
                    .first()
                    .map(|first| shape_at(first, depth + 1))
                    .into_iter()
                    .collect(),
            )
        }
        Value::Object(map) => {
            if depth >= MAX_SHAPE_DEPTH {
                return json!("...");
            }

            let data_keys = map.len() > MAX_SHAPE_KEYS
                || map.keys().any(|key| looks_like_value(key) || odd_key(key));
            let mut out = serde_json::Map::new();

            if data_keys {
                if let Some(first) = map.values().next() {
                    out.insert("<key>".to_owned(), shape_at(first, depth + 1));
                }

                return Value::Object(out);
            }

            for (key, inner) in map {
                out.insert(key.clone(), shape_at(inner, depth + 1));
            }

            Value::Object(out)
        }
    }
}

/// Keys too long or with control characters are not field names
fn odd_key(key: &str) -> bool {
    key.chars().count() > MAX_KEY_CHARS || key.chars().any(char::is_control)
}

/// Whether `text` looks like a value rather than a name: a number, UUID, email, hex string of
/// eight or more characters, or a base64-like token of sixteen or more
fn looks_like_value(text: &str) -> bool {
    use std::sync::LazyLock;

    static UUID: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?i)^[0-9a-f]{8}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{4}-?[0-9a-f]{12}$")
            .expect("uuid pattern is valid")
    });

    if text.is_empty() {
        return false;
    }

    if text.bytes().all(|b| b.is_ascii_digit()) {
        return true;
    }

    if UUID.is_match(text) {
        return true;
    }

    if let Some((local, host)) = text.split_once('@')
        && !local.is_empty()
        && host.contains('.')
    {
        return true;
    }

    if text.len() >= 8 && text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }

    let tokenish = text.len() >= 16
        && text.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'_' | b'-' | b'=' | b'.')
        });

    if !tokenish {
        return false;
    }

    let digits = text.bytes().filter(u8::is_ascii_digit).count();
    let upper = text.bytes().any(|b| b.is_ascii_uppercase());
    let lower = text.bytes().any(|b| b.is_ascii_lowercase());
    let separated = text.bytes().any(|b| matches!(b, b'_' | b'-' | b'.'));

    (upper && lower && digits > 0) || (digits >= 3 && !separated && (upper || lower))
}

/// A path segment, or query key, with identifiers and tokens replaced by `{id}`
fn redact_part(raw: &str) -> String {
    let decoded = percent_decode(raw);

    if looks_like_value(&decoded) || odd_key(&decoded) {
        "{id}".to_owned()
    } else {
        raw.to_owned()
    }
}

/// Whether a request is a GraphQL call, whose request and response bodies are never described
///
/// A path segment starting with `graphql` or equal to `gql` marks an endpoint, and `body` is set
/// when the browser saw a POST JSON body that looks like an operation
fn is_graphql(url: &Url, body: bool) -> bool {
    body || url.path().split('/').any(|segment| {
        let segment = segment.to_ascii_lowercase();

        segment.starts_with("graphql") || segment == "gql"
    })
}

/// `METHOD /path?key1&key2 -> status`, with query values dropped and identifiers in the path
/// and query keys replaced by `{id}`
fn describe_request(record: &NetRecord, url: &Url) -> String {
    let mut keys: Vec<String> = Vec::new();

    for (key, _) in url.query_pairs() {
        let key = redact_part(&key);

        if !keys.contains(&key) {
            keys.push(key);
        }
    }

    let query = if keys.is_empty() {
        String::new()
    } else {
        format!("?{}", keys.join("&"))
    };
    let path: Vec<String> = url.path().split('/').map(redact_part).collect();
    let status = if record.mime == BLOCKED_WRITE {
        "refused, this control writes".to_owned()
    } else if record.status == 0 {
        "failed".to_owned()
    } else {
        record.status.to_string()
    };

    format!("{} {}{query} -> {status}", record.method, path.join("/"))
}

/// State shared by the browser tools
struct WebContext {
    session: Arc<dyn BrowserSession>,
    guard: NavGuard,
    robots: RobotsCache,
    start: Url,
    /// The last page that passed every rule, the base for relative URLs and the place to return to
    last_good: StdMutex<Option<Url>>,
    last_nav: Mutex<Option<Instant>>,
    interval: Duration,
}

impl WebContext {
    fn base(&self) -> Url {
        self.last_good
            .lock()
            .ok()
            .and_then(|good| good.clone())
            .unwrap_or_else(|| self.start.clone())
    }

    fn mark_good(&self, url: &Url) {
        if let Ok(mut good) = self.last_good.lock() {
            *good = Some(url.clone());
        }
    }

    /// Resolve `raw` against the last good page (or the start page before any navigation)
    fn resolve(&self, raw: &str) -> Result<Url, String> {
        self.base()
            .join(raw.trim())
            .map_err(|_| format!("`{raw}` is not a valid URL"))
    }

    /// Domain, path, and robots.txt rules for opening `url`
    async fn permit(&self, url: &Url) -> Result<(), String> {
        self.guard.check(url)?;

        if !self.robots.allows(url).await {
            return Err(
                "robots.txt for the site asks automated tools to stay away from this path"
                    .to_owned(),
            );
        }

        Ok(())
    }

    /// Undo a blocked navigation by reloading the last good page, unless the browser is already
    /// on it
    ///
    /// History is not trusted: a refused load can leave an error page or `about:blank` on top,
    /// and going back could land on an older page than the last good one
    async fn recover(&self) {
        // Nothing is loaded yet, so there is nowhere to return to
        let Some(current) = self.session.current_url().await else {
            return;
        };
        let base = self.base();

        if Url::parse(&current).is_ok_and(|url| url == base) {
            return;
        }

        let _ = self.session.goto(base.as_str()).await;
    }

    /// Wait until at least one interval has passed since the last navigation
    async fn pace(&self) {
        let mut last = self.last_nav.lock().await;

        if let Some(at) = *last {
            let ready = at + self.interval;

            if ready > Instant::now() {
                tokio::time::sleep_until(ready).await;
            }
        }

        *last = Some(Instant::now());
    }
}

/// The browser study tools
///
/// `start` is the entry URL; relative navigation before the first page resolves against it
#[must_use]
pub fn web_tools(
    session: Arc<dyn BrowserSession>,
    start: &Url,
    robots: RobotsCache,
    raw_spec: PathBuf,
) -> Option<Vec<Box<dyn Tool>>> {
    web_tools_paced(session, start, robots, raw_spec, NAV_INTERVAL)
}

/// Like [`web_tools`] with a custom time between navigations
#[must_use]
pub fn web_tools_paced(
    session: Arc<dyn BrowserSession>,
    start: &Url,
    robots: RobotsCache,
    raw_spec: PathBuf,
    interval: Duration,
) -> Option<Vec<Box<dyn Tool>>> {
    let ctx = Arc::new(WebContext {
        session,
        guard: NavGuard::new(start)?,
        robots,
        start: start.clone(),
        last_good: StdMutex::new(None),
        last_nav: Mutex::new(None),
        interval,
    });

    Some(vec![
        Box::new(Navigate(Arc::clone(&ctx))),
        Box::new(ReadPage(Arc::clone(&ctx))),
        Box::new(Click(Arc::clone(&ctx))),
        Box::new(TypeText(Arc::clone(&ctx))),
        Box::new(Screenshot(Arc::clone(&ctx))),
        Box::new(NetworkLog(ctx)),
        spec_writer(raw_spec, "the raw spec"),
    ])
}

struct Navigate(Arc<WebContext>);

#[async_trait::async_trait]
impl Tool for Navigate {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "navigate".to_owned(),
            description:
                "Open a page of the site under study. The URL may be absolute or relative \
                          to the current page. Only the site's own domain and subdomains can be \
                          opened, robots.txt is honored, and login, logout, sign-up, payment, and \
                          account pages are blocked (any path, fragment, or query word that means \
                          one). At most one navigation per second"
                    .to_owned(),
            schema: schema(
                &json!({ "url": { "type": "string", "description": "Absolute or relative URL" } }),
                &["url"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let ctx = &self.0;
        let Some(raw) = input["url"].as_str() else {
            return ToolOutput::Error("url is required".to_owned());
        };
        let url = match ctx.resolve(raw) {
            Ok(url) => url,
            Err(message) => return ToolOutput::Error(message),
        };

        if let Err(message) = ctx.permit(&url).await {
            return ToolOutput::Error(message);
        }

        ctx.pace().await;

        let loaded = match ctx.session.goto(url.as_str()).await {
            Ok(loaded) => loaded,
            Err(message) => {
                ctx.recover().await;

                return ToolOutput::Error(message);
            }
        };

        // A redirect may have left the rules even though the first URL passed
        let landed = Url::parse(&loaded.url).map_err(|_| "unreadable address".to_owned());
        let verdict = match &landed {
            Ok(landed) => ctx.permit(landed).await,
            Err(message) => Err(message.clone()),
        };

        if let Err(message) = verdict {
            ctx.recover().await;

            return ToolOutput::Error(format!(
                "the page redirected somewhere not allowed: {message}"
            ));
        }

        if let Ok(landed) = &landed {
            ctx.mark_good(landed);
        }

        ToolOutput::Text(format!("Opened {}\nTitle: {}\n", loaded.url, loaded.title))
    }
}

struct ReadPage(Arc<WebContext>);

#[async_trait::async_trait]
impl Tool for ReadPage {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "read_page".to_owned(),
            description: "Read the current page: its visible text (up to 50 KB) and a list of \
                          interactive elements (links, buttons, inputs, selects), each with a ref \
                          like e12 that stays valid until the next navigation"
                .to_owned(),
            schema: schema(&json!({}), &[]),
        }
    }

    async fn call(&self, _input: Value) -> ToolOutput {
        let snapshot = match self.0.session.snapshot().await {
            Ok(snapshot) => snapshot,
            Err(message) => {
                return ToolOutput::Error(format!("{message}; navigate to a page first"));
            }
        };
        let mut out = format!("URL: {}\nTitle: {}\n\n", snapshot.url, snapshot.title);
        let (text, cut) = clip_bytes(&snapshot.text, MAX_TEXT_BYTES);

        out.push_str(text);

        if cut {
            out.push_str("\n[text cut at 50 KB]");
        }

        out.push_str("\n\nInteractive elements:\n");

        for element in snapshot.elements.iter().take(MAX_ELEMENTS) {
            out.push_str(&describe_element(element));
            out.push('\n');
        }

        if snapshot.elements.len() > MAX_ELEMENTS {
            let _ = writeln!(
                out,
                "[showing {MAX_ELEMENTS} of {} elements]",
                snapshot.elements.len()
            );
        }

        ToolOutput::Text(out)
    }
}

fn clip_bytes(text: &str, max: usize) -> (&str, bool) {
    if text.len() <= max {
        return (text, false);
    }

    let mut end = max;

    while !text.is_char_boundary(end) {
        end -= 1;
    }

    (&text[..end], true)
}

fn describe_element(element: &ElementInfo) -> String {
    let mut out = format!("{} ", element.ref_id);

    match element.tag.as_str() {
        "a" => {
            let _ = write!(out, "link \"{}\"", element.text);

            if let Some(href) = &element.href {
                let _ = write!(out, " -> {href}");
            }
        }
        "button" => {
            let _ = write!(out, "button \"{}\"", element.text);
        }
        tag => {
            let _ = write!(out, "{tag}");

            if let Some(kind) = &element.input_type {
                let _ = write!(out, " type={kind}");
            }

            if let Some(name) = &element.name {
                let _ = write!(out, " name={name}");
            }

            if let Some(label) = element.label.as_deref().filter(|l| !l.is_empty()) {
                let _ = write!(out, " label=\"{label}\"");
            }

            if !element.text.is_empty()
                && element.input_type.as_deref() != Some("password")
                && tag != "input"
                && tag != "textarea"
            {
                let _ = write!(out, " \"{}\"", element.text);
            }
        }
    }

    if element.is_submit {
        out.push_str(" [submits a form]");
    }

    out
}

struct Click(Arc<WebContext>);

#[async_trait::async_trait]
impl Tool for Click {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "click".to_owned(),
            description: "Click an element by its ref from read_page. Links are checked against the \
                          navigation rules before the click; a click that lands on a page the rules \
                          forbid is undone. Buttons and other submit-like elements are refused on \
                          any page that has a password field, and when the form posts to a \
                          blocked path. New tabs and pop-ups are not opened"
                .to_owned(),
            schema: schema(
                &json!({ "ref": { "type": "string", "description": "Element ref such as e12" } }),
                &["ref"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let ctx = &self.0;
        let Some(element_ref) = input["ref"].as_str() else {
            return ToolOutput::Error("ref is required".to_owned());
        };
        let element = match ctx.session.element(element_ref).await {
            Ok(element) => element,
            Err(message) => return ToolOutput::Error(message),
        };

        // A link that runs script or goes nowhere can submit a login from its click handler
        let script_link = element.href.as_deref().is_some_and(|href| {
            let href = href.trim().to_ascii_lowercase();

            href.is_empty() || href.starts_with("javascript:")
        });
        let submit_like = element.is_submit || element.submit_like || script_link;

        // Logins are refused even when the form is built without a form element, so any
        // submit-like control is off limits on a page that shows a password field
        if submit_like && (element.form_has_password || element.page_has_password) {
            return ToolOutput::Error(format!(
                "this page has a password field, so buttons that could submit it are refused: {LOGIN_NOTE}"
            ));
        }

        if submit_like
            && let Some(action) = element
                .form_action
                .as_deref()
                .and_then(|action| Url::parse(action).ok())
            && let Err(message) = ctx.guard.check(&action)
        {
            return ToolOutput::Error(format!(
                "this control submits to an address that is not allowed: {message}"
            ));
        }

        let mut navigates = submit_like;

        if let Some(href) = &element.href {
            match href_target(href) {
                Ok(Some(url)) => {
                    if let Err(message) = ctx.permit(&url).await {
                        return ToolOutput::Error(message);
                    }

                    navigates = true;
                }
                Ok(None) => {}
                Err(message) => return ToolOutput::Error(message),
            }
        }

        let before = ctx.session.current_url().await;

        if navigates {
            ctx.pace().await;
        }

        let after = match ctx.session.click(element_ref).await {
            Ok(after) => after,
            Err(message) => return ToolOutput::Error(message),
        };

        if before.as_deref() == Some(after.as_str()) {
            return ToolOutput::Text(format!(
                "Clicked {element_ref}; the page URL did not change\n"
            ));
        }

        let landed = Url::parse(&after);
        let violation = match &landed {
            Ok(url) => ctx.permit(url).await.err(),
            Err(_) => Some("the page moved to an address that could not be read".to_owned()),
        };

        if let Some(message) = violation {
            ctx.recover().await;

            return ToolOutput::Error(format!(
                "the click led to a page that is not allowed, so it was undone: {message}"
            ));
        }

        if let Ok(url) = &landed {
            ctx.mark_good(url);
        }

        ToolOutput::Text(format!("Clicked {element_ref}; now at {after}\n"))
    }
}

/// Where a link goes: `Ok(None)` for links that do not leave the page
fn href_target(href: &str) -> Result<Option<Url>, String> {
    let url = Url::parse(href).map_err(|_| "the link target could not be read".to_owned())?;

    match url.scheme() {
        "http" | "https" => Ok(Some(url)),
        "javascript" | "mailto" | "tel" => Ok(None),
        other => Err(format!("links to {other}: addresses are not followed")),
    }
}

struct TypeText(Arc<WebContext>);

#[async_trait::async_trait]
impl Tool for TypeText {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "type_text".to_owned(),
            description: "Fill a text field, text area, or select by ref with text (at most 500 \
                          characters). Password, card, security code, and social security fields \
                          are refused. Use only invented sample values"
                .to_owned(),
            schema: schema(
                &json!({
                    "ref": { "type": "string", "description": "Element ref such as e12" },
                    "text": { "type": "string", "description": "Text to enter" },
                }),
                &["ref", "text"],
            ),
        }
    }

    async fn call(&self, input: Value) -> ToolOutput {
        let (Some(element_ref), Some(text)) = (input["ref"].as_str(), input["text"].as_str())
        else {
            return ToolOutput::Error("ref and text are required".to_owned());
        };

        if text.chars().count() > MAX_TYPED_CHARS {
            return ToolOutput::Error(format!("text is limited to {MAX_TYPED_CHARS} characters"));
        }

        let element = match self.0.session.element(element_ref).await {
            Ok(element) => element,
            Err(message) => return ToolOutput::Error(message),
        };

        if let Some(reason) = sensitive_field(&element) {
            return ToolOutput::Error(reason.to_owned());
        }

        let fillable = matches!(element.tag.as_str(), "input" | "textarea" | "select")
            && !matches!(
                element.input_type.as_deref(),
                Some("submit" | "button" | "image" | "reset" | "file" | "checkbox" | "radio")
            );

        if !fillable {
            return ToolOutput::Error(
                "this element is not a text field; use click instead".to_owned(),
            );
        }

        match self.0.session.type_text(element_ref, text).await {
            Ok(()) => ToolOutput::Text(format!(
                "Entered {} characters into {element_ref}\n",
                text.chars().count()
            )),
            Err(message) => ToolOutput::Error(message),
        }
    }
}

struct Screenshot(Arc<WebContext>);

#[async_trait::async_trait]
impl Tool for Screenshot {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "screenshot".to_owned(),
            description: "Take a PNG screenshot of the current viewport (1280 by 800 at most)"
                .to_owned(),
            schema: schema(&json!({}), &[]),
        }
    }

    async fn call(&self, _input: Value) -> ToolOutput {
        match self.0.session.screenshot().await {
            Ok(png) => ToolOutput::Blocks(vec![json!({
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": "image/png",
                    "data": base64::engine::general_purpose::STANDARD.encode(png),
                },
            })]),
            Err(message) => ToolOutput::Error(message),
        }
    }
}

struct NetworkLog(Arc<WebContext>);

#[async_trait::async_trait]
impl Tool for NetworkLog {
    fn spec(&self) -> ToolSpec {
        ToolSpec {
            name: "network_log".to_owned(),
            description: "List the XHR and fetch requests to the site made since the last call: \
                          method, path, query parameter names (never values), status, and for JSON \
                          responses the shape (keys and value types only; values are never shown). A request that \
                          would write (any method but GET, HEAD, or OPTIONS) is refused by the \
                          browser and listed as refused"
                .to_owned(),
            schema: schema(&json!({}), &[]),
        }
    }

    async fn call(&self, _input: Value) -> ToolOutput {
        let records = self.0.session.drain_network().await;
        let mut out = String::new();
        let mut rows = 0;

        for record in &records {
            let Ok(url) = Url::parse(&record.url) else {
                continue;
            };

            if !self.0.guard.in_domain(&url) {
                continue;
            }

            if rows == MAX_NET_ROWS {
                out.push_str("[more requests not shown]\n");

                break;
            }

            rows += 1;
            out.push_str(&describe_request(record, &url));

            if record.mime == BLOCKED_WRITE {
                out.push('\n');

                continue;
            }

            // GraphQL operations carry names and variables, so only the fact of the call is kept
            if is_graphql(&url, record.graphql) {
                out.push_str(" graphql\n");

                continue;
            }

            let shape = record
                .body
                .as_deref()
                .filter(|_| record.mime.to_ascii_lowercase().contains("json"))
                .and_then(|body| serde_json::from_str::<Value>(body).ok())
                .map(|value| json_shape(&value));

            match shape {
                Some(shape) => {
                    let text: String = shape.to_string().chars().take(MAX_SHAPE_CHARS).collect();

                    let _ = write!(out, "\n  shape: {text}");
                }
                None if !record.mime.is_empty() => {
                    let _ = write!(
                        out,
                        " ({})",
                        record.mime.split(';').next().unwrap_or_default()
                    );
                }
                None => {}
            }

            out.push('\n');
        }

        if out.is_empty() {
            out.push_str("No XHR or fetch requests to the site since the last call\n");
        }

        ToolOutput::Text(out)
    }
}

#[cfg(test)]
mod tests {

    #[derive(Debug, Default)]
    struct CountingResolver {
        calls: std::sync::atomic::AtomicUsize,
    }

    #[async_trait::async_trait]
    impl crate::target::HostResolver for CountingResolver {
        async fn resolve(&self, host: &str) -> std::io::Result<Vec<std::net::IpAddr>> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

            Ok(vec![if host.starts_with("internal") {
                "10.1.2.3".parse().unwrap()
            } else {
                "93.184.216.34".parse().unwrap()
            }])
        }
    }

    #[tokio::test]
    async fn guard_refuses_in_domain_hosts_that_resolve_internally_and_resolves_once() {
        let resolver = Arc::new(CountingResolver::default());
        let guard = NavGuard::new(&Url::parse("https://example.com/").unwrap())
            .unwrap()
            .with_resolver(resolver.clone());
        let public = Url::parse("https://www.example.com/a").unwrap();
        let internal = Url::parse("https://internal.example.com/a").unwrap();

        assert!(guard.check(&internal).is_ok());
        assert!(guard.check_host(&public).await.is_ok());
        assert!(guard.check_host(&public).await.is_ok());

        let err = guard.check_host(&internal).await.unwrap_err();

        assert!(err.contains("private or internal"), "{err}");
        assert!(guard.check_host(&internal).await.is_err());
        assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::SeqCst), 2);

        // A local dev target never reaches the resolver
        let local = NavGuard::new(&Url::parse("http://127.0.0.1:3000/").unwrap())
            .unwrap()
            .with_resolver(resolver.clone());

        assert!(
            local
                .check_host(&Url::parse("http://127.0.0.1:3000/x").unwrap())
                .await
                .is_ok()
        );
        assert_eq!(resolver.calls.load(std::sync::atomic::Ordering::SeqCst), 2);
    }
    use std::sync::Arc;
    use std::time::Duration;

    use serde_json::{Value, json};
    use url::Url;
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{
        NavGuard, Tool, ToolOutput, blocked_segment, is_graphql, json_shape, sensitive_field,
        web_tools_paced,
    };
    use crate::agent::Agent;
    use crate::model::mock::ScriptedProvider;
    use crate::stages::study::browser::fake::{FakePage, FakeSession, input, link};
    use crate::stages::study::browser::{ElementInfo, NetRecord};
    use crate::stages::study::web_robots::{RobotsCache, http_client};

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    fn robots_for(start: &Url) -> RobotsCache {
        RobotsCache::new(http_client(&NavGuard::new(start).unwrap()).unwrap())
    }

    #[test]
    fn guard_confines_to_the_registrable_domain() {
        let guard = NavGuard::new(&url("https://app.example.com/start")).unwrap();

        for ok in [
            "https://example.com/a",
            "https://www.example.com/a",
            "http://docs.app.example.com/a?x=1",
        ] {
            assert!(guard.check(&url(ok)).is_ok(), "{ok}");
        }

        for bad in [
            "https://example.org/",
            "https://evil-example.com/",
            "https://example.com.evil.net/",
            "ftp://example.com/",
            "javascript:alert(1)",
            "file:///etc/passwd",
        ] {
            assert!(guard.check(&url(bad)).is_err(), "{bad}");
        }

        let uk = NavGuard::new(&url("https://shop.example.co.uk/")).unwrap();

        assert!(uk.check(&url("https://example.co.uk/x")).is_ok());
        assert!(uk.check(&url("https://other.co.uk/x")).is_err());
        assert!(
            NavGuard::new(&url("http://127.0.0.1:8080/"))
                .unwrap()
                .check(&url("http://localhost:8080/"))
                .is_err()
        );
    }

    #[test]
    fn blocked_paths_match_segments_case_insensitively() {
        for blocked in [
            "https://e.com/login",
            "https://e.com/Login/",
            "https://e.com/app/SignIn",
            "https://e.com/sign-up",
            "https://e.com/users/register",
            "https://e.com/auth/callback",
            "https://e.com/oauth/authorize",
            "https://e.com/oauth2/token",
            "https://e.com/accounts/me",
            "https://e.com/sessions/new",
            "https://e.com/session",
            "https://e.com/connect/authorize",
            "https://e.com/authorization",
            "https://e.com/saml/acs",
            "https://e.com/.well-known/openid-configuration",
            "https://e.com/oidc/cb",
            "https://e.com/mfa",
            "https://e.com/2fa/verify",
            "https://e.com/otp",
            "https://e.com/sso",
            "https://e.com/checkout/step1",
            "https://e.com/settings/billing",
            "https://e.com/payment",
            "https://e.com/my/account",
            "https://e.com/forgot-password",
            "https://e.com/password/new",
            "https://e.com/reset",
            "https://e.com/login.php",
            "https://e.com/%6Cogin",
            "https://e.com/login;jsessionid=1",
            "https://e.com/login%20",
            "https://e.com/login%2f",
            "https://e.com/login%252f",
            "https://e.com/%256Cogin",
            "https://e.com/login~",
            "https://e.com/login+x",
            "https://e.com/#/login",
            "https://e.com/app#!/Sign-In",
            "https://e.com/LOGIN",
            "https://e.com/Sign-In",
            "https://e.com/log-in",
            "https://e.com/logout",
            "https://e.com/api/logout.json",
            "https://e.com/x?login=1",
            "https://e.com/x?next=a&Sign_In=1",
            "https://e.com/a/b/%2e%2e/login",
        ] {
            assert!(blocked_segment(&url(blocked)).is_some(), "{blocked}");
        }

        for fine in [
            "https://e.com/",
            "https://e.com/pricing",
            "https://e.com/docs/authors",
            "https://e.com/authority",
            "https://e.com/sessionize",
            "https://e.com/otpion",
            "https://e.com/author/jo",
            "https://e.com/features/logins-explained-not",
            "https://e.com/blog?next=/login",
        ] {
            let found = blocked_segment(&url(fine));

            // `logins-explained-not` has no exact token, so it passes
            assert!(found.is_none(), "{fine}: {found:?}");
        }
    }

    #[test]
    fn guard_treats_private_suffix_tenants_as_separate_sites() {
        let guard = NavGuard::new(&url("https://a.github.io/")).unwrap();

        assert!(guard.check(&url("https://a.github.io/x")).is_ok());
        assert!(guard.check(&url("https://www.a.github.io/x")).is_ok());
        assert!(guard.check(&url("https://b.github.io/x")).is_err());
        assert!(guard.check(&url("https://github.io/x")).is_err());

        let com = NavGuard::new(&url("https://a.example.com.cn/")).unwrap();

        assert!(com.check(&url("https://example.com.cn/")).is_ok());
        assert!(com.check(&url("https://other.com.cn/")).is_err());

        // IP literals are confined to the exact host
        let ip = NavGuard::new(&url("http://10.1.2.3/")).unwrap();

        assert!(ip.check(&url("http://10.1.2.3/x")).is_ok());
        assert!(ip.check(&url("http://10.1.2.4/x")).is_err());

        // A trailing dot and the case of a host do not make a second site
        assert!(guard.check(&url("https://A.GITHUB.IO./x")).is_ok());

        // Credentials are never opened or accepted
        assert!(NavGuard::new(&url("https://user:pw@a.github.io/")).is_none());
        assert!(guard.check(&url("https://user@a.github.io/x")).is_err());

        let idn = NavGuard::new(&url("https://b\u{fc}cher.example/")).unwrap();

        assert!(idn.check(&url("https://xn--bcher-kva.example/x")).is_ok());
    }

    #[test]
    fn redirect_policy_checks_each_hop() {
        let guard = NavGuard::new(&url("https://example.com/")).unwrap();

        // The policy itself is exercised end to end by the robots and fingerprint tests; this
        // pins the pieces it is built from
        assert!(guard.check(&url("https://example.com/a")).is_ok());
        assert!(guard.check(&url("https://example.com/login")).is_err());
        assert!(guard.check(&url("https://elsewhere.net/a")).is_err());
        let _ = guard.redirect_policy();
    }

    fn field(kind: &str, name: &str, id: &str, label: &str) -> ElementInfo {
        ElementInfo {
            tag: "input".to_owned(),
            input_type: Some(kind.to_owned()),
            name: Some(name.to_owned()),
            id: Some(id.to_owned()),
            label: Some(label.to_owned()),
            ..ElementInfo::default()
        }
    }

    #[test]
    fn secret_fields_are_refused() {
        for (kind, name, id, label) in [
            ("password", "x", "", ""),
            ("text", "user_password", "", ""),
            ("text", "", "cardNumber", ""),
            ("text", "", "", "Card number"),
            ("text", "", "", "CVC"),
            ("text", "cvv", "", ""),
            ("text", "ssn", "", ""),
            ("text", "", "", "Social security number"),
            ("text", "pwd", "passwd", ""),
            ("text", "", "", "Credit card"),
            ("tel", "cc-number", "", ""),
        ] {
            assert!(
                sensitive_field(&field(kind, name, id, label)).is_some(),
                "{kind} {name} {id} {label}"
            );
        }

        for (kind, name, id, label) in [
            ("text", "q", "search", "Search"),
            ("email", "email", "email", "Email"),
            ("text", "passenger", "", "Passenger name"),
            ("text", "discard_reason", "", ""),
        ] {
            assert!(
                sensitive_field(&field(kind, name, id, label)).is_none(),
                "{kind} {name} {id} {label}"
            );
        }
    }

    #[test]
    fn autocomplete_hints_and_login_context_refuse_fields() {
        let hinted = |hint: &str| ElementInfo {
            tag: "input".to_owned(),
            input_type: Some("text".to_owned()),
            autocomplete: Some(hint.to_owned()),
            ..ElementInfo::default()
        };

        for hint in [
            "current-password",
            "new-password",
            "one-time-code",
            "cc-number",
            "cc-exp-month",
            "shipping cc-csc",
        ] {
            assert!(sensitive_field(&hinted(hint)).is_some(), "{hint}");
        }

        // Usernames and emails are fine on their own, and refused next to a password field
        for hint in ["username", "email"] {
            let mut element = hinted(hint);

            assert!(sensitive_field(&element).is_none(), "{hint}");

            element.page_has_password = true;

            assert!(
                sensitive_field(&element).is_some(),
                "{hint} on a login page"
            );

            element.page_has_password = false;
            element.form_has_password = true;

            assert!(
                sensitive_field(&element).is_some(),
                "{hint} in a login form"
            );
        }

        let mut search = field("text", "q", "search", "Search");

        search.page_has_password = true;

        assert!(sensitive_field(&search).is_none());
    }

    #[test]
    fn shapes_collapse_keys_that_are_data() {
        let body = json!({
            "byEmail": { "someone@secret.test": { "n": 1 }, "other@secret.test": { "n": 2 } },
            "byUuid": { "123e4567-e89b-12d3-a456-426614174000": [1] },
            "byNumber": { "10492": "a", "10493": "b" },
            "byHex": { "deadbeefcafe0123": true },
            "byToken": { "Zm9vYmFyYmF6cXV4MTIz": null },
            "plain": { "created_at": 1, "display_name": "x" },
        });
        let shape = json_shape(&body);

        assert_eq!(shape["byEmail"], json!({ "<key>": { "n": "number" } }));
        assert_eq!(shape["byUuid"], json!({ "<key>": ["number"] }));
        assert_eq!(shape["byNumber"], json!({ "<key>": "string" }));
        assert_eq!(shape["byHex"], json!({ "<key>": "boolean" }));
        assert_eq!(shape["byToken"], json!({ "<key>": "null" }));
        assert_eq!(
            shape["plain"],
            json!({ "created_at": "number", "display_name": "string" })
        );

        let text = shape.to_string();

        for hidden in ["secret.test", "123e4567", "10492", "deadbeef", "Zm9v"] {
            assert!(!text.contains(hidden), "{hidden} in {text}");
        }
    }

    #[test]
    fn shapes_carry_types_never_values() {
        let body = json!({
            "id": 7,
            "email": "someone@secret.test",
            "active": true,
            "note": null,
            "items": [{ "name": "alpha-value", "tags": ["x", "y"] }, { "name": "beta-value" }],
            "empty": [],
        });
        let shape = json_shape(&body);

        assert_eq!(
            shape,
            json!({
                "id": "number",
                "email": "string",
                "active": "boolean",
                "note": "null",
                "items": [{ "name": "string", "tags": ["string"] }],
                "empty": [],
            })
        );

        let text = shape.to_string();

        for value in ["someone@secret.test", "alpha-value", "beta-value"] {
            assert!(!text.contains(value));
        }
    }

    #[test]
    fn shapes_stop_at_depth_six_and_cap_keys() {
        let mut deep = json!({ "leaf": 1 });

        for _ in 0..8 {
            deep = json!({ "n": deep });
        }

        let text = json_shape(&deep).to_string();

        assert!(text.contains("\"...\""));
        assert!(!text.contains("leaf"));

        let wide: serde_json::Map<String, Value> =
            (0..51).map(|i| (format!("k{i:03}"), json!(i))).collect();

        // More than fifty keys means the keys are data
        assert_eq!(
            json_shape(&Value::Object(wide)),
            json!({ "<key>": "number" })
        );

        let fifty: serde_json::Map<String, Value> =
            (0..50).map(|i| (format!("k{i:03}"), json!(i))).collect();

        assert_eq!(
            json_shape(&Value::Object(fifty)).as_object().unwrap().len(),
            50
        );
        assert_eq!(json_shape(&json!(3.5)), "number");
    }

    struct Site {
        server: MockServer,
        base: String,
        session: Arc<FakeSession>,
        tools: Vec<Box<dyn Tool>>,
        _dir: tempfile::TempDir,
    }

    impl Site {
        fn url(&self, route: &str) -> String {
            format!("{}{route}", self.base)
        }

        async fn call(&self, name: &str, input: Value) -> ToolOutput {
            let tool = self
                .tools
                .iter()
                .find(|t| t.spec().name == name)
                .expect("tool exists");

            tool.call(input).await
        }
    }

    async fn site(build: impl FnOnce(&str) -> Vec<(String, FakePage)>) -> Site {
        site_paced(Duration::ZERO, build).await
    }

    async fn site_paced(
        interval: Duration,
        build: impl FnOnce(&str) -> Vec<(String, FakePage)>,
    ) -> Site {
        let server = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("User-agent: *\nDisallow: /private\n"),
            )
            .mount(&server)
            .await;

        let base = server.uri();
        let pages = build(&base);
        let session = Arc::new(FakeSession::new(
            pages.iter().map(|(u, p)| (u.as_str(), p.clone())).collect(),
        ));
        let dir = tempfile::tempdir().unwrap();
        let tools = web_tools_paced(
            session.clone(),
            &url(&base),
            robots_for(&url(&base)),
            dir.path().join("raw-spec"),
            interval,
        )
        .unwrap();

        Site {
            server,
            base,
            session,
            tools,
            _dir: dir,
        }
    }

    fn page(text: &str, elements: Vec<ElementInfo>) -> FakePage {
        FakePage {
            title: "Page".to_owned(),
            text: text.to_owned(),
            elements,
            ..FakePage::default()
        }
    }

    fn text(output: ToolOutput) -> String {
        match output {
            ToolOutput::Text(text) => text,
            other => panic!("expected text, got {other:?}"),
        }
    }

    fn error(output: ToolOutput) -> String {
        match output {
            ToolOutput::Error(message) => message,
            other => panic!("expected an error, got {other:?}"),
        }
    }

    #[test]
    fn schemas_are_strict_and_tools_register() {
        let session = Arc::new(FakeSession::default());
        let tools = web_tools_paced(
            session,
            &url("https://example.com/"),
            robots_for(&url("https://example.com/")),
            std::env::temp_dir(),
            Duration::ZERO,
        )
        .unwrap();
        let mut names: Vec<String> = Vec::new();

        for tool in &tools {
            let spec = tool.spec();

            assert_eq!(spec.schema["additionalProperties"], false, "{}", spec.name);
            assert_eq!(spec.schema["type"], "object");
            names.push(spec.name);
        }

        names.sort();

        assert_eq!(
            names,
            [
                "click",
                "navigate",
                "network_log",
                "read_page",
                "screenshot",
                "type_text",
                "write_spec_section"
            ]
        );

        let provider = ScriptedProvider::new(Vec::new());

        Agent::new(
            crate::run::Stage::Study,
            &provider,
            String::new(),
            tools,
            crate::model::Effort::High,
            std::env::temp_dir(),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn navigate_resolves_relative_urls_and_enforces_the_rules() {
        let site = site(|base| {
            vec![
                (format!("{base}/"), page("home", vec![])),
                (format!("{base}/pricing"), page("prices", vec![])),
                (format!("{base}/private/x"), page("hidden", vec![])),
                (format!("{base}/login"), page("login", vec![])),
            ]
        })
        .await;

        // Before any page, relative URLs resolve against the start URL
        assert!(text(site.call("navigate", json!({ "url": "/" })).await).contains("Opened"));
        assert!(
            text(site.call("navigate", json!({ "url": "pricing" })).await)
                .contains(&site.url("/pricing"))
        );

        let off = error(
            site.call("navigate", json!({ "url": "https://example.org/" }))
                .await,
        );

        assert!(off.contains("outside the site"), "{off}");

        let login = error(site.call("navigate", json!({ "url": "/login" })).await);

        assert!(
            login.contains("logged-in study is not supported"),
            "{login}"
        );

        let robots = error(site.call("navigate", json!({ "url": "/private/x" })).await);

        assert!(robots.contains("robots.txt"), "{robots}");
        assert_eq!(site.session.loads().len(), 2);
        let _ = &site.server;
    }

    #[tokio::test]
    async fn navigation_is_rate_limited() {
        let site = site_paced(Duration::from_millis(250), |base| {
            vec![
                (format!("{base}/a"), page("a", vec![])),
                (format!("{base}/b"), page("b", vec![])),
                (format!("{base}/c"), page("c", vec![])),
            ]
        })
        .await;
        let started = std::time::Instant::now();

        for route in ["/a", "/b", "/c"] {
            text(site.call("navigate", json!({ "url": route })).await);
        }

        assert!(
            started.elapsed() >= Duration::from_millis(500),
            "{:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    async fn redirect_off_the_domain_is_undone() {
        let site = site(|base| {
            let mut jump = page("jump", vec![]);

            jump.redirect = Some("https://example.org/landing".to_owned());

            vec![
                (format!("{base}/"), page("home", vec![])),
                (format!("{base}/jump"), jump),
                (
                    "https://example.org/landing".to_owned(),
                    page("elsewhere", vec![]),
                ),
            ]
        })
        .await;

        text(site.call("navigate", json!({ "url": "/" })).await);

        let message = error(site.call("navigate", json!({ "url": "/jump" })).await);

        assert!(message.contains("redirected"), "{message}");
        assert_eq!(
            site.session.current_url_for_test().await,
            Some(site.url("/"))
        );
    }

    #[tokio::test]
    async fn read_page_lists_text_and_refs() {
        let long = "x".repeat(60 * 1024);
        let site = site(|base| {
            vec![(
                format!("{base}/"),
                page(
                    &long,
                    vec![
                        link(0, "Pricing", &format!("{base}/pricing")),
                        input(1, "email", "email", "Email address"),
                        ElementInfo {
                            ref_id: "e2".to_owned(),
                            tag: "button".to_owned(),
                            text: "Save".to_owned(),
                            is_submit: true,
                            ..ElementInfo::default()
                        },
                    ],
                ),
            )]
        })
        .await;

        assert!(error(site.call("read_page", json!({})).await).contains("navigate"));

        site.call("navigate", json!({ "url": "/" })).await;

        let out = text(site.call("read_page", json!({})).await);

        assert!(out.contains("[text cut at 50 KB]"));
        assert!(out.len() < 52 * 1024);
        assert!(out.contains("e0 link \"Pricing\" -> "));
        assert!(out.contains("e1 input type=email name=email label=\"Email address\""));
        assert!(out.contains("e2 button \"Save\" [submits a form]"));
    }

    #[tokio::test]
    async fn click_checks_links_before_and_pages_after() {
        let site = site(|base| {
            let mut home = page(
                "home",
                vec![
                    link(0, "Docs", &format!("{base}/docs")),
                    link(1, "Elsewhere", "https://example.org/"),
                    link(2, "Sign in", &format!("{base}/login")),
                    link(3, "Hidden", &format!("{base}/private/a")),
                    link(4, "Mail", "mailto:a@b.test"),
                    link(5, "Sneaky", &format!("{base}/docs")),
                ],
            );

            home.clicks.insert("e0".to_owned(), format!("{base}/docs"));
            // A page that sends this click somewhere forbidden despite a clean href
            home.clicks
                .insert("e5".to_owned(), format!("{base}/account"));

            vec![
                (format!("{base}/"), home),
                (format!("{base}/docs"), page("docs", vec![])),
                (format!("{base}/account"), page("account", vec![])),
            ]
        })
        .await;

        site.call("navigate", json!({ "url": "/" })).await;

        for refused in ["e1", "e2", "e3"] {
            error(site.call("click", json!({ "ref": refused })).await);
        }

        assert_eq!(site.session.clicked().len(), 0);
        assert!(text(site.call("click", json!({ "ref": "e4" })).await).contains("did not change"));

        let undone = error(site.call("click", json!({ "ref": "e5" })).await);

        assert!(undone.contains("undone"), "{undone}");
        assert_eq!(
            site.session.current_url_for_test().await,
            Some(site.url("/"))
        );

        let ok = text(site.call("click", json!({ "ref": "e0" })).await);

        assert!(ok.contains(&site.url("/docs")), "{ok}");
        assert!(error(site.call("click", json!({ "ref": "e99" })).await).contains("read_page"));
    }

    #[tokio::test]
    async fn submit_in_a_password_form_is_refused() {
        let site = site(|base| {
            let mut email = input(0, "email", "email", "Email");

            email.form_has_password = true;

            let submit = ElementInfo {
                ref_id: "e1".to_owned(),
                tag: "button".to_owned(),
                text: "Go".to_owned(),
                is_submit: true,
                form_has_password: true,
                ..ElementInfo::default()
            };
            let search = ElementInfo {
                ref_id: "e2".to_owned(),
                tag: "button".to_owned(),
                text: "Search".to_owned(),
                is_submit: true,
                ..ElementInfo::default()
            };

            vec![(
                format!("{base}/"),
                page("form", vec![email, submit, search]),
            )]
        })
        .await;

        site.call("navigate", json!({ "url": "/" })).await;

        let refused = error(site.call("click", json!({ "ref": "e1" })).await);

        assert!(refused.contains("password"), "{refused}");
        assert_eq!(site.session.clicked().len(), 0);

        text(site.call("click", json!({ "ref": "e2" })).await);

        assert_eq!(site.session.clicked(), ["e2"]);
    }

    #[tokio::test]
    async fn type_text_refuses_secrets_and_long_text() {
        let site = site(|base| {
            vec![(
                format!("{base}/"),
                page(
                    "form",
                    vec![
                        input(0, "text", "q", "Search"),
                        input(1, "password", "pw", "Password"),
                        input(2, "text", "card_number", "Number"),
                        link(3, "Home", "/"),
                    ],
                ),
            )]
        })
        .await;

        site.call("navigate", json!({ "url": "/" })).await;

        assert!(
            text(
                site.call("type_text", json!({ "ref": "e0", "text": "hello" }))
                    .await
            )
            .contains("5 characters")
        );
        assert_eq!(
            site.session.typed(),
            [("e0".to_owned(), "hello".to_owned())]
        );

        for refused in ["e1", "e2"] {
            error(
                site.call("type_text", json!({ "ref": refused, "text": "x" }))
                    .await,
            );
        }

        assert!(
            error(
                site.call("type_text", json!({ "ref": "e3", "text": "x" }))
                    .await
            )
            .contains("not a text field")
        );
        assert!(
            error(
                site.call("type_text", json!({ "ref": "e0", "text": "x".repeat(501) }))
                    .await
            )
            .contains("500")
        );
        assert_eq!(site.session.typed().len(), 1);
        assert!(
            text(
                site.call("type_text", json!({ "ref": "e0", "text": "x".repeat(500) }))
                    .await
            )
            .contains("500")
        );
    }

    #[tokio::test]
    async fn screenshot_returns_an_image_block() {
        let site = site(|base| vec![(format!("{base}/"), page("x", vec![]))]).await;
        let ToolOutput::Blocks(blocks) = site.call("screenshot", json!({})).await else {
            panic!("expected blocks");
        };

        assert_eq!(blocks[0]["type"], "image");
        assert_eq!(blocks[0]["source"]["type"], "base64");
        assert_eq!(blocks[0]["source"]["media_type"], "image/png");
        assert_eq!(blocks[0]["source"]["data"], "iVBORw==");
    }

    #[tokio::test]
    async fn network_log_drops_query_values_and_body_values() {
        let site = site(|base| vec![(format!("{base}/"), page("x", vec![]))]).await;
        let base = site.base.clone();

        for record in [
            NetRecord {
                method: "GET".to_owned(),
                url: format!("{base}/api/items?limit=10&token=sekrit&limit=20"),
                status: 200,
                mime: "application/json".to_owned(),
                body: Some(
                    r#"{"items":[{"id":1,"title":"private title"}],"next":null}"#.to_owned(),
                ),
                graphql: false,
            },
            NetRecord {
                method: "POST".to_owned(),
                url: "https://tracker.example.net/collect?id=1".to_owned(),
                status: 204,
                mime: String::new(),
                body: None,
                graphql: false,
            },
            NetRecord {
                method: "GET".to_owned(),
                url: format!("{base}/api/ping"),
                status: 200,
                mime: "text/plain; charset=utf-8".to_owned(),
                body: None,
                graphql: false,
            },
        ] {
            site.session.queue_net(record);
        }

        let out = text(site.call("network_log", json!({})).await);

        assert!(out.contains("GET /api/items?limit&token -> 200"), "{out}");
        assert!(
            out.contains(r#"shape: {"items":[{"id":"number","title":"string"}],"next":"null"}"#),
            "{out}"
        );
        assert!(out.contains("GET /api/ping -> 200 (text/plain)"), "{out}");

        for hidden in ["sekrit", "private title", "tracker", "=10"] {
            assert!(!out.contains(hidden), "{hidden} in {out}");
        }

        assert!(text(site.call("network_log", json!({})).await).contains("No XHR"));
    }

    fn record(method: &str, url: String, status: u16, mime: &str, body: Option<&str>) -> NetRecord {
        NetRecord {
            method: method.to_owned(),
            url,
            status,
            mime: mime.to_owned(),
            body: body.map(str::to_owned),
            graphql: false,
        }
    }

    #[tokio::test]
    async fn network_log_hides_identifiers_in_paths_and_keys() {
        let site = site(|base| vec![(format!("{base}/"), page("x", vec![]))]).await;
        let base = site.base.clone();

        for item in [
            record(
                "GET",
                format!("{base}/api/users/10492/orders"),
                200,
                "",
                None,
            ),
            record(
                "GET",
                format!("{base}/api/u/123e4567-e89b-12d3-a456-426614174000"),
                200,
                "",
                None,
            ),
            record(
                "GET",
                format!("{base}/api/files/deadbeefcafe"),
                200,
                "",
                None,
            ),
            record(
                "GET",
                format!("{base}/api/t/Zm9vYmFyYmF6cXV4MTIzNDU2"),
                200,
                "",
                None,
            ),
            record(
                "GET",
                format!("{base}/api/by/someone%40secret.test/x"),
                200,
                "",
                None,
            ),
            record(
                "GET",
                format!("{base}/api/by/someone@secret.test"),
                200,
                "",
                None,
            ),
            record(
                "GET",
                format!("{base}/api/items?Zm9vYmFyYmF6cXV4MTIzNDU2=1&limit=5"),
                200,
                "",
                None,
            ),
        ] {
            site.session.queue_net(item);
        }

        let out = text(site.call("network_log", json!({})).await);

        assert!(out.contains("GET /api/users/{id}/orders -> 200"), "{out}");
        assert_eq!(out.matches("/api/u/{id}").count(), 1, "{out}");
        assert!(out.contains("/api/files/{id} "), "{out}");
        assert!(out.contains("/api/t/{id} "), "{out}");
        assert!(out.contains("/api/by/{id}/x"), "{out}");
        assert!(out.contains("/api/by/{id} "), "{out}");
        assert!(out.contains("/api/items?{id}&limit "), "{out}");

        for hidden in ["10492", "123e4567", "deadbeef", "Zm9v", "secret.test"] {
            assert!(!out.contains(hidden), "{hidden} in {out}");
        }
    }

    #[tokio::test]
    async fn network_log_shows_failed_requests_and_hides_graphql_details() {
        let site = site(|base| vec![(format!("{base}/"), page("x", vec![]))]).await;
        let base = site.base.clone();

        site.session
            .queue_net(record("GET", format!("{base}/api/slow"), 0, "", None));
        site.session.queue_net(record(
            "POST",
            format!("{base}/graphql"),
            200,
            "application/json",
            Some(r#"{"data":{"viewerSecretField":{"id":1}}}"#),
        ));
        // A body that is not JSON by its type is never parsed, even when it looks like JSON
        site.session.queue_net(record(
            "GET",
            format!("{base}/api/text"),
            200,
            "text/plain",
            Some(r#"{"leak":"yes"}"#),
        ));

        let out = text(site.call("network_log", json!({})).await);

        assert!(out.contains("GET /api/slow -> failed"), "{out}");
        assert!(out.contains("POST /graphql -> 200 graphql"), "{out}");
        assert!(!out.contains("viewerSecretField"), "{out}");
        assert!(!out.contains("leak"), "{out}");
    }

    #[test]
    fn gql_and_graphql_paths_are_opaque() {
        for (path, body) in [
            ("https://e.com/graphql", false),
            ("https://e.com/v1/GraphQL/batch", false),
            ("https://e.com/gql", false),
            ("https://e.com/api/gql/", false),
            ("https://e.com/api/x", true),
        ] {
            assert!(is_graphql(&url(path), body), "{path}");
        }

        assert!(!is_graphql(&url("https://e.com/api/gqlx"), false));
        assert!(!is_graphql(&url("https://e.com/api/x"), false));
    }

    #[tokio::test]
    async fn script_links_are_refused_on_a_page_with_a_password_field() {
        let site = site(|base| {
            let link = |index: usize, href: &str, password: bool| ElementInfo {
                ref_id: format!("e{index}"),
                tag: "a".to_owned(),
                href: Some(href.to_owned()),
                page_has_password: password,
                ..ElementInfo::default()
            };

            vec![(
                format!("{base}/"),
                page(
                    "form",
                    vec![
                        link(0, "javascript:void(0)", true),
                        link(1, "javascript:void(0)", false),
                    ],
                ),
            )]
        })
        .await;

        site.call("navigate", json!({ "url": "/" })).await;

        let refused = site.call("click", json!({ "ref": "e0" })).await;

        assert!(
            matches!(refused, ToolOutput::Error(ref m) if m.contains("password")),
            "{refused:?}"
        );
        assert!(!matches!(
            site.call("click", json!({ "ref": "e1" })).await,
            ToolOutput::Error(ref m) if m.contains("password")
        ));
    }

    #[tokio::test]
    async fn submit_like_controls_are_refused_on_a_page_with_a_password_field() {
        let site = site(|base| {
            let control = |index: usize, tag: &str, text: &str| ElementInfo {
                ref_id: format!("e{index}"),
                tag: tag.to_owned(),
                text: text.to_owned(),
                submit_like: true,
                page_has_password: true,
                ..ElementInfo::default()
            };
            let mut to_login = control(2, "button", "Go on");

            to_login.page_has_password = false;
            to_login.form_action = Some(format!("{base}/sign-in"));

            let mut fine = control(3, "button", "Search");

            fine.page_has_password = false;
            fine.form_action = Some(format!("{base}/search"));

            vec![(
                format!("{base}/"),
                page(
                    "form",
                    vec![
                        control(0, "button", "Continue"),
                        control(1, "div", "Also continue"),
                        to_login,
                        fine,
                    ],
                ),
            )]
        })
        .await;

        site.call("navigate", json!({ "url": "/" })).await;

        for refused in ["e0", "e1"] {
            let message = error(site.call("click", json!({ "ref": refused })).await);

            assert!(message.contains("password"), "{message}");
        }

        let action = error(site.call("click", json!({ "ref": "e2" })).await);

        assert!(action.contains("not allowed"), "{action}");
        assert_eq!(site.session.clicked().len(), 0);

        text(site.call("click", json!({ "ref": "e3" })).await);

        assert_eq!(site.session.clicked(), ["e3"]);
    }

    #[tokio::test]
    async fn a_blocked_click_returns_to_the_last_good_page() {
        let site = site(|base| {
            let mut home = page("home", vec![link(0, "Docs", &format!("{base}/docs"))]);

            home.clicks.insert("e0".to_owned(), format!("{base}/docs"));

            let mut docs = page(
                "docs",
                vec![
                    link(0, "Next", "next"),
                    link(1, "Jump", &format!("{base}/docs")),
                ],
            );

            docs.clicks
                .insert("e1".to_owned(), "chrome-error://chromewebdata/".to_owned());

            vec![
                (format!("{base}/"), home),
                (format!("{base}/docs"), docs),
                (format!("{base}/next"), page("next", vec![])),
                (
                    "chrome-error://chromewebdata/".to_owned(),
                    page("err", vec![]),
                ),
            ]
        })
        .await;

        site.call("navigate", json!({ "url": "/" })).await;
        text(site.call("click", json!({ "ref": "e0" })).await);

        // The click lands on an error page, which is not a web page, so the docs page returns
        let message = error(site.call("click", json!({ "ref": "e1" })).await);

        assert!(message.contains("undone"), "{message}");
        assert_eq!(
            site.session.current_url_for_test().await,
            Some(site.url("/docs"))
        );

        // Relative URLs resolve against the last good page, not the error page
        assert!(
            text(site.call("navigate", json!({ "url": "next" })).await)
                .contains(&site.url("/next"))
        );
    }
}
