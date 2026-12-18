//! The browser behind the web study tools
//!
//! [`BrowserSession`] is the small set of operations the tools need. The production
//! implementation drives headless Chromium through the `DevTools` protocol; tests use an in-memory
//! fake. The session never injects cookies, storage, or auth headers

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::Engine as _;
use chromiumoxide::Page;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::fetch::{
    ContinueRequestParams, EnableParams as FetchEnable, EventRequestPaused, FailRequestParams,
    RequestPattern,
};
use chromiumoxide::cdp::browser_protocol::network::{
    EnableParams as NetworkEnable, ErrorReason, EventLoadingFailed, EventLoadingFinished,
    EventRequestWillBeSent, EventResponseReceived, GetResponseBodyParams, RequestId, ResourceType,
};
use chromiumoxide::cdp::browser_protocol::page::{
    CaptureScreenshotFormat, DialogType, EventJavascriptDialogOpening, HandleJavaScriptDialogParams,
};
use chromiumoxide::cdp::browser_protocol::target::{CloseTargetParams, EventTargetCreated};
use chromiumoxide::handler::viewport::Viewport;
use chromiumoxide::listeners::EventStream;
use chromiumoxide::page::ScreenshotParams;
use futures_util::StreamExt as _;
use serde::Deserialize;
use tokio::sync::{Mutex, Semaphore};
use tokio::task::JoinHandle;
use url::Url;

use super::web_robots::RobotsCache;
use super::web_tools::NavGuard;
use crate::util::{sha256_hex, write_bytes_atomic};
use crate::{Error, Result};

const MISSING_BROWSER: &str =
    "Chromium or Google Chrome is required for web targets; install it or set CHROME to its path";

/// `NetRecord::mime` of a request the browser refused because its method could write
pub const BLOCKED_WRITE: &str = "blocked: write";

/// Whether a request method only reads, the only kind either stage lets the browser send
fn is_read_method(method: &str) -> bool {
    ["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|read| method.eq_ignore_ascii_case(read))
}

/// Viewport of every screenshot
const VIEWPORT: (u32, u32) = (1280, 800);

/// Largest image saved for the Audit stage
const MAX_ASSET_BYTES: usize = 2 * 1024 * 1024;

/// Largest JSON body read to work out its shape
const MAX_JSON_BYTES: usize = 1024 * 1024;

const LOAD_TIMEOUT: Duration = Duration::from_secs(30);

/// Longest any single browser operation may take
const CALL_TIMEOUT: Duration = Duration::from_secs(20);

/// Longest the browser gets to exit by itself before it is killed
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Most response bodies read at once
const MAX_BODY_READS: usize = 8;

/// Longest the robots check for one document request may take
const ROBOTS_TIMEOUT: Duration = Duration::from_secs(15);

const SLOW: &str = "the browser took too long to respond";

/// Script run on every `read_page`: indexes the visible interactive elements
const SNAPSHOT_JS: &str = r"(() => {
  const label = (e) => {
    const aria = e.getAttribute('aria-label');
    if (aria) return aria.trim();
    if (e.labels && e.labels.length) return e.labels[0].innerText.trim();
    const wrap = e.closest('label');
    if (wrap) return wrap.innerText.trim();
    return (e.getAttribute('placeholder') || e.getAttribute('title') || '').trim();
  };
  const visible = (e) => {
    const r = e.getBoundingClientRect();
    const s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
  };
  // Walks open shadow roots and same-origin frames as well as the page itself
  const findPassword = (root, depth) => {
    if (depth > 6) return false;
    for (const e of root.querySelectorAll('input[type=password]')) if (visible(e)) return true;
    for (const e of root.querySelectorAll('*')) {
      if (e.shadowRoot && findPassword(e.shadowRoot, depth + 1)) return true;
      if (e.tagName === 'IFRAME' || e.tagName === 'FRAME') {
        try {
          const inner = e.contentDocument;
          if (inner && visible(e) && findPassword(inner, depth + 1)) return true;
        } catch (_) {}
      }
    }
    return false;
  };
  let passwordAt = -1000;
  let passwordSeen = false;
  const pageHasPassword = () => {
    const now = performance.now();
    if (now - passwordAt > 50) { passwordSeen = findPassword(document, 0); passwordAt = performance.now(); }
    return passwordSeen;
  };
  // A link that goes nowhere can still submit a login through its click handler
  const scriptLink = (e) => {
    if (e.tagName.toLowerCase() !== 'a') return false;
    const raw = (e.getAttribute('href') || '').trim().toLowerCase();
    return raw === '' || raw === '#' || raw.startsWith('javascript:');
  };
  const action = (e, form) => {
    const raw = e.hasAttribute('formaction') ? e.getAttribute('formaction')
      : (form && form.hasAttribute('action') ? form.getAttribute('action') : null);
    if (raw === null) return null;
    try { return new URL(raw, document.baseURI).href; } catch (_) { return null; }
  };
  const info = (e, i) => {
    const form = e.form || e.closest('form');
    const tag = e.tagName.toLowerCase();
    const type = (e.getAttribute('type') || '').toLowerCase();
    const submit = !!form && ((tag === 'button' && (type === '' || type === 'submit')) ||
      (tag === 'input' && (type === 'submit' || type === 'image')));
    const submitLike = tag === 'button' || e.getAttribute('role') === 'button' || !!form ||
      scriptLink(e) ||
      (tag === 'input' && ['submit', 'image', 'button'].includes(type));
    return {
      ref: 'e' + i, tag, type: type || null,
      text: (e.innerText || e.value || '').trim().slice(0, 120),
      href: tag === 'a' ? e.href : null,
      name: e.getAttribute('name'), id: e.id || null, label: label(e),
      autocomplete: e.getAttribute('autocomplete'),
      formHasPassword: !!form && !!form.querySelector('input[type=password]'),
      pageHasPassword: pageHasPassword(),
      isSubmit: submit, submitLike,
      formAction: submitLike ? action(e, form) : null,
    };
  };
  const query = 'a[href], button, input:not([type=hidden]), select, textarea, [role=button]';
  window.__coInfo = info;
  window.__co = Array.from(document.querySelectorAll(query)).filter(visible);
  return JSON.stringify({
    url: location.href, title: document.title,
    text: document.body ? document.body.innerText : '',
    elements: window.__co.map(info),
  });
})()";

/// Script run before every document: new windows and tabs are never opened
///
/// `window.open` becomes a no-op, and the `target` of links and forms is dropped at the moment
/// of the click or submit, so everything stays in the one guarded page
const INIT_JS: &str = r"(() => {
  window.open = () => null;
  const strip = (event) => {
    const el = event.target && event.target.closest ? event.target.closest('a[target], area[target], form[target], [formtarget]') : null;
    if (el) { el.removeAttribute('target'); el.removeAttribute('formtarget'); }
    const form = event.target && event.target.form;
    if (form) form.removeAttribute('target');
  };
  document.addEventListener('click', strip, true);
  document.addEventListener('submit', strip, true);
})()";

/// An interactive element on the current page
// Flags mirror what the page script reports, so they stay plain bools
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct ElementInfo {
    /// Stable handle like `e12`, valid until the next navigation
    #[serde(rename = "ref")]
    pub ref_id: String,
    /// Lowercase tag name
    pub tag: String,
    /// The `type` attribute, lowercase
    #[serde(rename = "type")]
    pub input_type: Option<String>,
    /// Visible text or current value, clipped
    pub text: String,
    /// Absolute link target for anchors
    pub href: Option<String>,
    /// The `name` attribute
    pub name: Option<String>,
    /// The `id` attribute
    pub id: Option<String>,
    /// Accessible label
    pub label: Option<String>,
    /// The `autocomplete` attribute
    pub autocomplete: Option<String>,
    /// Whether the enclosing form has a password field
    pub form_has_password: bool,
    /// Whether the page shows a password field anywhere
    pub page_has_password: bool,
    /// Whether the element submits a form
    pub is_submit: bool,
    /// Whether the element could submit something: any button, `role=button`, submit-like input,
    /// or element inside a form
    pub submit_like: bool,
    /// Absolute address a submit-like element posts to, from `formaction` or the form
    pub form_action: Option<String>,
}

/// The current page as the agent reads it
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(default)]
pub struct PageSnapshot {
    /// Current URL
    pub url: String,
    /// Page title
    pub title: String,
    /// Visible text
    pub text: String,
    /// Visible interactive elements
    pub elements: Vec<ElementInfo>,
}

/// One finished XHR or fetch request to the target's domain
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetRecord {
    /// HTTP method
    pub method: String,
    /// Full request URL
    pub url: String,
    /// HTTP status
    pub status: u16,
    /// Response MIME type
    pub mime: String,
    /// Response body, kept only for JSON of a readable size
    pub body: Option<String>,
    /// The request body looked like a GraphQL operation
    pub graphql: bool,
}

/// What a navigation ended on
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Loaded {
    /// URL after redirects
    pub url: String,
    /// Page title
    pub title: String,
}

/// The browser operations the study tools use
///
/// Errors are short messages safe to show the agent
#[async_trait::async_trait]
pub trait BrowserSession: Send + Sync {
    /// Load `url` in the single page and wait for it to settle
    async fn goto(&self, url: &str) -> std::result::Result<Loaded, String>;

    /// Current URL, or `None` before the first navigation
    async fn current_url(&self) -> Option<String>;

    /// Read the page and index its interactive elements
    async fn snapshot(&self) -> std::result::Result<PageSnapshot, String>;

    /// Look up one element by ref
    async fn element(&self, element_ref: &str) -> std::result::Result<ElementInfo, String>;

    /// Click an element and return the URL the page is on afterwards
    async fn click(&self, element_ref: &str) -> std::result::Result<String, String>;

    /// Replace the value of a field
    async fn type_text(&self, element_ref: &str, text: &str) -> std::result::Result<(), String>;

    /// PNG of the viewport
    async fn screenshot(&self) -> std::result::Result<Vec<u8>, String>;

    /// XHR and fetch requests to the target's domain finished since the last call
    async fn drain_network(&self) -> Vec<NetRecord>;

    /// Go back one history entry
    async fn back(&self) -> std::result::Result<(), String>;

    /// Close the browser and delete its profile; safe to call twice
    async fn close(&self);
}

/// Parse `e12` into its index
pub(crate) fn parse_ref(element_ref: &str) -> std::result::Result<usize, String> {
    element_ref
        .strip_prefix('e')
        .filter(|digits| !digits.is_empty() && digits.len() <= 6)
        .and_then(|digits| digits.parse().ok())
        .ok_or_else(|| format!("`{element_ref}` is not an element ref like e12"))
}

/// File extension for an image MIME type that is kept for the Audit stage
#[must_use]
pub fn image_extension(mime: &str) -> Option<&'static str> {
    match mime.split(';').next()?.trim().to_ascii_lowercase().as_str() {
        "image/png" => Some("png"),
        "image/jpeg" | "image/jpg" => Some("jpg"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "image/svg+xml" => Some("svg"),
        "image/x-icon" | "image/vnd.microsoft.icon" => Some("ico"),
        _ => None,
    }
}

/// Save an image under its content hash; returns the path, or `None` when it is skipped
///
/// # Errors
///
/// Returns an I/O error when the file cannot be written
pub fn save_asset(dir: &Path, mime: &str, bytes: &[u8]) -> Result<Option<PathBuf>> {
    let Some(ext) = image_extension(mime) else {
        return Ok(None);
    };

    if bytes.is_empty() || bytes.len() > MAX_ASSET_BYTES {
        return Ok(None);
    }

    std::fs::create_dir_all(dir)?;

    let path = dir.join(format!("{}.{ext}", sha256_hex(bytes)));

    if !path.exists() {
        write_bytes_atomic(&path, bytes)?;
    }

    Ok(Some(path))
}

/// Whether a request body looks like a GraphQL operation: a POST of JSON with a top-level
/// `query` string that starts with `query`, `mutation`, `subscription`, or `{`
///
/// A POST body the browser did not hand over (too large) counts as GraphQL too, so nothing
/// about it is described
fn request_is_graphql(request: &chromiumoxide::cdp::browser_protocol::network::Request) -> bool {
    if !request.method.eq_ignore_ascii_case("POST") {
        return false;
    }

    let Some(entries) = request.post_data_entries.as_ref().filter(|e| !e.is_empty()) else {
        return request.has_post_data == Some(true);
    };
    let mut bytes = Vec::new();

    for entry in entries {
        let Some(chunk) = &entry.bytes else {
            return true;
        };
        let Ok(decoded) =
            base64::engine::general_purpose::STANDARD.decode(AsRef::<str>::as_ref(chunk))
        else {
            return false;
        };

        bytes.extend_from_slice(&decoded);
    }

    graphql_body(&bytes)
}

fn graphql_body(bytes: &[u8]) -> bool {
    let operation = |value: &serde_json::Value| {
        value
            .get("query")
            .and_then(serde_json::Value::as_str)
            .is_some_and(|query| {
                let query = query.trim_start();

                ["query", "mutation", "subscription", "{"]
                    .iter()
                    .any(|start| query.starts_with(start))
            })
    };

    match serde_json::from_slice::<serde_json::Value>(bytes) {
        Ok(serde_json::Value::Array(items)) => items.iter().any(operation),
        Ok(value) => operation(&value),
        Err(_) => false,
    }
}

/// The browser binary named by the `CHROME` variable, if one is set
fn chrome_override(value: Option<std::ffi::OsString>) -> Result<Option<PathBuf>> {
    let Some(value) = value.filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    let path = PathBuf::from(value);

    if path.is_file() {
        Ok(Some(path))
    } else {
        Err(Error::Config(MISSING_BROWSER.to_owned()))
    }
}

/// The CDP streams that feed the network log
struct NetEvents {
    sent: EventStream<EventRequestWillBeSent>,
    received: EventStream<EventResponseReceived>,
    finished: EventStream<EventLoadingFinished>,
    failed: EventStream<EventLoadingFailed>,
}

/// Network state shared with the event tasks
#[derive(Default)]
struct NetState {
    pending: std::collections::HashMap<RequestId, Pending>,
    finished: Vec<NetRecord>,
}

struct Pending {
    method: String,
    url: String,
    kind: Option<ResourceType>,
    status: u16,
    mime: String,
    graphql: bool,
}

/// Whether a paused request may go out: only reads, and a document must also pass the guard (its
/// rules and its host) and robots.txt. A refused write is recorded in `net` as a method and path
/// shape, never a body, so Study learns the control writes
async fn judge_request(
    event: &EventRequestPaused,
    guard: &NavGuard,
    robots: &RobotsCache,
    net: &StdMutex<NetState>,
) -> bool {
    if !is_read_method(&event.request.method) {
        if let Ok(mut state) = net.lock() {
            state.finished.push(NetRecord {
                method: event.request.method.to_ascii_uppercase(),
                url: event.request.url.clone(),
                status: 0,
                mime: BLOCKED_WRITE.to_owned(),
                body: None,
                graphql: request_is_graphql(&event.request),
            });
        }

        return false;
    }

    if event.resource_type != ResourceType::Document {
        return true;
    }

    match Url::parse(&event.request.url) {
        Ok(url) if guard.check(&url).is_ok() && guard.check_host(&url).await.is_ok() => {
            tokio::time::timeout(ROBOTS_TIMEOUT, robots.allows(&url))
                .await
                .unwrap_or(false)
        }
        _ => false,
    }
}

/// Headless Chromium confined by a [`NavGuard`]
pub struct ChromiumSession {
    page: Page,
    browser: Mutex<Option<Browser>>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    net: Arc<StdMutex<NetState>>,
    /// Paused-request answers the browser rejected, which would mean a request was answered twice
    #[cfg_attr(not(test), allow(dead_code))]
    gate_errors: Arc<AtomicUsize>,
    // Last, so the browser process is gone before the profile directory is removed
    profile: StdMutex<Option<tempfile::TempDir>>,
}

/// Run `fut` with the per-call timeout
async fn bounded<T>(fut: impl std::future::Future<Output = T>) -> std::result::Result<T, String> {
    tokio::time::timeout(CALL_TIMEOUT, fut)
        .await
        .map_err(|_| SLOW.to_owned())
}

impl ChromiumSession {
    /// Launch headless Chromium with a fresh profile and start recording network activity
    ///
    /// Document navigations (including redirects and frames) outside the guard's rules, or that
    /// robots.txt forbids, are blocked in the browser itself, as are new windows and tabs.
    /// Cross-origin frames are documents too, so a frame onto another site is blocked. JavaScript
    /// dialogs are dismissed. Images are saved into `assets_dir`
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when no Chromium or Chrome binary is found or it cannot start
    pub async fn launch(
        guard: Arc<NavGuard>,
        robots: RobotsCache,
        assets_dir: PathBuf,
    ) -> Result<Self> {
        let profile = tempfile::tempdir()?;
        let mut config = BrowserConfig::builder()
            .user_data_dir(profile.path())
            .window_size(VIEWPORT.0, VIEWPORT.1)
            .viewport(Viewport {
                width: VIEWPORT.0,
                height: VIEWPORT.1,
                device_scale_factor: Some(1.0),
                emulating_mobile: false,
                is_landscape: true,
                has_touch: false,
            })
            .enable_request_intercept()
            .args([
                "--incognito",
                "--block-new-web-contents",
                "--disable-sync",
                "--disable-extensions",
                "--disable-background-networking",
                "--no-first-run",
                "--password-store=basic",
                "--use-mock-keychain",
            ]);

        if let Some(path) = chrome_override(std::env::var_os("CHROME"))? {
            config = config.chrome_executable(path);
        }

        let config = config
            .build()
            .map_err(|_| Error::Config(MISSING_BROWSER.to_owned()))?;
        let (browser, mut handler) = Browser::launch(config).await.map_err(|err| {
            if matches!(&err, chromiumoxide::error::CdpError::Io(io) if io.kind() == std::io::ErrorKind::NotFound)
            {
                Error::Config(MISSING_BROWSER.to_owned())
            } else {
                Error::Config(format!("the browser could not start: {err}"))
            }
        })?;
        let mut tasks = vec![tokio::spawn(async move {
            while let Some(event) = handler.next().await {
                if event.is_err() {
                    break;
                }
            }
        })];

        let setup = Self::setup(&browser, guard, robots, assets_dir, &mut tasks).await;

        match setup {
            Ok((page, net, gate_errors)) => Ok(Self {
                page,
                browser: Mutex::new(Some(browser)),
                tasks: StdMutex::new(tasks),
                net,
                gate_errors,
                profile: StdMutex::new(Some(profile)),
            }),
            Err(err) => {
                let mut browser = browser;

                let _ = tokio::time::timeout(CLOSE_TIMEOUT, browser.close()).await;
                let _ = browser.kill().await;

                for task in &tasks {
                    task.abort();
                }

                Err(err)
            }
        }
    }

    /// Pause every request, whatever its type, so each is judged before it is sent: documents
    /// by the guard and robots.txt, everything by its method
    async fn judge_all_requests(
        page: &Page,
    ) -> std::result::Result<(), chromiumoxide::error::CdpError> {
        page.execute(
            FetchEnable::builder()
                .pattern(RequestPattern::builder().url_pattern("*").build())
                .build(),
        )
        .await
        .map(|_| ())
    }

    async fn setup(
        browser: &Browser,
        guard: Arc<NavGuard>,
        robots: RobotsCache,
        assets_dir: PathBuf,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> Result<(Page, Arc<StdMutex<NetState>>, Arc<AtomicUsize>)> {
        let cdp = |err: chromiumoxide::error::CdpError| {
            Error::Config(format!("the browser could not start: {err}"))
        };
        let page = browser.new_page("about:blank").await.map_err(cdp)?;

        page.execute(NetworkEnable::default()).await.map_err(cdp)?;
        page.evaluate_on_new_document(INIT_JS).await.map_err(cdp)?;

        Self::judge_all_requests(&page).await.map_err(cdp)?;

        let mut paused = page
            .event_listener::<EventRequestPaused>()
            .await
            .map_err(cdp)?;
        let sent = page
            .event_listener::<EventRequestWillBeSent>()
            .await
            .map_err(cdp)?;
        let received = page
            .event_listener::<EventResponseReceived>()
            .await
            .map_err(cdp)?;
        let finished = page
            .event_listener::<EventLoadingFinished>()
            .await
            .map_err(cdp)?;
        let failed = page
            .event_listener::<EventLoadingFailed>()
            .await
            .map_err(cdp)?;
        let dialogs = page
            .event_listener::<EventJavascriptDialogOpening>()
            .await
            .map_err(cdp)?;
        let created = browser
            .event_listener::<EventTargetCreated>()
            .await
            .map_err(cdp)?;

        // Every paused request is answered exactly once, each in its own task so one slow robots
        // check never holds up the rest. Every document request (each redirect hop and each
        // frame) passes the guard and robots.txt, and any request that could write is refused
        let net = Arc::new(StdMutex::new(NetState::default()));
        let gate_net = Arc::clone(&net);
        let gate = page.clone();
        let gate_guard = Arc::clone(&guard);
        let gate_errors = Arc::new(AtomicUsize::new(0));
        let errors = Arc::clone(&gate_errors);

        tasks.push(tokio::spawn(async move {
            while let Some(event) = paused.next().await {
                let gate = gate.clone();
                let guard = Arc::clone(&gate_guard);
                let robots = robots.clone();
                let errors = Arc::clone(&errors);
                let net = Arc::clone(&gate_net);

                tokio::spawn(async move {
                    let allowed = judge_request(&event, &guard, &robots, &net).await;

                    let answered = if allowed {
                        gate.execute(ContinueRequestParams::new(event.request_id.clone()))
                            .await
                            .map(|_| ())
                    } else {
                        gate.execute(FailRequestParams::new(
                            event.request_id.clone(),
                            ErrorReason::BlockedByClient,
                        ))
                        .await
                        .map(|_| ())
                    };

                    if answered.is_err() {
                        // Never leave a request paused, so fall back to refusing it once
                        let retried = gate
                            .execute(FailRequestParams::new(
                                event.request_id.clone(),
                                ErrorReason::BlockedByClient,
                            ))
                            .await;

                        if retried.is_err() {
                            errors.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        }));

        Self::watch_windows(&page, dialogs, created, tasks);

        Self::record_network(
            &page,
            guard,
            assets_dir,
            NetEvents {
                sent,
                received,
                finished,
                failed,
            },
            &net,
            tasks,
        );

        Ok((page, net, gate_errors))
    }

    /// Record XHR and fetch requests (and save images) as they finish
    fn record_network(
        page: &Page,
        guard: Arc<NavGuard>,
        assets_dir: PathBuf,
        events: NetEvents,
        net: &Arc<StdMutex<NetState>>,
        tasks: &mut Vec<JoinHandle<()>>,
    ) {
        let NetEvents {
            mut sent,
            mut received,
            mut finished,
            mut failed,
        } = events;
        let state = Arc::clone(net);
        let reader = page.clone();
        let permits = Arc::new(Semaphore::new(MAX_BODY_READS));

        tasks.push(tokio::spawn(async move {
            loop {
                // Biased so a request is always recorded and answered before it finishes
                tokio::select! {
                    biased;
                    Some(event) = sent.next() => {
                        if let Ok(mut state) = state.lock() {
                            state.pending.insert(event.request_id.clone(), Pending {
                                method: event.request.method.clone(),
                                url: event.request.url.clone(),
                                kind: event.r#type.clone(),
                                status: 0,
                                mime: String::new(),
                                graphql: request_is_graphql(&event.request),
                            });
                        }
                    }
                    Some(event) = received.next() => {
                        if let Ok(mut state) = state.lock()
                            && let Some(pending) = state.pending.get_mut(&event.request_id)
                        {
                            pending.status = u16::try_from(event.response.status).unwrap_or(0);
                            pending.mime.clone_from(&event.response.mime_type);
                        }
                    }
                    Some(event) = finished.next() => {
                        let pending = state.lock().ok().and_then(|mut s| s.pending.remove(&event.request_id));

                        if let Some(pending) = pending {
                            // Reading a body can be slow, so it runs beside the event loop with a cap on how many run at once
                            let reader = reader.clone();
                            let state = Arc::clone(&state);
                            let guard = Arc::clone(&guard);
                            let assets_dir = assets_dir.clone();
                            let permits = Arc::clone(&permits);
                            let request_id = event.request_id.clone();

                            tokio::spawn(async move {
                                let Ok(_permit) = permits.acquire_owned().await else {
                                    return;
                                };

                                Self::on_finished(&reader, &state, &guard, &assets_dir, &request_id, pending).await;
                            });
                        }
                    }
                    Some(event) = failed.next() => {
                        let pending = state.lock().ok().and_then(|mut s| s.pending.remove(&event.request_id));

                        if let Some(pending) = pending
                            && Self::is_api(&guard, &pending)
                        {
                            // Status 0 renders as failed
                            Self::push(&state, Pending { status: 0, ..pending }, None);
                        }
                    }
                    else => break,
                }
            }
        }));
    }

    /// Answer JavaScript dialogs and close any page other than the main one
    fn watch_windows(
        page: &Page,
        mut dialogs: EventStream<EventJavascriptDialogOpening>,
        mut created: EventStream<EventTargetCreated>,
        tasks: &mut Vec<JoinHandle<()>>,
    ) {
        // A dialog blocks the page until it is answered; refuse confirms and prompts, and let
        // a page that asks before unloading go
        let dialog_page = page.clone();

        tasks.push(tokio::spawn(async move {
            while let Some(event) = dialogs.next().await {
                let leave = event.r#type == DialogType::Beforeunload;

                let _ = dialog_page
                    .execute(HandleJavaScriptDialogParams::new(leave))
                    .await;
            }
        }));

        // Any other page that appears is closed at once. Pop-ups are also refused by the browser
        // and by the page script, so this is the last line
        let closer = page.clone();
        let main_target = page.target_id().clone();

        tasks.push(tokio::spawn(async move {
            while let Some(event) = created.next().await {
                let info = &event.target_info;

                if info.r#type == "page" && info.target_id != main_target {
                    let _ = closer
                        .execute(CloseTargetParams::new(info.target_id.clone()))
                        .await;
                }
            }
        }));
    }

    /// How many paused requests the browser refused an answer for
    #[cfg(test)]
    pub(crate) fn gate_errors(&self) -> usize {
        self.gate_errors.load(Ordering::Relaxed)
    }

    /// The browser process id
    #[cfg(test)]
    pub(crate) async fn browser_pid(&self) -> Option<u32> {
        self.browser
            .lock()
            .await
            .as_mut()
            .and_then(|browser| browser.get_mut_child())
            .and_then(|child| child.as_mut_inner().id())
    }

    /// How many pages the browser has open
    #[cfg(test)]
    pub(crate) async fn page_count(&self) -> usize {
        match self.browser.lock().await.as_ref() {
            Some(browser) => browser.pages().await.map_or(0, |pages| pages.len()),
            None => 0,
        }
    }

    fn is_api(guard: &NavGuard, pending: &Pending) -> bool {
        matches!(pending.kind, Some(ResourceType::Xhr | ResourceType::Fetch))
            && Url::parse(&pending.url).is_ok_and(|url| guard.in_domain(&url))
    }

    async fn on_finished(
        page: &Page,
        state: &Arc<StdMutex<NetState>>,
        guard: &NavGuard,
        assets_dir: &Path,
        request_id: &RequestId,
        pending: Pending,
    ) {
        let is_api = Self::is_api(guard, &pending);
        let is_json = pending.mime.to_ascii_lowercase().contains("json");
        let is_image = image_extension(&pending.mime).is_some();

        if !is_api && !is_image {
            return;
        }

        if is_api && !is_json {
            Self::push(state, pending, None);

            return;
        }

        let Ok(Ok(body)) = tokio::time::timeout(
            CALL_TIMEOUT,
            page.execute(GetResponseBodyParams::new(request_id.clone())),
        )
        .await
        else {
            if is_api {
                Self::push(state, pending, None);
            }

            return;
        };

        if is_image {
            let bytes = if body.result.base64_encoded {
                base64::engine::general_purpose::STANDARD
                    .decode(&body.result.body)
                    .ok()
            } else {
                Some(body.result.body.into_bytes())
            };

            if let Some(bytes) = bytes {
                let _ = save_asset(assets_dir, &pending.mime, &bytes);
            }

            return;
        }

        let text = (body.result.body.len() <= MAX_JSON_BYTES && !body.result.base64_encoded)
            .then(|| body.result.body.clone());

        Self::push(state, pending, text);
    }

    fn push(state: &Arc<StdMutex<NetState>>, pending: Pending, body: Option<String>) {
        if let Ok(mut state) = state.lock() {
            state.finished.push(NetRecord {
                method: pending.method,
                url: pending.url,
                status: pending.status,
                mime: pending.mime,
                body,
                graphql: pending.graphql,
            });
        }
    }

    async fn eval_json<T: for<'de> Deserialize<'de>>(
        &self,
        script: &str,
    ) -> std::result::Result<Option<T>, String> {
        let value = bounded(self.page.evaluate(script))
            .await?
            .map_err(|_| "the page could not be read".to_owned())?;
        let Some(text) = value.value().and_then(|v| v.as_str()) else {
            return Ok(None);
        };

        serde_json::from_str(text)
            .map(Some)
            .map_err(|_| "the page could not be read".to_owned())
    }

    /// Wait for the page to finish loading, for at most the call timeout
    async fn settle(&self) {
        let wait = async {
            for _ in 0..40 {
                let ready = self
                    .page
                    .evaluate("document.readyState")
                    .await
                    .ok()
                    .and_then(|v| v.value().and_then(|v| v.as_str().map(str::to_owned)));

                if ready.as_deref() == Some("complete") {
                    break;
                }

                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        };

        let _ = tokio::time::timeout(CALL_TIMEOUT, wait).await;
    }
}

impl Drop for ChromiumSession {
    /// Best effort when the session is dropped without `close` (a panic or a cancelled run): stop
    /// the tasks, kill the browser process, and remove the profile directory
    fn drop(&mut self) {
        if let Ok(tasks) = self.tasks.get_mut() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }

        if let Some(browser) = self.browser.get_mut().as_mut()
            && let Some(child) = browser.get_mut_child()
        {
            let _ = child.as_mut_inner().start_kill();
        }

        // The browser is dropped (and killed) before the profile directory goes
        drop(self.browser.get_mut().take());

        if let Ok(profile) = self.profile.get_mut() {
            profile.take();
        }
    }
}

#[async_trait::async_trait]
impl BrowserSession for ChromiumSession {
    async fn goto(&self, url: &str) -> std::result::Result<Loaded, String> {
        let navigate = async {
            self.page.goto(url).await?;
            self.page.wait_for_navigation().await?;

            Ok::<(), chromiumoxide::error::CdpError>(())
        };

        match tokio::time::timeout(LOAD_TIMEOUT, navigate).await {
            Ok(Err(err)) if err.to_string().contains("BLOCKED_BY_CLIENT") => {
                return Err("the browser blocked this navigation under the study rules".to_owned());
            }
            Ok(Err(_)) => return Err("the page could not be loaded".to_owned()),
            // A slow page is read as it stands
            Ok(Ok(())) | Err(_) => {}
        }

        self.settle().await;

        Ok(Loaded {
            url: self.current_url().await.unwrap_or_else(|| url.to_owned()),
            title: bounded(self.page.get_title())
                .await
                .ok()
                .and_then(std::result::Result::ok)
                .flatten()
                .unwrap_or_default(),
        })
    }

    async fn current_url(&self) -> Option<String> {
        bounded(self.page.url())
            .await
            .ok()?
            .ok()
            .flatten()
            .filter(|url| url != "about:blank")
    }

    async fn snapshot(&self) -> std::result::Result<PageSnapshot, String> {
        self.eval_json(SNAPSHOT_JS)
            .await?
            .ok_or_else(|| "the page could not be read".to_owned())
    }

    async fn element(&self, element_ref: &str) -> std::result::Result<ElementInfo, String> {
        let index = parse_ref(element_ref)?;
        let script = format!(
            "(() => {{ const e = window.__co && window.__co[{index}]; \
             return e && e.isConnected ? JSON.stringify(window.__coInfo(e, {index})) : null; }})()"
        );

        self.eval_json(&script).await?.ok_or_else(|| {
            format!("`{element_ref}` is not on the current page; call read_page again")
        })
    }

    async fn click(&self, element_ref: &str) -> std::result::Result<String, String> {
        let index = parse_ref(element_ref)?;
        let before = self.current_url().await;
        // The target of the element, its link, and its form are dropped so nothing opens a tab
        let script = format!(
            "(() => {{ const e = window.__co && window.__co[{index}]; \
             if (!e || !e.isConnected) return false; \
             for (const n of [e, e.closest('a, area, form'), e.form]) \
               if (n) {{ n.removeAttribute('target'); n.removeAttribute('formtarget'); }} \
             e.click(); return true; }})()"
        );
        let clicked = bounded(self.page.evaluate(script))
            .await?
            .ok()
            .and_then(|v| v.value().and_then(serde_json::Value::as_bool))
            .unwrap_or(false);

        if !clicked {
            return Err(format!(
                "`{element_ref}` is not on the current page; call read_page again"
            ));
        }

        tokio::time::sleep(Duration::from_millis(500)).await;
        self.settle().await;

        Ok(self.current_url().await.or(before).unwrap_or_default())
    }

    async fn type_text(&self, element_ref: &str, text: &str) -> std::result::Result<(), String> {
        let index = parse_ref(element_ref)?;
        let value = serde_json::to_string(text).map_err(|_| "text could not be encoded")?;
        let script = format!(
            "(() => {{ const e = window.__co && window.__co[{index}]; \
             if (!e || !e.isConnected) return false; e.focus(); \
             const proto = e.tagName === 'TEXTAREA' ? HTMLTextAreaElement.prototype : \
               e.tagName === 'SELECT' ? HTMLSelectElement.prototype : HTMLInputElement.prototype; \
             Object.getOwnPropertyDescriptor(proto, 'value').set.call(e, {value}); \
             e.dispatchEvent(new Event('input', {{ bubbles: true }})); \
             e.dispatchEvent(new Event('change', {{ bubbles: true }})); return true; }})()"
        );
        let done = bounded(self.page.evaluate(script))
            .await?
            .ok()
            .and_then(|v| v.value().and_then(serde_json::Value::as_bool))
            .unwrap_or(false);

        if done {
            Ok(())
        } else {
            Err(format!(
                "`{element_ref}` is not on the current page; call read_page again"
            ))
        }
    }

    async fn screenshot(&self) -> std::result::Result<Vec<u8>, String> {
        bounded(
            self.page.screenshot(
                ScreenshotParams::builder()
                    .format(CaptureScreenshotFormat::Png)
                    .build(),
            ),
        )
        .await?
        .map_err(|_| "the screenshot failed".to_owned())
    }

    async fn drain_network(&self) -> Vec<NetRecord> {
        self.net
            .lock()
            .map(|mut state| std::mem::take(&mut state.finished))
            .unwrap_or_default()
    }

    async fn back(&self) -> std::result::Result<(), String> {
        bounded(self.page.evaluate("history.back()"))
            .await?
            .map_err(|_| "could not go back".to_owned())?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.settle().await;

        Ok(())
    }

    async fn close(&self) {
        let browser = self.browser.lock().await.take();

        if let Some(mut browser) = browser {
            let exited = tokio::time::timeout(CLOSE_TIMEOUT, async {
                let _ = browser.close().await;
                let _ = browser.wait().await;
            })
            .await;

            // A browser that ignores the close request is killed
            if exited.is_err() {
                let _ = browser.kill().await;
            }
        }

        if let Ok(mut tasks) = self.tasks.lock() {
            for task in tasks.drain(..) {
                task.abort();
            }
        }

        if let Ok(mut profile) = self.profile.lock() {
            profile.take();
        }
    }
}

/// In-memory browser for tests
#[cfg(test)]
pub(crate) mod fake {
    #![allow(clippy::significant_drop_tightening)]

    use std::collections::HashMap;
    use std::sync::Mutex;

    use super::{BrowserSession, ElementInfo, Loaded, NetRecord, PageSnapshot, parse_ref};

    /// One fake page
    #[derive(Clone, Default)]
    pub struct FakePage {
        pub title: String,
        pub text: String,
        pub elements: Vec<ElementInfo>,
        /// Where clicking an element ref lands
        pub clicks: HashMap<String, String>,
        /// Where loading this page redirects to
        pub redirect: Option<String>,
    }

    #[derive(Default)]
    struct State {
        current: Option<String>,
        history: Vec<String>,
        clicked: Vec<String>,
        typed: Vec<(String, String)>,
        loads: Vec<String>,
        closed: u32,
    }

    #[derive(Default)]
    pub struct FakeSession {
        pages: HashMap<String, FakePage>,
        state: Mutex<State>,
        net: Mutex<Vec<NetRecord>>,
    }

    impl FakeSession {
        pub fn new(pages: Vec<(&str, FakePage)>) -> Self {
            Self {
                pages: pages.into_iter().map(|(u, p)| (u.to_owned(), p)).collect(),
                ..Self::default()
            }
        }

        pub fn queue_net(&self, record: NetRecord) {
            self.net.lock().unwrap().push(record);
        }

        pub fn clicked(&self) -> Vec<String> {
            self.state.lock().unwrap().clicked.clone()
        }

        pub fn typed(&self) -> Vec<(String, String)> {
            self.state.lock().unwrap().typed.clone()
        }

        pub fn loads(&self) -> Vec<String> {
            self.state.lock().unwrap().loads.clone()
        }

        pub fn closed(&self) -> u32 {
            self.state.lock().unwrap().closed
        }

        pub async fn current_url_for_test(&self) -> Option<String> {
            self.current_url().await
        }

        fn page(&self, url: &str) -> Option<&FakePage> {
            self.pages.get(url)
        }

        fn go(&self, state: &mut State, url: &str) -> Option<String> {
            let target = self
                .page(url)
                .and_then(|p| p.redirect.clone())
                .unwrap_or_else(|| url.to_owned());

            self.page(&target)?;

            if let Some(current) = state.current.take() {
                state.history.push(current);
            }

            state.current = Some(target.clone());
            state.loads.push(target.clone());

            Some(target)
        }
    }

    pub fn link(index: usize, text: &str, href: &str) -> ElementInfo {
        ElementInfo {
            ref_id: format!("e{index}"),
            tag: "a".to_owned(),
            text: text.to_owned(),
            href: Some(href.to_owned()),
            ..ElementInfo::default()
        }
    }

    pub fn input(index: usize, input_type: &str, name: &str, label: &str) -> ElementInfo {
        ElementInfo {
            ref_id: format!("e{index}"),
            tag: "input".to_owned(),
            input_type: Some(input_type.to_owned()),
            name: Some(name.to_owned()),
            label: Some(label.to_owned()),
            ..ElementInfo::default()
        }
    }

    #[async_trait::async_trait]
    impl BrowserSession for FakeSession {
        async fn goto(&self, url: &str) -> Result<Loaded, String> {
            let mut state = self.state.lock().unwrap();
            let landed = self
                .go(&mut state, url)
                .ok_or("the page could not be loaded")?;
            let title = self
                .page(&landed)
                .map(|p| p.title.clone())
                .unwrap_or_default();

            Ok(Loaded { url: landed, title })
        }

        async fn current_url(&self) -> Option<String> {
            self.state.lock().unwrap().current.clone()
        }

        async fn snapshot(&self) -> Result<PageSnapshot, String> {
            let state = self.state.lock().unwrap();
            let url = state.current.clone().ok_or("no page is loaded")?;
            let page = self.page(&url).ok_or("no page is loaded")?;

            Ok(PageSnapshot {
                url,
                title: page.title.clone(),
                text: page.text.clone(),
                elements: page.elements.clone(),
            })
        }

        async fn element(&self, element_ref: &str) -> Result<ElementInfo, String> {
            let index = parse_ref(element_ref)?;
            let state = self.state.lock().unwrap();
            let url = state.current.clone().ok_or("no page is loaded")?;

            self.page(&url)
                .and_then(|p| p.elements.get(index).cloned())
                .ok_or_else(|| {
                    format!("`{element_ref}` is not on the current page; call read_page again")
                })
        }

        async fn click(&self, element_ref: &str) -> Result<String, String> {
            let mut state = self.state.lock().unwrap();
            let url = state.current.clone().ok_or("no page is loaded")?;

            state.clicked.push(element_ref.to_owned());

            if let Some(target) = self
                .page(&url)
                .and_then(|p| p.clicks.get(element_ref).cloned())
            {
                self.go(&mut state, &target);
            }

            Ok(state.current.clone().unwrap_or_default())
        }

        async fn type_text(&self, element_ref: &str, text: &str) -> Result<(), String> {
            self.state
                .lock()
                .unwrap()
                .typed
                .push((element_ref.to_owned(), text.to_owned()));

            Ok(())
        }

        async fn screenshot(&self) -> Result<Vec<u8>, String> {
            Ok(vec![0x89, b'P', b'N', b'G'])
        }

        async fn drain_network(&self) -> Vec<NetRecord> {
            std::mem::take(&mut *self.net.lock().unwrap())
        }

        async fn back(&self) -> Result<(), String> {
            let mut state = self.state.lock().unwrap();

            state.current = state.history.pop();

            Ok(())
        }

        async fn close(&self) {
            self.state.lock().unwrap().closed += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn graphql_bodies_are_recognised() {
        use super::graphql_body;

        for yes in [
            r#"{"query":"query A { a }"}"#,
            r#"{"query":"  mutation M { m }","variables":{}}"#,
            r#"{"query":"{ viewer { id } }"}"#,
            r#"[{"query":"query A { a }"}]"#,
        ] {
            assert!(graphql_body(yes.as_bytes()), "{yes}");
        }

        for no in [
            r#"{"q":"query A"}"#,
            r#"{"query":"cats"}"#,
            r#"{"query":3}"#,
            "not json",
            r#"["x"]"#,
        ] {
            assert!(!graphql_body(no.as_bytes()), "{no}");
        }
    }

    use super::{chrome_override, image_extension, parse_ref, save_asset};

    #[test]
    fn refs_parse_strictly() {
        assert_eq!(parse_ref("e12"), Ok(12));
        assert!(parse_ref("12").is_err());
        assert!(parse_ref("e").is_err());
        assert!(parse_ref("e1;alert(1)").is_err());
        assert!(parse_ref("e-1").is_err());
        assert!(parse_ref("e1234567").is_err());
    }

    #[test]
    fn chrome_variable_must_name_a_file() {
        assert_eq!(chrome_override(None).unwrap(), None);
        assert_eq!(chrome_override(Some(String::new().into())).unwrap(), None);

        let err = chrome_override(Some("/nonexistent/chrome".into())).unwrap_err();

        assert!(matches!(
            err,
            crate::Error::Config(ref m) if m == "Chromium or Google Chrome is required for web targets; install it or set CHROME to its path"
        ));

        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("chrome");

        std::fs::write(&file, "").unwrap();

        assert_eq!(
            chrome_override(Some(file.clone().into())).unwrap(),
            Some(file)
        );
    }

    #[test]
    fn image_types_map_to_extensions() {
        assert_eq!(image_extension("image/png"), Some("png"));
        assert_eq!(image_extension("image/jpeg; charset=x"), Some("jpg"));
        assert_eq!(image_extension("IMAGE/SVG+XML"), Some("svg"));
        assert_eq!(image_extension("image/vnd.microsoft.icon"), Some("ico"));
        assert_eq!(image_extension("image/bmp"), None);
        assert_eq!(image_extension("text/html"), None);
    }

    #[test]
    fn assets_are_saved_once_by_hash_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        let assets = dir.path().join("assets");
        let first = save_asset(&assets, "image/png", b"pixels")
            .unwrap()
            .unwrap();
        let again = save_asset(&assets, "image/png", b"pixels")
            .unwrap()
            .unwrap();

        assert_eq!(first, again);
        assert_eq!(first.extension().unwrap(), "png");
        assert_eq!(first.file_stem().unwrap().len(), 64);
        assert_eq!(std::fs::read(&first).unwrap(), b"pixels");
        assert_eq!(std::fs::read_dir(&assets).unwrap().count(), 1);
        assert_eq!(save_asset(&assets, "text/html", b"x").unwrap(), None);
        assert_eq!(save_asset(&assets, "image/png", b"").unwrap(), None);
        assert_eq!(
            save_asset(&assets, "image/png", &vec![0; 2 * 1024 * 1024 + 1]).unwrap(),
            None
        );
    }

    // Real browser tests: they need Chromium or Chrome, so they are ignored by default. Run with
    // `CAN_OPENER_BROWSER_TESTS=1 cargo test -- --ignored browser_`
    mod browser {
        use std::sync::Arc;
        use std::time::Duration;

        use base64::Engine as _;
        use serde_json::{Value, json};
        use url::Url;
        use wiremock::matchers::path;
        use wiremock::{Mock, MockServer, ResponseTemplate};

        use crate::agent::{Tool, ToolOutput};
        use crate::stages::study::browser::{BrowserSession, ChromiumSession};
        use crate::stages::study::web_robots::{RobotsCache, http_client};
        use crate::stages::study::web_tools::{NavGuard, web_tools_paced};

        const PNG: &str = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR4nGP4z8DwHwAFAAH/iZk9HQAAAABJRU5ErkJggg==";

        const HOME: &str = r#"<!doctype html><html><head><title>Fixture home</title></head><body>
<h1>Fixture home</h1>
<a href="/about">About us</a>
<a id="off" href="http://localhost:PORT/">Elsewhere</a>
<a href="/login">Sign in</a>
<img src="/logo.png" width="20" height="20" alt="logo">
<form action="/search" method="get"><input name="q" aria-label="Search terms"><button type="submit">Search</button></form>
<script>fetch('/api/items?limit=2&secret=zzz').then(r => r.json());</script>
</body></html>"#;

        const CONTACT: &str = r#"<!doctype html><html><body><h1>Contact</h1>
<form action="/contact" method="post">
<label>Email <input type="email" name="email"></label>
<label>Pass <input type="password" name="pw"></label>
<button type="submit">Send</button></form></body></html>"#;

        /// A real browser on `start`, with the study tools on top
        async fn open(
            start: &Url,
            dir: &std::path::Path,
            assets: &std::path::Path,
        ) -> (Arc<ChromiumSession>, Vec<Box<dyn Tool>>) {
            let guard = NavGuard::new(start).unwrap();
            let robots = RobotsCache::new(http_client(&guard).unwrap());
            let session = Arc::new(
                ChromiumSession::launch(Arc::new(guard), robots.clone(), assets.to_owned())
                    .await
                    .unwrap(),
            );
            let tools = web_tools_paced(
                session.clone(),
                start,
                robots,
                dir.join("raw-spec"),
                Duration::ZERO,
            )
            .unwrap();

            (session, tools)
        }

        fn error(output: ToolOutput) -> String {
            match output {
                ToolOutput::Error(message) => message,
                other => panic!("expected an error, got {other:?}"),
            }
        }

        fn html(body: &str) -> ResponseTemplate {
            ResponseTemplate::new(200).set_body_raw(body.to_owned(), "text/html")
        }

        async fn hits(server: &MockServer, route: &str) -> usize {
            server
                .received_requests()
                .await
                .unwrap_or_default()
                .iter()
                .filter(|request| request.url.path() == route)
                .count()
        }

        fn enabled() -> bool {
            std::env::var("CAN_OPENER_BROWSER_TESTS").is_ok_and(|v| v == "1")
        }

        async fn fixture() -> MockServer {
            let server = MockServer::start().await;
            let port = server.address().port().to_string();
            let html = |body: String| ResponseTemplate::new(200).set_body_raw(body, "text/html");

            for (route, body) in [
                ("/", HOME.replace("PORT", &port)),
                (
                    "/about",
                    "<html><body><h1>About</h1><p>Some words.</p></body></html>".to_owned(),
                ),
                ("/contact", CONTACT.to_owned()),
            ] {
                Mock::given(path(route))
                    .respond_with(html(body))
                    .mount(&server)
                    .await;
            }

            Mock::given(path("/api/items"))
                .respond_with(ResponseTemplate::new(200).set_body_raw(
                    r#"{"items":[{"id":1,"title":"secret title"}]}"#,
                    "application/json",
                ))
                .mount(&server)
                .await;
            Mock::given(path("/logo.png"))
                .respond_with(
                    ResponseTemplate::new(200).set_body_raw(
                        base64::engine::general_purpose::STANDARD
                            .decode(PNG)
                            .unwrap(),
                        "image/png",
                    ),
                )
                .mount(&server)
                .await;

            server
        }

        fn text(output: ToolOutput) -> String {
            match output {
                ToolOutput::Text(text) => text,
                other => panic!("expected text, got {other:?}"),
            }
        }

        async fn call(tools: &[Box<dyn Tool>], name: &str, input: Value) -> ToolOutput {
            tools
                .iter()
                .find(|t| t.spec().name == name)
                .unwrap()
                .call(input)
                .await
        }

        fn ref_of(page: &str, needle: &str) -> String {
            page.lines()
                .filter(|line| {
                    line.starts_with('e') && line[1..].starts_with(|c: char| c.is_ascii_digit())
                })
                .find(|line| line.contains(needle))
                .and_then(|line| line.split_whitespace().next())
                .unwrap_or_else(|| panic!("no element with {needle} in {page}"))
                .to_owned()
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_study_flow_on_a_fixture_site() {
            if !enabled() {
                return;
            }

            let server = fixture().await;
            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let assets = dir.path().join("assets");
            let (session, tools) = open(&start, dir.path(), &assets).await;

            let opened = text(call(&tools, "navigate", json!({ "url": "/" })).await);

            assert!(opened.contains("Fixture home"), "{opened}");

            let home = text(call(&tools, "read_page", json!({})).await);

            assert!(home.contains("link \"About us\""), "{home}");
            assert!(home.contains("name=q"), "{home}");

            // The page's own fetch shows up as a shape without values
            let mut log = String::new();

            for _ in 0..20 {
                log = text(call(&tools, "network_log", json!({})).await);

                if log.contains("/api/items") {
                    break;
                }

                tokio::time::sleep(Duration::from_millis(250)).await;
            }

            assert!(log.contains("GET /api/items?limit&secret -> 200"), "{log}");
            assert!(
                log.contains(r#"{"items":[{"id":"number","title":"string"}]}"#),
                "{log}"
            );
            assert!(!log.contains("secret title"), "{log}");

            // The image was saved for the Audit stage
            let mut saved = 0;

            for _ in 0..20 {
                saved = std::fs::read_dir(&assets).map_or(0, Iterator::count);

                if saved > 0 {
                    break;
                }

                tokio::time::sleep(Duration::from_millis(250)).await;
            }

            assert_eq!(saved, 1, "assets");

            // Rules hold in a real browser
            for (needle, why) in [("Elsewhere", "outside"), ("Sign in", "logged-in")] {
                let target = ref_of(&home, needle);
                let ToolOutput::Error(message) =
                    call(&tools, "click", json!({ "ref": target })).await
                else {
                    panic!("{needle} should be refused");
                };

                assert!(message.contains(why), "{message}");
            }

            let about = ref_of(&home, "About us");
            let clicked = text(call(&tools, "click", json!({ "ref": about })).await);

            assert!(clicked.contains("/about"), "{clicked}");

            text(call(&tools, "navigate", json!({ "url": "/contact" })).await);

            let contact = text(call(&tools, "read_page", json!({})).await);
            let email = ref_of(&contact, "type=email");
            let password = ref_of(&contact, "type=password");
            let send = ref_of(&contact, "button \"Send\"");

            // Next to a password field, even the email is part of a login
            assert!(matches!(
                call(
                    &tools,
                    "type_text",
                    json!({ "ref": email, "text": "sample@example.test" }),
                )
                .await,
                ToolOutput::Error(_)
            ));
            assert!(matches!(
                call(&tools, "type_text", json!({ "ref": password, "text": "x" })).await,
                ToolOutput::Error(_)
            ));
            assert!(matches!(
                call(&tools, "click", json!({ "ref": send })).await,
                ToolOutput::Error(_)
            ));

            let ToolOutput::Blocks(blocks) = call(&tools, "screenshot", json!({})).await else {
                panic!("expected an image");
            };
            let png = base64::engine::general_purpose::STANDARD
                .decode(blocks[0]["source"]["data"].as_str().unwrap())
                .unwrap();

            assert_eq!(&png[1..4], b"PNG");

            // The browser itself refuses off-domain document loads
            assert!(session.goto("http://localhost/").await.is_err());

            session.close().await;
            session.close().await;
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_blocks_login_links_and_redirects_into_login() {
            if !enabled() {
                return;
            }

            let server = MockServer::start().await;

            Mock::given(path("/"))
                .respond_with(html(
                    r#"<html><body><a href="/login">Sign in</a><a href="/bounce">Bounce</a>
                    <a href="/#/login">Hash</a></body></html>"#,
                ))
                .mount(&server)
                .await;
            Mock::given(path("/bounce"))
                .respond_with(ResponseTemplate::new(302).insert_header("location", "/login"))
                .mount(&server)
                .await;
            Mock::given(path("/login"))
                .respond_with(html("<html><body>login page</body></html>"))
                .mount(&server)
                .await;

            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;

            text(call(&tools, "navigate", json!({ "url": "/" })).await);

            let home = text(call(&tools, "read_page", json!({})).await);

            // The link is refused before the click
            let login = ref_of(&home, "Sign in");

            error(call(&tools, "click", json!({ "ref": login })).await);

            // A clean-looking link that the server bounces to /login never reaches the page
            let bounce = ref_of(&home, "Bounce");
            let message = error(call(&tools, "click", json!({ "ref": bounce })).await);

            assert!(message.contains("not allowed"), "{message}");

            // The same through navigate
            error(call(&tools, "navigate", json!({ "url": "/bounce" })).await);

            let hash = ref_of(&home, "Hash");

            error(call(&tools, "click", json!({ "ref": hash })).await);

            // The browser is back on a page that is allowed
            let current = session.current_url().await.unwrap();

            assert!(current.starts_with("http://127.0.0.1"), "{current}");
            assert!(!current.contains("login"), "{current}");

            // Straight through the browser, the load is refused before any request is sent
            assert!(
                session
                    .goto(&format!("{}/login", server.uri()))
                    .await
                    .is_err()
            );
            assert_eq!(hits(&server, "/login").await, 0);
            assert_eq!(session.gate_errors(), 0);

            session.close().await;
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_blocks_frames_onto_other_hosts() {
            if !enabled() {
                return;
            }

            let server = MockServer::start().await;
            let port = server.address().port();

            // `localhost` is a different site from the `127.0.0.1` the study started on
            Mock::given(path("/"))
                .respond_with(html(&format!(
                    r#"<html><body><h1>Frames</h1>
                    <iframe src="http://localhost:{port}/inner"></iframe></body></html>"#
                )))
                .mount(&server)
                .await;
            Mock::given(path("/inner"))
                .respond_with(html("<html><body>inner</body></html>"))
                .mount(&server)
                .await;

            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;

            text(call(&tools, "navigate", json!({ "url": "/" })).await);
            tokio::time::sleep(Duration::from_secs(2)).await;

            assert_eq!(hits(&server, "/inner").await, 0, "the frame was fetched");
            assert_eq!(session.gate_errors(), 0);

            session.close().await;
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_never_opens_new_windows() {
            if !enabled() {
                return;
            }

            let server = MockServer::start().await;

            Mock::given(path("/"))
                .respond_with(html(
                    r#"<html><body>
                    <button onclick="window.open('/popup')">Pop</button>
                    <a href="/popup" target="_blank">Blank</a>
                    <a href="/popup" onclick="window.open('/popup'); return false;">Both</a>
                    </body></html>"#,
                ))
                .mount(&server)
                .await;
            Mock::given(path("/popup"))
                .respond_with(html("<html><body>popup</body></html>"))
                .mount(&server)
                .await;

            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;

            text(call(&tools, "navigate", json!({ "url": "/" })).await);

            let baseline = session.page_count().await;
            let home = text(call(&tools, "read_page", json!({})).await);
            let pop = ref_of(&home, "button \"Pop\"");
            let both = ref_of(&home, "link \"Both\"");
            let blank = ref_of(&home, "link \"Blank\"");

            text(call(&tools, "click", json!({ "ref": pop })).await);
            text(call(&tools, "click", json!({ "ref": both })).await);

            tokio::time::sleep(Duration::from_secs(1)).await;

            assert_eq!(hits(&server, "/popup").await, 0, "window.open fetched");
            assert_eq!(session.page_count().await, baseline);

            // A `_blank` link opens in the one guarded page instead of a new tab
            let clicked = text(call(&tools, "click", json!({ "ref": blank })).await);

            assert!(clicked.contains("/popup"), "{clicked}");
            assert_eq!(session.page_count().await, baseline);
            assert_eq!(session.gate_errors(), 0);

            session.close().await;
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_dismisses_dialogs_instead_of_hanging() {
            if !enabled() {
                return;
            }

            let server = MockServer::start().await;

            Mock::given(path("/"))
                .respond_with(html(
                    r#"<html><body><h1>Dialogs</h1>
                    <button onclick="document.title = String(confirm('sure?'))">Ask</button>
                    <script>alert('hello'); prompt('name?');</script></body></html>"#,
                ))
                .mount(&server)
                .await;

            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;
            let opened = tokio::time::timeout(
                Duration::from_secs(40),
                call(&tools, "navigate", json!({ "url": "/" })),
            )
            .await
            .expect("navigate hung on a dialog");

            assert!(text(opened).contains("Opened"));

            let home = text(call(&tools, "read_page", json!({})).await);
            let ask = ref_of(&home, "button \"Ask\"");

            tokio::time::timeout(
                Duration::from_secs(40),
                call(&tools, "click", json!({ "ref": ask })),
            )
            .await
            .expect("click hung on a dialog");

            // The confirm was refused
            let after = text(call(&tools, "read_page", json!({})).await);

            assert!(after.contains("Title: false"), "{after}");

            session.close().await;
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_refuses_formless_logins() {
            if !enabled() {
                return;
            }

            let server = MockServer::start().await;

            Mock::given(path("/"))
                .respond_with(html(
                    r#"<html><body>
                    <input type="text" name="handle" autocomplete="username" aria-label="Handle">
                    <input type="password" name="secret" aria-label="Secret">
                    <button id="go">Continue</button>
                    <div role="button">Also continue</div>
                    <script>document.getElementById('go').onclick = () => fetch('/api/session', {method: 'POST'});</script>
                    </body></html>"#,
                ))
                .mount(&server)
                .await;
            Mock::given(path("/api/session"))
                .respond_with(ResponseTemplate::new(200))
                .mount(&server)
                .await;

            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;

            text(call(&tools, "navigate", json!({ "url": "/" })).await);

            let home = text(call(&tools, "read_page", json!({})).await);
            let go = ref_of(&home, "button \"Continue\"");
            let role = ref_of(&home, "\"Also continue\"");
            let handle = ref_of(&home, "name=handle");

            assert!(error(call(&tools, "click", json!({ "ref": go })).await).contains("password"));
            error(call(&tools, "click", json!({ "ref": role })).await);
            error(call(&tools, "type_text", json!({ "ref": handle, "text": "x" })).await);

            tokio::time::sleep(Duration::from_millis(500)).await;

            assert_eq!(hits(&server, "/api/session").await, 0);

            session.close().await;
        }

        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_refuses_every_write_method() {
            if !enabled() {
                return;
            }

            let server = MockServer::start().await;

            Mock::given(path("/"))
                .respond_with(html(
                    r#"<html><body><h1>Writes</h1>
                    <button id="save">Save</button>
                    <button id="beacon">Beacon</button>
                    <form action="/submit" method="post"><input type="text" name="note" aria-label="Note"><button type="submit">Post it</button></form>
                    <script>
                    document.getElementById('save').onclick = () => fetch('/api/save', {method: 'POST', body: 'x'});
                    document.getElementById('beacon').onclick = () => navigator.sendBeacon('/api/beacon', 'x');
                    fetch('/api/put', {method: 'PUT', body: 'x'}).catch(() => {});
                    fetch('/api/read').catch(() => {});
                    </script></body></html>"#,
                ))
                .mount(&server)
                .await;
            Mock::given(path("/api/read"))
                .respond_with(ResponseTemplate::new(200).set_body_raw("{}", "application/json"))
                .mount(&server)
                .await;

            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;

            text(call(&tools, "navigate", json!({ "url": "/" })).await);

            let home = text(call(&tools, "read_page", json!({})).await);

            for needle in ["button \"Save\"", "button \"Beacon\"", "button \"Post it\""] {
                let target = ref_of(&home, needle);

                // The tool may refuse or the browser may; either way nothing is written
                let _ = call(&tools, "click", json!({ "ref": target })).await;
            }

            tokio::time::sleep(Duration::from_secs(1)).await;

            let received = server.received_requests().await.unwrap_or_default();
            let sent: Vec<(String, String)> = received
                .iter()
                .map(|r| (r.method.to_string(), r.url.path().to_owned()))
                .collect();

            assert!(
                received
                    .iter()
                    .all(|request| matches!(request.method.as_str(), "GET" | "HEAD" | "OPTIONS")),
                "{sent:?}"
            );
            assert!(hits(&server, "/api/read").await > 0, "{sent:?}");

            let log = text(call(&tools, "network_log", json!({})).await);

            assert!(log.contains("PUT /api/put -> refused"), "{log}");
            assert_eq!(session.gate_errors(), 0);

            session.close().await;
        }

        #[cfg(target_os = "linux")]
        #[tokio::test]
        #[ignore = "needs Chromium; set CAN_OPENER_BROWSER_TESTS=1 and run with --ignored"]
        async fn browser_dies_with_the_session() {
            if !enabled() {
                return;
            }

            let server = fixture().await;
            let start = Url::parse(&server.uri()).unwrap();
            let dir = tempfile::tempdir().unwrap();
            let (session, tools) = open(&start, dir.path(), &dir.path().join("assets")).await;

            text(call(&tools, "navigate", json!({ "url": "/" })).await);

            let pid = session.browser_pid().await.expect("browser pid");

            drop(tools);
            drop(session);

            let mut gone = false;

            for _ in 0..40 {
                // A reaped process has no entry, and one waiting to be reaped is a zombie
                let state = std::fs::read_to_string(format!("/proc/{pid}/stat"))
                    .ok()
                    .and_then(|stat| {
                        stat.rsplit(") ")
                            .next()
                            .and_then(|rest| rest.chars().next())
                    });

                if matches!(state, None | Some('Z')) {
                    gone = true;

                    break;
                }

                tokio::time::sleep(Duration::from_millis(250)).await;
            }

            assert!(gone, "chromium {pid} outlived its session");
        }
    }
}
