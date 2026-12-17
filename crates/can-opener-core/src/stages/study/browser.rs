//! The browser behind the web study tools
//!
//! [`BrowserSession`] is the small set of operations the tools need. The production
//! implementation drives headless Chromium through the `DevTools` protocol; tests use an in-memory
//! fake. The session never injects cookies, storage, or auth headers

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use base64::Engine as _;
use chromiumoxide::Page;
use chromiumoxide::browser::{Browser, BrowserConfig};
use chromiumoxide::cdp::browser_protocol::fetch::{
    ContinueRequestParams, EventRequestPaused, FailRequestParams,
};
use chromiumoxide::cdp::browser_protocol::network::{
    EnableParams as NetworkEnable, ErrorReason, EventLoadingFinished, EventRequestWillBeSent,
    EventResponseReceived, GetResponseBodyParams, RequestId, ResourceType,
};
use chromiumoxide::cdp::browser_protocol::page::CaptureScreenshotFormat;
use chromiumoxide::handler::viewport::Viewport;
use chromiumoxide::page::ScreenshotParams;
use futures_util::StreamExt as _;
use serde::Deserialize;
use tokio::sync::Mutex;
use tokio::task::JoinHandle;
use url::Url;

use super::web_tools::NavGuard;
use crate::util::{sha256_hex, write_bytes_atomic};
use crate::{Error, Result};

const MISSING_BROWSER: &str =
    "Chromium or Google Chrome is required for web targets; install it or set CHROME to its path";

/// Viewport of every screenshot
const VIEWPORT: (u32, u32) = (1280, 800);

/// Largest image saved for the Audit stage
const MAX_ASSET_BYTES: usize = 2 * 1024 * 1024;

/// Largest JSON body read to work out its shape
const MAX_JSON_BYTES: usize = 1024 * 1024;

const LOAD_TIMEOUT: Duration = Duration::from_secs(30);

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
  const info = (e, i) => {
    const form = e.form || e.closest('form');
    const tag = e.tagName.toLowerCase();
    const type = (e.getAttribute('type') || '').toLowerCase();
    const submit = !!form && ((tag === 'button' && (type === '' || type === 'submit')) ||
      (tag === 'input' && (type === 'submit' || type === 'image')));
    return {
      ref: 'e' + i, tag, type: type || null,
      text: (e.innerText || e.value || '').trim().slice(0, 120),
      href: tag === 'a' ? e.href : null,
      name: e.getAttribute('name'), id: e.id || null, label: label(e),
      autocomplete: e.getAttribute('autocomplete'),
      formHasPassword: !!form && !!form.querySelector('input[type=password]'),
      isSubmit: submit,
    };
  };
  const visible = (e) => {
    const r = e.getBoundingClientRect();
    const s = getComputedStyle(e);
    return r.width > 0 && r.height > 0 && s.visibility !== 'hidden' && s.display !== 'none';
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

/// An interactive element on the current page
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
    /// Whether the element submits a form
    pub is_submit: bool,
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
}

/// Headless Chromium confined by a [`NavGuard`]
pub struct ChromiumSession {
    page: Page,
    browser: Mutex<Option<Browser>>,
    tasks: StdMutex<Vec<JoinHandle<()>>>,
    profile: StdMutex<Option<tempfile::TempDir>>,
    net: Arc<StdMutex<NetState>>,
}

impl ChromiumSession {
    /// Launch headless Chromium with a fresh profile and start recording network activity
    ///
    /// Document navigations (including redirects and frames) outside the guard's rules are
    /// blocked in the browser itself. Images are saved into `assets_dir`
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when no Chromium or Chrome binary is found or it cannot start
    pub async fn launch(guard: Arc<NavGuard>, assets_dir: PathBuf) -> Result<Self> {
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

        let setup = Self::setup(&browser, guard, assets_dir, &mut tasks).await;

        match setup {
            Ok((page, net)) => Ok(Self {
                page,
                browser: Mutex::new(Some(browser)),
                tasks: StdMutex::new(tasks),
                profile: StdMutex::new(Some(profile)),
                net,
            }),
            Err(err) => {
                let mut browser = browser;

                let _ = browser.close().await;

                for task in &tasks {
                    task.abort();
                }

                Err(err)
            }
        }
    }

    async fn setup(
        browser: &Browser,
        guard: Arc<NavGuard>,
        assets_dir: PathBuf,
        tasks: &mut Vec<JoinHandle<()>>,
    ) -> Result<(Page, Arc<StdMutex<NetState>>)> {
        let cdp = |err: chromiumoxide::error::CdpError| {
            Error::Config(format!("the browser could not start: {err}"))
        };
        let page = browser.new_page("about:blank").await.map_err(cdp)?;

        page.execute(NetworkEnable::default()).await.map_err(cdp)?;

        let mut paused = page
            .event_listener::<EventRequestPaused>()
            .await
            .map_err(cdp)?;
        let mut sent = page
            .event_listener::<EventRequestWillBeSent>()
            .await
            .map_err(cdp)?;
        let mut received = page
            .event_listener::<EventResponseReceived>()
            .await
            .map_err(cdp)?;
        let mut finished = page
            .event_listener::<EventLoadingFinished>()
            .await
            .map_err(cdp)?;

        let gate = page.clone();
        let gate_guard = Arc::clone(&guard);

        tasks.push(tokio::spawn(async move {
            while let Some(event) = paused.next().await {
                let allowed = event.resource_type != ResourceType::Document
                    || Url::parse(&event.request.url)
                        .is_ok_and(|url| gate_guard.check(&url).is_ok());

                if allowed {
                    let _ = gate
                        .execute(ContinueRequestParams::new(event.request_id.clone()))
                        .await;
                } else {
                    let _ = gate
                        .execute(FailRequestParams::new(
                            event.request_id.clone(),
                            ErrorReason::BlockedByClient,
                        ))
                        .await;
                }
            }
        }));

        let net = Arc::new(StdMutex::new(NetState::default()));
        let state = Arc::clone(&net);
        let reader = page.clone();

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
                            Self::on_finished(&reader, &state, &guard, &assets_dir, &event.request_id, pending).await;
                        }
                    }
                    else => break,
                }
            }
        }));

        Ok((page, net))
    }

    async fn on_finished(
        page: &Page,
        state: &Arc<StdMutex<NetState>>,
        guard: &NavGuard,
        assets_dir: &Path,
        request_id: &RequestId,
        pending: Pending,
    ) {
        let is_api = matches!(pending.kind, Some(ResourceType::Xhr | ResourceType::Fetch))
            && Url::parse(&pending.url).is_ok_and(|url| guard.in_domain(&url));
        let is_json = pending.mime.to_ascii_lowercase().contains("json");
        let is_image = image_extension(&pending.mime).is_some();

        if !is_api && !is_image {
            return;
        }

        if is_api && !is_json {
            Self::push(state, pending, None);

            return;
        }

        let Ok(body) = page
            .execute(GetResponseBodyParams::new(request_id.clone()))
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
            });
        }
    }

    async fn eval_json<T: for<'de> Deserialize<'de>>(
        &self,
        script: &str,
    ) -> std::result::Result<Option<T>, String> {
        let value = self
            .page
            .evaluate(script)
            .await
            .map_err(|_| "the page could not be read".to_owned())?;
        let Some(text) = value.value().and_then(|v| v.as_str()) else {
            return Ok(None);
        };

        serde_json::from_str(text)
            .map(Some)
            .map_err(|_| "the page could not be read".to_owned())
    }

    async fn settle(&self) {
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
            title: self
                .page
                .get_title()
                .await
                .ok()
                .flatten()
                .unwrap_or_default(),
        })
    }

    async fn current_url(&self) -> Option<String> {
        self.page
            .url()
            .await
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
        let script = format!(
            "(() => {{ const e = window.__co && window.__co[{index}]; \
             if (!e || !e.isConnected) return false; e.click(); return true; }})()"
        );
        let clicked = self
            .page
            .evaluate(script)
            .await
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
        let done = self
            .page
            .evaluate(script)
            .await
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
        self.page
            .screenshot(
                ScreenshotParams::builder()
                    .format(CaptureScreenshotFormat::Png)
                    .build(),
            )
            .await
            .map_err(|_| "the screenshot failed".to_owned())
    }

    async fn drain_network(&self) -> Vec<NetRecord> {
        self.net
            .lock()
            .map(|mut state| std::mem::take(&mut state.finished))
            .unwrap_or_default()
    }

    async fn back(&self) -> std::result::Result<(), String> {
        self.page
            .evaluate("history.back()")
            .await
            .map_err(|_| "could not go back".to_owned())?;
        tokio::time::sleep(Duration::from_millis(500)).await;
        self.settle().await;

        Ok(())
    }

    async fn close(&self) {
        let browser = self.browser.lock().await.take();

        if let Some(mut browser) = browser {
            let _ = browser.close().await;
            let _ = browser.wait().await;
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
            let guard = Arc::new(NavGuard::new(&start).unwrap());
            let session = Arc::new(
                ChromiumSession::launch(guard, assets.clone())
                    .await
                    .unwrap(),
            );
            let tools = web_tools_paced(
                session.clone(),
                &start,
                RobotsCache::new(http_client().unwrap()),
                dir.path().join("raw-spec"),
                Duration::ZERO,
            )
            .unwrap();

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

            text(
                call(
                    &tools,
                    "type_text",
                    json!({ "ref": email, "text": "sample@example.test" }),
                )
                .await,
            );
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
    }
}
