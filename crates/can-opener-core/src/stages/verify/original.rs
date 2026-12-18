//! Running scenarios against the original, logged out, under the rules Study follows
//!
//! Every request and navigation passes the same guards as Study: the original's registrable
//! domain only, no login, sign-up, payment, or account paths, robots.txt honored, and at most one
//! request or navigation per second, and at most a fixed number of them per run. The original is
//! a live third-party site and is never written to: only GET, HEAD, and OPTIONS requests are sent
//! (the browser itself refuses any other method for every resource type, so a page script cannot
//! write either), a scenario with
//! any other method, a `fill` step, or a rebuild-only mark is skipped, and a click on anything
//! that could submit a form or run a script link is refused. Redirects are reported, not
//! followed. Nothing seen here ever reaches the Build agent

use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;

use super::http::{HttpClient, HttpRequest, mismatch};
use super::{Failure, Outcome, Side};
use crate::stages::scenario::{Scenario, Step, is_bodyless};
use crate::stages::study::browser::BrowserSession;
use crate::stages::study::web_robots::RobotsCache;
use crate::stages::study::web_tools::NavGuard;

/// Time between requests and navigations
const INTERVAL: Duration = Duration::from_secs(1);

/// Most requests and navigations one Verify run sends to the original, unless the run options say
/// otherwise
pub const MAX_ORIGINAL_REQUESTS: u32 = 150;

/// The original app, reachable only through the guards
pub struct OriginalSide {
    base: Url,
    guard: NavGuard,
    robots: RobotsCache,
    http: Arc<dyn HttpClient>,
    browser: Option<Arc<dyn BrowserSession>>,
    interval: Duration,
    max_requests: u32,
    sent: AtomicU32,
    last_request: Mutex<Option<Instant>>,
    last_good: StdMutex<Option<Url>>,
}

#[derive(Debug)]
pub(super) enum Stepped {
    Pass,
    Fail(String),
    Refused(String),
}

impl OriginalSide {
    /// Access to the app at `base`, with an HTTP client and, when one could start, a browser
    ///
    /// Returns `None` when `base` has no host or carries credentials
    #[must_use]
    pub fn new(
        base: Url,
        http: Arc<dyn HttpClient>,
        browser: Option<Arc<dyn BrowserSession>>,
        robots: RobotsCache,
    ) -> Option<Self> {
        let guard = NavGuard::new(&base)?;

        Some(Self {
            base,
            guard,
            robots,
            http,
            browser,
            interval: INTERVAL,
            max_requests: MAX_ORIGINAL_REQUESTS,
            sent: AtomicU32::new(0),
            last_request: Mutex::new(None),
            last_good: StdMutex::new(None),
        })
    }

    /// Use another time between requests (tests use zero)
    #[must_use]
    pub const fn with_interval(mut self, interval: Duration) -> Self {
        self.interval = interval;

        self
    }

    /// Allow at most `max` requests and navigations in total
    #[must_use]
    pub const fn with_max_requests(mut self, max: u32) -> Self {
        self.max_requests = max;

        self
    }

    /// Close the browser, if any
    pub async fn close(&self) {
        if let Some(browser) = &self.browser {
            browser.close().await;
        }
    }

    /// Run one scenario, or say why it was not run
    pub(super) async fn run(&self, scenario: &Scenario) -> Side {
        if let Some(reason) = scenario.original_skip_reason() {
            return skipped(reason);
        }

        for (index, step) in scenario.steps.iter().enumerate() {
            let number = index + 1;

            match self.step(step).await {
                Stepped::Pass => {}
                Stepped::Fail(message) => {
                    return Side {
                        outcome: Outcome::Fail,
                        reason: Some(format!("step {number} ({}): {message}", step.describe())),
                        failure: Some(Failure {
                            step: number,
                            message,
                            output: String::new(),
                        }),
                    };
                }
                Stepped::Refused(message) => {
                    return skipped(format!(
                        "step {number} ({}) was not run: {message}",
                        step.describe()
                    ));
                }
            }
        }

        Side {
            outcome: Outcome::Pass,
            reason: scenario.dropped_body_note(),
            failure: None,
        }
    }

    pub(super) async fn step(&self, step: &Step) -> Stepped {
        match step {
            Step::Http {
                method,
                path,
                body,
                expect_status,
                expect_keys,
            } => {
                let url = match self.resolve(path) {
                    Ok(url) => url,
                    Err(message) => return Stepped::Fail(message),
                };

                if let Err(message) = self.permit(&url).await {
                    return Stepped::Refused(message);
                }

                if let Err(message) = self.pace().await {
                    return Stepped::Refused(message);
                }

                match self
                    .http
                    .send(&HttpRequest {
                        method: method.clone(),
                        url,
                        body: body.clone().filter(|_| !is_bodyless(method)),
                    })
                    .await
                {
                    Ok(response) => {
                        mismatch(response.status, &response.body, *expect_status, expect_keys)
                            .map_or(Stepped::Pass, Stepped::Fail)
                    }
                    Err(message) => Stepped::Fail(message),
                }
            }
            Step::Visit { path } => self.visit(path).await,
            Step::Click { text } => self.click(text).await,
            // Typing into the live site could write to it
            Step::Fill { .. } => Stepped::Refused(
                "typing into a field could write to the original, which is never written to"
                    .to_owned(),
            ),
            Step::ExpectText { contains } => self.expect_text(contains).await,
        }
    }

    fn resolve(&self, path: &str) -> Result<Url, String> {
        self.base
            .join(path)
            .map_err(|_| format!("`{path}` is not a valid path"))
    }

    /// Domain, path, and robots.txt rules for `url`
    async fn permit(&self, url: &Url) -> Result<(), String> {
        self.guard.check(url)?;

        if !self.robots.allows(url).await {
            return Err("robots.txt asks automated tools to stay away from this path".to_owned());
        }

        Ok(())
    }

    /// Count one request or navigation against the budget, then wait out the interval
    async fn pace(&self) -> Result<(), String> {
        let sent = self.sent.fetch_add(1, Ordering::SeqCst);

        if sent >= self.max_requests {
            return Err(format!(
                "the budget of {} requests to the original is spent",
                self.max_requests
            ));
        }

        let mut last = self.last_request.lock().await;

        if let Some(at) = *last {
            let ready = at + self.interval;

            if ready > Instant::now() {
                tokio::time::sleep_until(ready).await;
            }
        }

        *last = Some(Instant::now());

        drop(last);

        Ok(())
    }

    fn browser(&self) -> Result<&Arc<dyn BrowserSession>, Stepped> {
        self.browser
            .as_ref()
            .ok_or_else(|| Stepped::Refused("no browser is available for the original".to_owned()))
    }

    fn mark_good(&self, url: &Url) {
        if let Ok(mut good) = self.last_good.lock() {
            *good = Some(url.clone());
        }
    }

    /// Go back to the last page that passed every rule
    async fn recover(&self, browser: &Arc<dyn BrowserSession>) {
        let good = self.last_good.lock().ok().and_then(|good| good.clone());

        if let Some(url) = good {
            let _ = browser.goto(url.as_str()).await;
        }
    }

    /// Check where the browser ended up; undo and refuse when it left the rules
    async fn landed(&self, browser: &Arc<dyn BrowserSession>, address: &str) -> Stepped {
        let verdict = match Url::parse(address) {
            Ok(url) => match self.permit(&url).await {
                Ok(()) => {
                    self.mark_good(&url);

                    return Stepped::Pass;
                }
                Err(message) => message,
            },
            Err(_) => "the page moved to an address that could not be read".to_owned(),
        };

        self.recover(browser).await;

        Stepped::Refused(format!("the page led somewhere not allowed: {verdict}"))
    }

    async fn visit(&self, path: &str) -> Stepped {
        let browser = match self.browser() {
            Ok(browser) => browser,
            Err(stepped) => return stepped,
        };
        let url = match self.resolve(path) {
            Ok(url) => url,
            Err(message) => return Stepped::Fail(message),
        };

        if let Err(message) = self.permit(&url).await {
            return Stepped::Refused(message);
        }

        if let Err(message) = self.pace().await {
            return Stepped::Refused(message);
        }

        match browser.goto(url.as_str()).await {
            Ok(loaded) => self.landed(browser, &loaded.url).await,
            Err(message) => {
                self.recover(browser).await;

                Stepped::Fail(message)
            }
        }
    }

    async fn click(&self, text: &str) -> Stepped {
        let browser = match self.browser() {
            Ok(browser) => browser,
            Err(stepped) => return stepped,
        };
        let snapshot = match browser.snapshot().await {
            Ok(snapshot) => snapshot,
            Err(message) => return Stepped::Fail(message),
        };
        let Some(element) = find(&snapshot.elements, text, |e| {
            [Some(e.text.as_str()), e.label.as_deref()]
                .into_iter()
                .flatten()
                .map(str::to_owned)
                .collect()
        }) else {
            return Stepped::Fail("no control with that text is on the page".to_owned());
        };

        // A link that runs script or goes nowhere can submit a login from its click handler
        let script_link = element.href.as_deref().is_some_and(|href| {
            let href = href.trim().to_ascii_lowercase();

            href.is_empty() || href.starts_with("javascript:")
        });
        let submit_like = element.is_submit || element.submit_like || script_link;

        // Anything that could submit a form or run a script can write to the original, with or
        // without a password on the page
        if submit_like {
            return Stepped::Refused(
                "the control could submit a form or run a script, and the original is never \
                 written to"
                    .to_owned(),
            );
        }

        let link = element
            .href
            .as_deref()
            .and_then(|href| Url::parse(href).ok())
            .filter(|url| matches!(url.scheme(), "http" | "https"));

        if let Some(url) = &link
            && let Err(message) = self.permit(url).await
        {
            return Stepped::Refused(message);
        }

        if link.is_some()
            && let Err(message) = self.pace().await
        {
            return Stepped::Refused(message);
        }

        let before = browser.current_url().await;

        match browser.click(&element.ref_id).await {
            Ok(after) if before.as_deref() == Some(after.as_str()) => Stepped::Pass,
            Ok(after) => self.landed(browser, &after).await,
            Err(message) => Stepped::Fail(message),
        }
    }

    async fn expect_text(&self, needle: &str) -> Stepped {
        let browser = match self.browser() {
            Ok(browser) => browser,
            Err(stepped) => return stepped,
        };

        match browser.snapshot().await {
            Ok(snapshot)
                if snapshot
                    .text
                    .to_lowercase()
                    .contains(&needle.to_lowercase()) =>
            {
                Stepped::Pass
            }
            Ok(_) => Stepped::Fail("the page does not contain the text".to_owned()),
            Err(message) => Stepped::Fail(message),
        }
    }
}

/// The element one of whose names equals `wanted`, else the first that contains it, ignoring case
fn find(
    elements: &[crate::stages::study::browser::ElementInfo],
    wanted: &str,
    names: impl Fn(&crate::stages::study::browser::ElementInfo) -> Vec<String>,
) -> Option<crate::stages::study::browser::ElementInfo> {
    let wanted = wanted.trim().to_lowercase();
    let matching = |exact: bool| {
        elements.iter().find(|element| {
            names(element).iter().any(|name| {
                let name = name.trim().to_lowercase();

                !name.is_empty()
                    && if exact {
                        name == wanted
                    } else {
                        name.contains(&wanted)
                    }
            })
        })
    };

    matching(true).or_else(|| matching(false)).cloned()
}

const fn skipped(reason: String) -> Side {
    Side {
        outcome: Outcome::Skipped,
        reason: Some(reason),
        failure: None,
    }
}
