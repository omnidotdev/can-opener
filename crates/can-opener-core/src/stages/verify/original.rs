//! Running scenarios against the original, logged out, under the rules Study follows
//!
//! Every request and navigation passes the same guards as Study: the original's registrable
//! domain only, no login, sign-up, payment, or account paths, robots.txt honored, and at most one
//! request or navigation per second. Only GET requests are sent; a scenario with any other
//! method, or marked rebuild-only, is skipped. Nothing seen here ever reaches the Build agent

use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Mutex;
use tokio::time::Instant;
use url::Url;

use super::http::{HttpClient, HttpRequest, mismatch};
use super::{Failure, Outcome, Side};
use crate::stages::scenario::{Scenario, Step};
use crate::stages::study::browser::BrowserSession;
use crate::stages::study::web_robots::RobotsCache;
use crate::stages::study::web_tools::{NavGuard, sensitive_field};

/// Time between requests and navigations
const INTERVAL: Duration = Duration::from_secs(1);

/// The original app, reachable only through the guards
pub struct OriginalSide {
    base: Url,
    guard: NavGuard,
    robots: RobotsCache,
    http: Arc<dyn HttpClient>,
    browser: Option<Arc<dyn BrowserSession>>,
    interval: Duration,
    last_request: Mutex<Option<Instant>>,
    last_good: StdMutex<Option<Url>>,
}

enum Stepped {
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
            reason: None,
            failure: None,
        }
    }

    async fn step(&self, step: &Step) -> Stepped {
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

                self.pace().await;

                match self
                    .http
                    .send(&HttpRequest {
                        method: method.clone(),
                        url,
                        body: body.clone(),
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
            Step::Fill { label, value } => self.fill(label, value).await,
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

    async fn pace(&self) {
        let mut last = self.last_request.lock().await;

        if let Some(at) = *last {
            let ready = at + self.interval;

            if ready > Instant::now() {
                tokio::time::sleep_until(ready).await;
            }
        }

        *last = Some(Instant::now());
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

        self.pace().await;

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

        if submit_like && (element.form_has_password || element.page_has_password) {
            return Stepped::Refused(
                "the page has a password field, so controls that could submit it are refused"
                    .to_owned(),
            );
        }

        if submit_like
            && let Some(action) = element
                .form_action
                .as_deref()
                .and_then(|action| Url::parse(action).ok())
            && let Err(message) = self.guard.check(&action)
        {
            return Stepped::Refused(format!("the control submits to {message}"));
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

        let navigates = submit_like || link.is_some();

        if navigates {
            self.pace().await;
        }

        let before = browser.current_url().await;

        match browser.click(&element.ref_id).await {
            Ok(after) if before.as_deref() == Some(after.as_str()) => Stepped::Pass,
            Ok(after) => self.landed(browser, &after).await,
            Err(message) => Stepped::Fail(message),
        }
    }

    async fn fill(&self, label: &str, value: &str) -> Stepped {
        let browser = match self.browser() {
            Ok(browser) => browser,
            Err(stepped) => return stepped,
        };
        let snapshot = match browser.snapshot().await {
            Ok(snapshot) => snapshot,
            Err(message) => return Stepped::Fail(message),
        };
        let Some(element) = find(&snapshot.elements, label, |e| {
            [
                e.label.as_deref(),
                e.name.as_deref(),
                e.id.as_deref(),
                Some(e.text.as_str()),
            ]
            .into_iter()
            .flatten()
            .map(str::to_owned)
            .collect()
        }) else {
            return Stepped::Fail("no field with that label is on the page".to_owned());
        };

        if let Some(reason) = sensitive_field(&element) {
            return Stepped::Refused(reason.to_owned());
        }

        match browser.type_text(&element.ref_id, value).await {
            Ok(()) => Stepped::Pass,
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
