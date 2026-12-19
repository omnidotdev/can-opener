//! robots.txt evaluation for web study, fetched once per origin and cached
//!
//! A robots.txt that answers 5xx, cannot be fetched (network error or timeout), or redirects
//! somewhere the navigation rules forbid blocks everything on that origin; one that answers 4xx
//! allows everything. The rule evaluator is Scout's

use std::collections::HashMap;
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use tokio::sync::Mutex;
use url::Url;

use super::web_tools::NavGuard;
use crate::stages::scout::robots_allows;

/// Largest robots.txt body read
const MAX_ROBOTS_BYTES: usize = 512 * 1024;

const TIMEOUT: Duration = Duration::from_secs(10);

/// What an origin's robots.txt says
#[derive(Debug, Clone)]
enum Robots {
    AllowAll,
    DenyAll,
    Rules(String),
}

/// One origin's slot, locked only while that origin's robots.txt is being fetched
type Slot = Arc<Mutex<Option<Robots>>>;

/// What one fetch attempt learned
enum Fetched {
    /// An answer that holds until the cache is dropped
    Definitive(Robots),
    /// A network error, timeout, or server error, which may pass
    Transient,
}

/// robots.txt answers per origin; clones share one cache
#[derive(Clone)]
pub struct RobotsCache {
    client: reqwest::Client,
    slots: Arc<StdMutex<HashMap<String, Slot>>>,
}

/// HTTP client for logged-out fetches during web study
///
/// Every redirect hop must pass the guard (domain and blocked paths), and at most five hops are
/// followed
///
/// # Errors
///
/// Returns [`crate::Error::Http`] when the client cannot be built
pub fn http_client(guard: &NavGuard) -> crate::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
        .timeout(TIMEOUT)
        .redirect(guard.redirect_policy())
        .build()?)
}

impl RobotsCache {
    /// A cache that fetches with `client`
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            slots: Arc::new(StdMutex::new(HashMap::new())),
        }
    }

    /// Whether robots.txt lets Can Opener fetch `url` (path and query)
    pub async fn allows(&self, url: &Url) -> bool {
        let Some(host) = url.host_str() else {
            return false;
        };
        let origin = format!(
            "{}://{}:{}",
            url.scheme(),
            host,
            url.port_or_known_default().unwrap_or(0)
        );
        let slot = {
            let Ok(mut slots) = self.slots.lock() else {
                return false;
            };

            Arc::clone(slots.entry(origin).or_default())
        };
        // Only this origin waits on its own fetch, and a second caller reuses the first answer
        let mut cached = slot.lock().await;
        let robots = match cached.as_ref() {
            Some(robots) => robots.clone(),
            None => match self.fetch_with_retry(url).await {
                Fetched::Definitive(robots) => {
                    *cached = Some(robots.clone());

                    robots
                }
                // Stay out for this check, but ask again next time
                Fetched::Transient => Robots::DenyAll,
            },
        };

        drop(cached);

        let mut path = url.path().to_owned();

        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }

        match robots {
            Robots::AllowAll => true,
            Robots::DenyAll => false,
            Robots::Rules(text) => robots_allows(&text, &path),
        }
    }

    async fn fetch_with_retry(&self, url: &Url) -> Fetched {
        match self.fetch(url).await {
            Fetched::Transient => self.fetch(url).await,
            done @ Fetched::Definitive(_) => done,
        }
    }

    async fn fetch(&self, url: &Url) -> Fetched {
        let Ok(robots_url) = url.join("/robots.txt") else {
            return Fetched::Definitive(Robots::DenyAll);
        };
        let mut response = match self.client.get(robots_url).send().await {
            Ok(response) => response,
            // A refused redirect (or a loop) will refuse again, so it is a lasting answer
            Err(err) if err.is_redirect() => return Fetched::Definitive(Robots::DenyAll),
            // A network error or timeout means robots.txt cannot be read, so stay out
            Err(_) => return Fetched::Transient,
        };
        let status = response.status();

        if status.is_server_error() {
            return Fetched::Transient;
        }

        if !status.is_success() {
            return Fetched::Definitive(Robots::AllowAll);
        }

        let mut body = Vec::new();

        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    body.extend_from_slice(&chunk);

                    if body.len() > MAX_ROBOTS_BYTES {
                        // An oversized robots.txt cannot be read in full, so stay out
                        return Fetched::Definitive(Robots::DenyAll);
                    }
                }
                Ok(None) => break,
                Err(_) => return Fetched::Transient,
            }
        }

        Fetched::Definitive(Robots::Rules(String::from_utf8_lossy(&body).into_owned()))
    }
}

#[cfg(test)]
mod tests {
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{RobotsCache, http_client};
    use crate::stages::study::web_tools::NavGuard;

    fn cache_for(server: &MockServer) -> RobotsCache {
        let guard = NavGuard::new(&Url::parse(&server.uri()).unwrap()).unwrap();

        RobotsCache::new(http_client(&guard).unwrap())
    }

    fn at(server: &MockServer, route: &str) -> Url {
        Url::parse(&format!("{}{route}", server.uri())).unwrap()
    }

    #[tokio::test]
    async fn rules_are_evaluated_and_fetched_once() {
        let server = MockServer::start().await;

        Mock::given(method("GET"))
            .and(path("/robots.txt"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("User-agent: *\nDisallow: /private\n"),
            )
            .expect(1)
            .mount(&server)
            .await;

        let robots = cache_for(&server);

        assert!(robots.allows(&at(&server, "/public")).await);
        assert!(!robots.allows(&at(&server, "/private/x?a=1")).await);
        assert!(robots.allows(&at(&server, "/other")).await);
    }

    #[tokio::test]
    async fn server_errors_deny_and_client_errors_allow() {
        let broken = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(ResponseTemplate::new(503))
            .mount(&broken)
            .await;

        let missing = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(ResponseTemplate::new(404))
            .mount(&missing)
            .await;

        let robots = RobotsCache::new(
            http_client(&NavGuard::new(&Url::parse("http://127.0.0.1/").unwrap()).unwrap())
                .unwrap(),
        );

        assert!(!robots.allows(&at(&broken, "/")).await);
        assert!(robots.allows(&at(&missing, "/anything")).await);
    }

    #[tokio::test]
    async fn transient_failures_are_retried_and_not_cached() {
        let server = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(2)
            .expect(2)
            .mount(&server)
            .await;
        Mock::given(path("/robots.txt"))
            .respond_with(ResponseTemplate::new(200).set_body_string("User-agent: *\nAllow: /\n"))
            .mount(&server)
            .await;

        let robots = cache_for(&server);

        // Both attempts of the first check hit the error, so it denies without caching
        assert!(!robots.allows(&at(&server, "/")).await);
        // The next check asks again and gets the real answer
        assert!(robots.allows(&at(&server, "/")).await);
    }

    #[tokio::test]
    async fn concurrent_checks_share_one_fetch() {
        let server = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_string("User-agent: *\nAllow: /\n")
                    .set_delay(std::time::Duration::from_millis(100)),
            )
            .expect(1)
            .mount(&server)
            .await;

        let robots = cache_for(&server);
        let (ua, ub, uc) = (at(&server, "/a"), at(&server, "/b"), at(&server, "/c"));
        let (a, b, c) = tokio::join!(robots.allows(&ua), robots.allows(&ub), robots.allows(&uc));

        assert!(a && b && c);
    }

    #[tokio::test]
    async fn unreachable_robots_denies_everything() {
        // Nothing listens on this port, so the fetch fails with a connection error
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();

        drop(listener);

        let url = Url::parse(&format!("http://127.0.0.1:{port}/")).unwrap();
        let robots = RobotsCache::new(http_client(&NavGuard::new(&url).unwrap()).unwrap());

        assert!(!robots.allows(&url).await);
    }

    #[tokio::test]
    async fn robots_redirects_are_guarded_and_capped() {
        let server = MockServer::start().await;

        // Same registrable host (127.0.0.1) but the redirect lands on a blocked path
        Mock::given(path("/robots.txt"))
            .respond_with(
                ResponseTemplate::new(302)
                    .insert_header("location", format!("{}/login", server.uri()).as_str()),
            )
            .mount(&server)
            .await;
        Mock::given(path("/login"))
            .respond_with(ResponseTemplate::new(200).set_body_string("User-agent: *\nAllow: /\n"))
            .expect(0)
            .mount(&server)
            .await;

        let robots = cache_for(&server);

        assert!(!robots.allows(&at(&server, "/")).await);

        // A loop of redirects ends at the cap and denies
        let looping = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/robots.txt"))
            .mount(&looping)
            .await;

        assert!(!cache_for(&looping).allows(&at(&looping, "/")).await);
    }
}
