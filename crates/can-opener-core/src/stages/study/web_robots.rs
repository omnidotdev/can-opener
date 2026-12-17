//! robots.txt evaluation for web study, fetched once per origin and cached
//!
//! A robots.txt that answers 5xx blocks everything on that origin; one that answers 4xx or is
//! unreachable allows everything. The rule evaluator is Scout's

use std::collections::HashMap;
use std::time::Duration;

use tokio::sync::Mutex;
use url::Url;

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

/// robots.txt answers per origin
pub struct RobotsCache {
    client: reqwest::Client,
    cache: Mutex<HashMap<String, Robots>>,
}

/// HTTP client for logged-out fetches during web study
///
/// # Errors
///
/// Returns [`crate::Error::Http`] when the client cannot be built
pub fn http_client() -> crate::Result<reqwest::Client> {
    Ok(reqwest::Client::builder()
        .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
        .timeout(TIMEOUT)
        .build()?)
}

impl RobotsCache {
    /// A cache that fetches with `client`
    #[must_use]
    pub fn new(client: reqwest::Client) -> Self {
        Self {
            client,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Whether robots.txt lets Can-Opener fetch `url` (path and query)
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
        let mut cache = self.cache.lock().await;

        if !cache.contains_key(&origin) {
            let robots = self.fetch(url).await;

            cache.insert(origin.clone(), robots);
        }

        let mut path = url.path().to_owned();

        if let Some(query) = url.query() {
            path.push('?');
            path.push_str(query);
        }

        match cache.get(&origin) {
            Some(Robots::AllowAll) | None => true,
            Some(Robots::DenyAll) => false,
            Some(Robots::Rules(text)) => robots_allows(text, &path),
        }
    }

    async fn fetch(&self, url: &Url) -> Robots {
        let Ok(robots_url) = url.join("/robots.txt") else {
            return Robots::AllowAll;
        };
        let Ok(mut response) = self.client.get(robots_url).send().await else {
            return Robots::AllowAll;
        };
        let status = response.status();

        if status.is_server_error() {
            return Robots::DenyAll;
        }

        if !status.is_success() {
            return Robots::AllowAll;
        }

        let mut body = Vec::new();

        loop {
            match response.chunk().await {
                Ok(Some(chunk)) => {
                    body.extend_from_slice(&chunk);

                    if body.len() > MAX_ROBOTS_BYTES {
                        // An oversized robots.txt cannot be read in full, so stay out
                        return Robots::DenyAll;
                    }
                }
                Ok(None) => break,
                Err(_) => return Robots::DenyAll,
            }
        }

        Robots::Rules(String::from_utf8_lossy(&body).into_owned())
    }
}

#[cfg(test)]
mod tests {
    use url::Url;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use super::{RobotsCache, http_client};

    fn cache() -> RobotsCache {
        RobotsCache::new(http_client().unwrap())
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

        let robots = cache();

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

        let robots = cache();

        assert!(!robots.allows(&at(&broken, "/")).await);
        assert!(robots.allows(&at(&missing, "/anything")).await);
    }
}
