//! HTTP for the original: a small client behind a trait, so tests use fakes

use std::time::Duration;

use regex::Regex;
use url::Url;

use crate::stages::scenario::is_bodyless;

/// Longest response read, in bytes
const MAX_BODY: usize = 1024 * 1024;

/// Per-request timeout
const TIMEOUT: Duration = Duration::from_secs(30);

/// A request for the original
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// Method in capitals
    pub method: String,
    /// Full URL
    pub url: Url,
    /// JSON body
    pub body: Option<serde_json::Value>,
}

/// What came back
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// Status code
    pub status: u16,
    /// Body as text, cut at 1 MB
    pub body: String,
}

/// Sends requests to the original
#[async_trait::async_trait]
pub trait HttpClient: Send + Sync {
    /// Send one request
    ///
    /// # Errors
    ///
    /// Returns a short message when the request failed
    async fn send(&self, request: &HttpRequest) -> Result<HttpResponse, String>;
}

/// The production client: a 30 s timeout and no redirects
///
/// A 3xx answer is reported as its status, so a spec that says "302" can be checked, and the
/// client never leaves the page the guards approved (a hop could reach a path robots.txt or the
/// path rules refuse)
pub struct ReqwestHttp {
    client: reqwest::Client,
}

impl ReqwestHttp {
    /// A client that follows no redirects
    ///
    /// # Errors
    ///
    /// Returns [`crate::Error::Http`] when the client cannot be built
    pub fn new() -> crate::Result<Self> {
        let client = reqwest::Client::builder()
            .user_agent(concat!("can-opener/", env!("CARGO_PKG_VERSION")))
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::none())
            .build()?;

        Ok(Self { client })
    }
}

#[async_trait::async_trait]
impl HttpClient for ReqwestHttp {
    async fn send(&self, request: &HttpRequest) -> Result<HttpResponse, String> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|_| "unsupported method".to_owned())?;
        let mut builder = self.client.request(method, request.url.clone());

        // A GET or HEAD carries no body, the same as on the rebuild side
        if let Some(body) = &request.body
            && !is_bodyless(&request.method)
        {
            builder = builder.json(body);
        }

        let mut response = builder.send().await.map_err(|err| short_error(&err))?;
        let status = response.status().as_u16();
        let mut body = Vec::new();

        while let Some(chunk) = response.chunk().await.map_err(|err| short_error(&err))? {
            body.extend_from_slice(&chunk);

            if body.len() > MAX_BODY {
                body.truncate(MAX_BODY);

                break;
            }
        }

        Ok(HttpResponse {
            status,
            body: String::from_utf8_lossy(&body).into_owned(),
        })
    }
}

fn short_error(err: &reqwest::Error) -> String {
    if err.is_timeout() {
        "the request timed out".to_owned()
    } else if err.is_connect() {
        "the connection failed".to_owned()
    } else {
        "the request failed".to_owned()
    }
}

/// Whether `body` has `key` as an object key, found as `"key":` (the same check the sandbox runs
/// on the rebuild's responses, so both sides agree)
#[must_use]
pub fn key_present(body: &str, key: &str) -> bool {
    Regex::new(&format!(r#""{}"\s*:"#, regex::escape(key))).is_ok_and(|re| re.is_match(body))
}

/// Why a response does not meet a step, if it does not
#[must_use]
pub fn mismatch(status: u16, body: &str, expect_status: u16, keys: &[String]) -> Option<String> {
    if status != expect_status {
        return Some(format!("expected status {expect_status}, got {status}"));
    }

    let missing: Vec<&str> = keys
        .iter()
        .filter(|key| !key_present(body, key))
        .map(String::as_str)
        .collect();

    (!missing.is_empty()).then(|| format!("the response lacks the key(s) {}", missing.join(", ")))
}

#[cfg(test)]
mod tests {
    use super::{key_present, mismatch};

    #[test]
    fn keys_are_found_as_object_keys() {
        assert!(key_present(r#"{"id": 1, "name":"x"}"#, "id"));
        assert!(key_present(r#"[{"name":"x"}]"#, "name"));
        assert!(!key_present(r#"{"title":"id"}"#, "id"));
        assert!(!key_present("not json", "id"));
    }

    #[test]
    fn mismatches_name_the_status_or_the_keys() {
        assert_eq!(
            mismatch(500, "", 201, &[]).unwrap(),
            "expected status 201, got 500"
        );
        assert!(
            mismatch(200, r#"{"a":1}"#, 200, &["a".to_owned(), "b".to_owned()])
                .unwrap()
                .contains('b')
        );
        assert!(mismatch(200, r#"{"a":1}"#, 200, &["a".to_owned()]).is_none());
    }
}
