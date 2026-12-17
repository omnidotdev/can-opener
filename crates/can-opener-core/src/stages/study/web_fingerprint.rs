//! Deterministic web stack fingerprinting from response headers, cookies, and page markup
//!
//! Runs before the Study agent. Fetches the start page logged out, honoring robots.txt, and
//! reports what the headers and markup give away. Framework names are public tools, so they are
//! named plainly

use std::sync::LazyLock;

use regex::Regex;
use url::Url;

use super::stack_detect::{StackFact, render_markdown as render_table};
use super::web_robots::RobotsCache;
use crate::Result;

/// Largest page body read
const MAX_PAGE_BYTES: usize = 1024 * 1024;

static GENERATOR: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)<meta\s[^>]*name\s*=\s*["']generator["'][^>]*content\s*=\s*["']([^"']+)["']"#,
    )
    .expect("generator pattern is valid")
});

static GENERATOR_REVERSED: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r#"(?is)<meta\s[^>]*content\s*=\s*["']([^"']+)["'][^>]*name\s*=\s*["']generator["']"#,
    )
    .expect("generator pattern is valid")
});

static CRA_BUNDLE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"/static/js/main\.[0-9a-zA-Z]+(?:\.chunk)?\.js").expect("bundle pattern is valid")
});

static CSRF_META: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)<meta\s[^>]*name\s*=\s*["']csrf-token["']"#).expect("csrf pattern is valid")
});

/// Fingerprint the page at `url`
///
/// Returns no facts when robots.txt blocks the page or the page cannot be fetched; the browser
/// run reports a dead site on its own
///
/// # Errors
///
/// Never fails today; the result type leaves room for fetch errors worth surfacing
pub async fn fingerprint(
    client: &reqwest::Client,
    robots: &RobotsCache,
    url: &Url,
) -> Result<Vec<StackFact>> {
    if !robots.allows(url).await {
        return Ok(Vec::new());
    }

    let Ok(mut response) = client.get(url.clone()).send().await else {
        return Ok(Vec::new());
    };

    let headers: Vec<(String, String)> = response
        .headers()
        .iter()
        .map(|(name, value)| {
            (
                name.as_str().to_ascii_lowercase(),
                String::from_utf8_lossy(value.as_bytes()).into_owned(),
            )
        })
        .collect();

    let mut body = Vec::new();

    while let Ok(Some(chunk)) = response.chunk().await {
        body.extend_from_slice(&chunk);

        if body.len() >= MAX_PAGE_BYTES {
            body.truncate(MAX_PAGE_BYTES);

            break;
        }
    }

    Ok(analyze(&headers, &String::from_utf8_lossy(&body)))
}

/// Facts from lowercase header names with their values, and the page HTML
///
/// Only `set-cookie` is looked at for cookies: the names are matched, the values never read
#[must_use]
pub fn analyze(headers: &[(String, String)], html: &str) -> Vec<StackFact> {
    let mut facts = Vec::new();
    let cookies: Vec<String> = headers
        .iter()
        .filter(|(key, _)| key == "set-cookie")
        .filter_map(|(_, value)| value.split(['=', ';']).next())
        .map(|name| name.trim().to_ascii_lowercase())
        .collect();

    header_facts(&mut facts, headers);
    markup_facts(&mut facts, html, &cookies);

    facts
}

fn header_facts(facts: &mut Vec<StackFact>, headers: &[(String, String)]) {
    let header = |name: &str| {
        headers
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.as_str())
    };
    let has_prefix = |prefix: &str| headers.iter().any(|(key, _)| key.starts_with(prefix));

    if let Some(server) = header("server") {
        add(facts, "runtime", &clip(server), 0.7, "server header");
    }

    if let Some(powered) = header("x-powered-by") {
        let value = clip(powered);

        if value.to_ascii_lowercase().starts_with("php") {
            add(facts, "language", "PHP", 0.8, "x-powered-by header");
        } else if value.to_ascii_lowercase().starts_with("express") {
            add(facts, "framework", "Express", 0.8, "x-powered-by header");
        } else if value.to_ascii_lowercase().starts_with("next.js") {
            add(facts, "framework", "Next.js", 0.9, "x-powered-by header");
        } else {
            add(facts, "runtime", &value, 0.6, "x-powered-by header");
        }
    }

    if has_prefix("x-vercel-") {
        add(facts, "deploy", "Vercel", 0.9, "x-vercel-* headers");
    }

    if has_prefix("x-nf-") {
        add(facts, "deploy", "Netlify", 0.9, "x-nf-* headers");
    }

    if header("cf-ray").is_some() {
        add(facts, "deploy", "Cloudflare", 0.8, "cf-ray header");
    }

    if let Some(via) = header("via") {
        if via.to_ascii_lowercase().contains("cloudfront") {
            add(facts, "deploy", "CloudFront", 0.8, "via header");
        } else {
            add(
                facts,
                "deploy",
                &format!("Proxy ({})", clip(via)),
                0.4,
                "via header",
            );
        }
    }
}

fn markup_facts(facts: &mut Vec<StackFact>, html: &str, cookies: &[String]) {
    let lower = html.to_ascii_lowercase();
    let has = |needle: &str| lower.contains(needle);
    let generator = GENERATOR
        .captures(html)
        .or_else(|| GENERATOR_REVERSED.captures(html))
        .map(|caps| clip(&caps[1]));

    if let Some(generator) = &generator {
        if generator.to_ascii_lowercase().starts_with("wordpress") {
            add(facts, "framework", "WordPress", 0.95, "meta generator tag");
            add(facts, "language", "PHP", 0.7, "WordPress site");
        } else {
            add(facts, "framework", generator, 0.8, "meta generator tag");
        }
    }

    if has("/_next/") || has("__next_data__") {
        add(
            facts,
            "framework",
            "Next.js",
            0.9,
            "/_next/ assets or __NEXT_DATA__",
        );
        add(facts, "framework", "React", 0.8, "Next.js site");
    }

    if has("/_nuxt/") {
        add(facts, "framework", "Nuxt", 0.9, "/_nuxt/ assets");
        add(facts, "framework", "Vue", 0.7, "Nuxt site");
    }

    if has("__remix") || has("window.__remixcontext") {
        add(facts, "framework", "Remix", 0.85, "__remix markers");
        add(facts, "framework", "React", 0.8, "Remix site");
    }

    if has("data-reactroot") || has("react-dom") {
        add(
            facts,
            "framework",
            "React",
            0.6,
            "data-reactroot or react-dom markers",
        );
    }

    if has("ng-version") {
        add(facts, "framework", "Angular", 0.9, "ng-version attribute");
    }

    if has("/_app/immutable/") || has("data-svelte") {
        add(
            facts,
            "framework",
            "SvelteKit",
            0.85,
            "/_app/immutable/ assets or data-svelte",
        );
    }

    if has("/wp-content/") {
        add(facts, "framework", "WordPress", 0.9, "/wp-content/ assets");
        add(facts, "language", "PHP", 0.7, "WordPress site");
    }

    if has("data-turbo") || (CSRF_META.is_match(html) && has("rails-ujs")) {
        add(
            facts,
            "framework",
            "Rails",
            0.7,
            "turbo or rails-ujs markers",
        );
        add(facts, "language", "Ruby", 0.6, "Rails site");
    }

    if cookies.iter().any(|name| name == "laravel_session") {
        add(facts, "framework", "Laravel", 0.9, "laravel_session cookie");
        add(facts, "language", "PHP", 0.8, "Laravel site");
    }

    if cookies.iter().any(|name| name == "csrftoken") {
        add(facts, "framework", "Django", 0.7, "csrftoken cookie");
        add(facts, "language", "Python", 0.6, "Django site");
    }

    if has("astro-island") {
        add(facts, "framework", "Astro", 0.9, "astro-island element");
    }

    if CRA_BUNDLE.is_match(html) {
        add(
            facts,
            "framework",
            "Create React App",
            0.8,
            "/static/js/main.*.js bundle",
        );
        add(facts, "framework", "React", 0.8, "Create React App site");
    }
}

/// Add a fact, merging with an equal one by keeping the higher confidence and both evidences
fn add(facts: &mut Vec<StackFact>, component: &str, value: &str, confidence: f32, evidence: &str) {
    if let Some(existing) = facts
        .iter_mut()
        .find(|fact| fact.component == component && fact.value.eq_ignore_ascii_case(value))
    {
        if confidence > existing.confidence {
            existing.confidence = confidence;
        }

        if !existing.evidence.contains(evidence) {
            existing.evidence = format!("{}; {evidence}", existing.evidence);
        }

        return;
    }

    facts.push(StackFact {
        component: component.to_owned(),
        value: value.to_owned(),
        confidence,
        evidence: evidence.to_owned(),
    });
}

/// A header or tag value cut to a sane length
fn clip(value: &str) -> String {
    value.trim().chars().take(80).collect()
}

/// Render facts as the Markdown for `05-stack.md`
#[must_use]
pub fn render_markdown(facts: &[StackFact]) -> String {
    render_table(facts)
        .replace(
            "Detected from manifests and lockfiles in the source tree.",
            "Detected from response headers, cookies, and page markup.",
        )
        .replace(
            "No stack facts were detected from manifests or lockfiles.",
            "No stack facts were detected from headers, cookies, or page markup.",
        )
}

#[cfg(test)]
mod tests {
    use wiremock::matchers::path;
    use wiremock::{Mock, MockServer, ResponseTemplate};

    use url::Url;

    use super::{analyze, fingerprint, render_markdown};
    use crate::stages::study::web_robots::{RobotsCache, http_client};
    use crate::stages::study::web_tools::NavGuard;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
            .collect()
    }

    fn values(facts: &[super::StackFact]) -> Vec<String> {
        facts
            .iter()
            .map(|f| format!("{}:{}", f.component, f.value))
            .collect()
    }

    #[test]
    fn headers_name_server_and_host() {
        let facts = analyze(
            &headers(&[
                ("server", "nginx/1.25"),
                ("x-powered-by", "Express"),
                ("x-vercel-id", "iad1::abc"),
                ("cf-ray", "123-IAD"),
                ("x-nf-request-id", "r"),
                ("via", "1.1 abc.cloudfront.net (CloudFront)"),
            ]),
            "",
        );
        let found = values(&facts);

        for expected in [
            "runtime:nginx/1.25",
            "framework:Express",
            "deploy:Vercel",
            "deploy:Cloudflare",
            "deploy:Netlify",
            "deploy:CloudFront",
        ] {
            assert!(
                found.contains(&expected.to_owned()),
                "{expected} in {found:?}"
            );
        }
    }

    #[test]
    fn markup_names_frameworks() {
        let cases: [(&str, &str); 9] = [
            (
                "<script id=\"__NEXT_DATA__\">{}</script>",
                "framework:Next.js",
            ),
            (
                "<script src=\"/_nuxt/entry.js\"></script>",
                "framework:Nuxt",
            ),
            (
                "<script>window.__remixContext = {}</script>",
                "framework:Remix",
            ),
            ("<div ng-version=\"17.0.0\"></div>", "framework:Angular"),
            (
                "<link href=\"/_app/immutable/a.css\">",
                "framework:SvelteKit",
            ),
            (
                "<link href=\"/wp-content/themes/a.css\">",
                "framework:WordPress",
            ),
            ("<astro-island uid=\"1\"></astro-island>", "framework:Astro"),
            (
                "<script src=\"/static/js/main.4f2a1b.js\"></script>",
                "framework:Create React App",
            ),
            ("<div data-reactroot=\"\"></div>", "framework:React"),
        ];

        for (html, expected) in cases {
            let found = values(&analyze(&[], html));

            assert!(
                found.contains(&expected.to_owned()),
                "{expected} in {found:?} for {html}"
            );
        }
    }

    #[test]
    fn rails_needs_turbo_or_both_csrf_and_ujs() {
        assert!(
            values(&analyze(&[], "<body data-turbo=\"true\">"))
                .contains(&"framework:Rails".to_owned())
        );
        assert!(
            values(&analyze(
                &[],
                "<meta name=\"csrf-token\" content=\"x\"><script src=\"rails-ujs.js\"></script>"
            ))
            .contains(&"framework:Rails".to_owned())
        );
        assert!(
            !values(&analyze(&[], "<meta name=\"csrf-token\" content=\"x\">"))
                .contains(&"framework:Rails".to_owned())
        );
    }

    #[test]
    fn cookies_name_backends_without_reading_values() {
        let facts = analyze(
            &headers(&[
                ("set-cookie", "laravel_session=secretvalue; path=/"),
                ("set-cookie", "csrftoken=abc; Max-Age=3"),
            ]),
            "",
        );
        let found = values(&facts);

        assert!(found.contains(&"framework:Laravel".to_owned()));
        assert!(found.contains(&"framework:Django".to_owned()));
        assert!(found.contains(&"language:PHP".to_owned()));
        assert!(
            !serde_json::to_string(&facts)
                .unwrap()
                .contains("secretvalue")
        );
    }

    #[test]
    fn generator_meta_merges_with_markup_evidence() {
        let facts = analyze(
            &[],
            "<meta name=\"generator\" content=\"WordPress 6.4\"><link href=\"/wp-content/x.css\">",
        );
        let wordpress: Vec<_> = facts.iter().filter(|f| f.value == "WordPress").collect();

        assert_eq!(wordpress.len(), 1);
        assert!(wordpress[0].confidence >= 0.95);
        assert!(wordpress[0].evidence.contains("wp-content"));

        let other = analyze(&[], "<meta content=\"Hugo 0.120\" name=\"generator\">");

        assert!(values(&other).contains(&"framework:Hugo 0.120".to_owned()));
    }

    #[test]
    fn plain_page_has_no_facts_and_renders_a_note() {
        let facts = analyze(&[], "<html><body>hello</body></html>");

        assert_eq!(facts.len(), 0);
        assert!(render_markdown(&facts).contains("headers, cookies, or page markup"));

        let table = render_markdown(&analyze(&headers(&[("server", "nginx")]), ""));

        assert!(table.contains("response headers"));
        assert!(table.contains("| runtime | nginx |"));
    }

    #[tokio::test]
    async fn fetches_the_page_and_respects_robots() {
        let server = MockServer::start().await;

        Mock::given(path("/robots.txt"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("User-agent: *\nDisallow: /closed\n"),
            )
            .mount(&server)
            .await;
        Mock::given(path("/"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("server", "caddy")
                    .set_body_string("<script src=\"/_next/static/a.js\"></script>"),
            )
            .mount(&server)
            .await;
        Mock::given(path("/closed"))
            .respond_with(
                ResponseTemplate::new(200).set_body_string("<div ng-version=\"1\"></div>"),
            )
            .expect(0)
            .mount(&server)
            .await;

        let guard = NavGuard::new(&Url::parse(&server.uri()).unwrap()).unwrap();
        let client = http_client(&guard).unwrap();
        let robots = RobotsCache::new(client.clone());
        let open = url::Url::parse(&server.uri()).unwrap();
        let facts = fingerprint(&client, &robots, &open).await.unwrap();

        assert!(values(&facts).contains(&"framework:Next.js".to_owned()));
        assert!(values(&facts).contains(&"runtime:caddy".to_owned()));

        let closed = open.join("/closed").unwrap();

        assert_eq!(
            fingerprint(&client, &robots, &closed).await.unwrap().len(),
            0
        );
    }

    #[tokio::test]
    async fn redirects_into_blocked_paths_yield_no_facts() {
        let server = MockServer::start().await;

        Mock::given(path("/"))
            .respond_with(ResponseTemplate::new(302).insert_header("location", "/login"))
            .mount(&server)
            .await;
        Mock::given(path("/login"))
            .respond_with(
                ResponseTemplate::new(200)
                    .insert_header("server", "caddy")
                    .set_body_string("<script src=\"/_next/static/a.js\"></script>"),
            )
            .expect(0)
            .mount(&server)
            .await;

        let open = Url::parse(&server.uri()).unwrap();
        let guard = NavGuard::new(&open).unwrap();
        let client = http_client(&guard).unwrap();
        let robots = RobotsCache::new(client.clone());

        assert_eq!(fingerprint(&client, &robots, &open).await.unwrap().len(), 0);
    }
}
