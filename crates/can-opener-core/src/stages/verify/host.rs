//! Where the rebuilt app runs
//!
//! The app runs inside the build sandbox and nowhere else: the host never executes anything the
//! model wrote. The sandbox pauses its builder between commands (so the host can read the build
//! folder safely), which freezes a server, and its network is internal, so no port can be
//! published to the host. So the app lives for the length of one `exec`: a generated shell script
//! starts it in the background, waits for its health path, sends every request with `curl`
//! against `127.0.0.1` inside the container, checks the status and keys there, and stops the app
//! before the command ends. Only small facts come back (status, which keys were missing, a short
//! snippet of a failing response, the tail of the app's log)

use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde_json::Value;

use crate::Result;
use crate::sandbox::ExecResult;
use crate::stages::build::BuildSandbox;
use crate::stages::build::manifest::AppManifest;
use crate::stages::build::tools::RUN_TIMEOUT;

/// Seconds the app gets to answer its health path
const HEALTH_SECS: u64 = 60;

/// Largest script one `exec` carries, in bytes (a single argument may hold about 128 KB)
const MAX_SCRIPT: usize = 90_000;

/// Seconds each request may take, for the `exec` deadline
const REQUEST_SECS: u64 = 35;

/// Bytes of a failing response kept as a snippet
const SNIPPET_BYTES: usize = 400;

/// Bytes of importer and count output kept
const OUT_BYTES: usize = 2000;

/// One request the rebuilt app must answer
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostRequest {
    /// Method in capitals
    pub method: String,
    /// Path and query
    pub path: String,
    /// JSON body
    pub body: Option<Value>,
    /// Status the response must have
    pub expect_status: u16,
    /// Keys the response must hold
    pub expect_keys: Vec<String>,
}

/// What the rebuild answered
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostResponse {
    /// Status code, 0 when nothing answered
    pub status: u16,
    /// Expected keys the body lacked
    pub missing_keys: Vec<String>,
    /// The start of the body, kept only for a response that failed its step
    pub snippet: String,
}

/// How a run of the app went
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostState {
    /// The app came up and the requests ran
    Ran,
    /// The app did not answer its health path in time, or exited
    Down,
    /// The image has no `curl`, so nothing could be checked
    NoCurl,
}

/// The result of running groups of requests against the app
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRun {
    /// How the app run went
    pub state: HostState,
    /// One entry per request of each group, in order; `None` when it never ran
    pub groups: Vec<Vec<Option<HostResponse>>>,
    /// Tail of the app's log (the rebuild's own output)
    pub log: String,
}

/// What to run for the importer check
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImporterPlan {
    /// Command that loads `/sample`
    pub importer_cmd: String,
    /// Command that prints the stored record count
    pub count_cmd: Option<String>,
    /// Path whose JSON has a numeric `count`
    pub count_path: Option<String>,
}

/// What the importer run produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImporterRun {
    /// How the app run went
    pub state: HostState,
    /// Importer exit code, when it ran
    pub importer_exit: Option<i32>,
    /// Tail of the importer's output
    pub importer_out: String,
    /// Count command exit code, when it ran
    pub count_exit: Option<i32>,
    /// Output of the count command
    pub count_out: String,
    /// Status and body of the count path, when requested
    pub count_http: Option<(u16, String)>,
}

/// Runs the rebuilt app and talks to it
#[async_trait::async_trait]
pub trait RebuildHost: Send + Sync {
    /// Start the app and send each group of requests in order. A group is never split across two
    /// app runs, so its steps see each other's data
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox fails
    async fn run_http(
        &self,
        manifest: &AppManifest,
        groups: &[Vec<HostRequest>],
    ) -> Result<HttpRun>;

    /// Start the app, run the importer, then the count
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox fails
    async fn run_importer(
        &self,
        manifest: &AppManifest,
        plan: &ImporterPlan,
    ) -> Result<ImporterRun>;

    /// Run the stack's test command once
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox fails
    async fn run_tests(&self, command: &str) -> Result<ExecResult>;
}

/// The production host: scripts run in the sandbox
pub struct SandboxHost {
    sandbox: Arc<dyn BuildSandbox>,
}

impl SandboxHost {
    /// A host that runs everything in `sandbox`
    #[must_use]
    pub fn new(sandbox: Arc<dyn BuildSandbox>) -> Self {
        Self { sandbox }
    }
}

#[async_trait::async_trait]
impl RebuildHost for SandboxHost {
    async fn run_http(
        &self,
        manifest: &AppManifest,
        groups: &[Vec<HostRequest>],
    ) -> Result<HttpRun> {
        let mut run = HttpRun {
            state: HostState::Ran,
            groups: Vec::new(),
            log: String::new(),
        };

        for chunk in chunks(manifest, groups) {
            let requests: usize = chunk.iter().map(Vec::len).sum();
            let script = http_script(manifest, &chunk);
            let secs = (HEALTH_SECS + REQUEST_SECS * requests as u64).min(RUN_TIMEOUT.as_secs());
            let out = self
                .sandbox
                .exec(&script, Duration::from_secs(secs))
                .await?;
            let part = parse_http(&out.stdout, &chunk);

            run.log = part.log;
            run.groups.extend(part.groups);

            if part.state != HostState::Ran {
                run.state = part.state;

                // Whatever follows would hit the same wall
                let rest = groups.len() - run.groups.len();

                run.groups.extend(
                    groups[groups.len() - rest..]
                        .iter()
                        .map(|group| vec![None; group.len()]),
                );

                break;
            }
        }

        Ok(run)
    }

    async fn run_importer(
        &self,
        manifest: &AppManifest,
        plan: &ImporterPlan,
    ) -> Result<ImporterRun> {
        let out = self
            .sandbox
            .exec(&importer_script(manifest, plan), RUN_TIMEOUT)
            .await?;

        Ok(parse_importer(&out.stdout))
    }

    async fn run_tests(&self, command: &str) -> Result<ExecResult> {
        self.sandbox.exec(command, RUN_TIMEOUT).await
    }
}

/// Split the groups into runs whose scripts fit one command
fn chunks(manifest: &AppManifest, groups: &[Vec<HostRequest>]) -> Vec<Vec<Vec<HostRequest>>> {
    let mut out: Vec<Vec<Vec<HostRequest>>> = Vec::new();
    let mut current: Vec<Vec<HostRequest>> = Vec::new();

    for group in groups {
        current.push(group.clone());

        if current.len() > 1 && http_script(manifest, &current).len() > MAX_SCRIPT {
            let last = current.pop().expect("a group was just pushed");

            out.push(std::mem::take(&mut current));
            current.push(last);
        }
    }

    if !current.is_empty() || groups.is_empty() {
        out.push(current);
    }

    out
}

/// Single-quote `text` for `sh`
fn quote(text: &str) -> String {
    format!("'{}'", text.replace('\'', r"'\''"))
}

fn b64(text: &str) -> String {
    STANDARD.encode(text.as_bytes())
}

fn decode(text: &str) -> String {
    STANDARD
        .decode(text.trim())
        .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        .unwrap_or_default()
}

/// Everything up to the point where the app answers its health path (or the script has printed
/// `@@DOWN`). Opens an `if` that [`epilogue`] closes
fn prelude(manifest: &AppManifest) -> String {
    let base = format!("http://127.0.0.1:{}", manifest.port);
    let mut script = String::new();

    let _ = write!(
        script,
        "cd /work || exit 0\n\
         if ! command -v curl >/dev/null 2>&1; then echo '@@NOCURL'; exit 0; fi\n\
         printf '%s' {start} | base64 -d > /tmp/co-start.sh\n\
         CO_APP_RUN=1 sh /tmp/co-start.sh > /tmp/co-app.log 2>&1 &\n\
         APP=$!\n\
         up=0; n=0\n\
         while [ \"$n\" -lt {HEALTH_SECS} ]; do\n\
         if curl -s -f -m 3 -o /dev/null {health}; then up=1; break; fi\n\
         if ! kill -0 \"$APP\" 2>/dev/null; then break; fi\n\
         sleep 1; n=$((n+1))\n\
         done\n\
         if [ \"$up\" != 1 ]; then echo '@@DOWN'; else\n",
        start = quote(&b64(&manifest.start_cmd)),
        health = quote(&format!("{base}{}", manifest.health_path)),
    );

    script
}

const fn epilogue() -> &'static str {
    "fi\n\
     echo '@@LOG'; tail -c 3000 /tmp/co-app.log | base64 | tr -d '\\n'; echo\n\
     for d in /proc/[0-9]*; do\n\
     if tr '\\0' '\\n' < \"$d/environ\" 2>/dev/null | grep -qx 'CO_APP_RUN=1'; then kill -9 \"${d#/proc/}\" 2>/dev/null; fi\n\
     done\n\
     echo '@@END'\n"
}

/// The script for [`RebuildHost::run_http`]
pub(super) fn http_script(manifest: &AppManifest, groups: &[Vec<HostRequest>]) -> String {
    let base = format!("http://127.0.0.1:{}", manifest.port);
    let mut script = prelude(manifest);

    for (g, group) in groups.iter().enumerate() {
        for (r, request) in group.iter().enumerate() {
            let _ = writeln!(script, "rm -f /tmp/co-res /tmp/co-req");

            let mut curl = format!(
                "curl -s -m 30 -X {} -o /tmp/co-res -w '%{{http_code}}'",
                quote(&request.method)
            );

            if let Some(body) = &request.body {
                let _ = writeln!(
                    script,
                    "printf '%s' {} | base64 -d > /tmp/co-req",
                    quote(&b64(&body.to_string()))
                );
                curl.push_str(" -H 'content-type: application/json' --data-binary @/tmp/co-req");
            }

            let _ = writeln!(
                script,
                "code=$({curl} {}) || code=000",
                quote(&format!("{base}{}", request.path))
            );
            script.push_str("flags=''\n");

            for key in &request.expect_keys {
                let _ = writeln!(
                    script,
                    "if grep -Eq {} /tmp/co-res 2>/dev/null; then flags=\"${{flags}}1\"; else flags=\"${{flags}}0\"; fi",
                    quote(&format!("\"{key}\"[[:space:]]*:"))
                );
            }

            let _ = write!(
                script,
                "snip=''\n\
                 ok=1; [ \"$code\" = {status} ] || ok=0\n\
                 case \"$flags\" in *0*) ok=0;; esac\n\
                 if [ \"$ok\" = 0 ]; then snip=$(head -c {SNIPPET_BYTES} /tmp/co-res 2>/dev/null | base64 | tr -d '\\n'); fi\n\
                 echo \"@@R {g} {r} $code ${{flags:--}} $snip\"\n",
                status = request.expect_status,
            );
        }
    }

    script.push_str(epilogue());

    script
}

/// Read the output of [`http_script`]
pub(super) fn parse_http(stdout: &str, groups: &[Vec<HostRequest>]) -> HttpRun {
    let mut run = HttpRun {
        state: HostState::Ran,
        groups: groups.iter().map(|g| vec![None; g.len()]).collect(),
        log: String::new(),
    };
    let mut lines = stdout.lines();

    while let Some(line) = lines.next() {
        let line = line.trim();

        if line == "@@NOCURL" {
            run.state = HostState::NoCurl;
        } else if line == "@@DOWN" {
            run.state = HostState::Down;
        } else if line == "@@LOG" {
            run.log = lines.next().map(decode).unwrap_or_default();
        } else if let Some(rest) = line.strip_prefix("@@R ") {
            let mut parts = rest.split_whitespace();
            let (Some(g), Some(r), Some(code), Some(flags)) = (
                parts.next().and_then(|v| v.parse::<usize>().ok()),
                parts.next().and_then(|v| v.parse::<usize>().ok()),
                parts.next().and_then(|v| v.parse::<u16>().ok()),
                parts.next(),
            ) else {
                continue;
            };
            let snippet = parts.next().map(decode).unwrap_or_default();
            let Some(request) = groups.get(g).and_then(|group| group.get(r)) else {
                continue;
            };
            let missing_keys = request
                .expect_keys
                .iter()
                .zip(flags.chars().chain(std::iter::repeat('0')))
                .filter(|(_, flag)| *flag != '1')
                .map(|(key, _)| key.clone())
                .collect();

            run.groups[g][r] = Some(HostResponse {
                status: code,
                missing_keys,
                snippet,
            });
        }
    }

    run
}

/// The script for [`RebuildHost::run_importer`]
pub(super) fn importer_script(manifest: &AppManifest, plan: &ImporterPlan) -> String {
    let base = format!("http://127.0.0.1:{}", manifest.port);
    let mut script = prelude(manifest);

    let _ = write!(
        script,
        "export SAMPLE_DIR=/sample\n\
         sh -c \"$(printf '%s' {} | base64 -d)\" > /tmp/co-imp.out 2>&1\n\
         echo \"@@IMP $? $(tail -c {OUT_BYTES} /tmp/co-imp.out | base64 | tr -d '\\n')\"\n",
        quote(&b64(&plan.importer_cmd)),
    );

    if let Some(count) = &plan.count_cmd {
        let _ = write!(
            script,
            "sh -c \"$(printf '%s' {} | base64 -d)\" > /tmp/co-cnt.out 2>&1\n\
             echo \"@@CNT $? $(tail -c {OUT_BYTES} /tmp/co-cnt.out | base64 | tr -d '\\n')\"\n",
            quote(&b64(count)),
        );
    }

    if let Some(path) = &plan.count_path {
        let _ = write!(
            script,
            "code=$(curl -s -m 30 -o /tmp/co-cnt.out -w '%{{http_code}}' {}) || code=000\n\
             echo \"@@CPATH $code $(head -c {OUT_BYTES} /tmp/co-cnt.out 2>/dev/null | base64 | tr -d '\\n')\"\n",
            quote(&format!("{base}{path}")),
        );
    }

    script.push_str(epilogue());

    script
}

/// Read the output of [`importer_script`]
pub(super) fn parse_importer(stdout: &str) -> ImporterRun {
    let mut run = ImporterRun {
        state: HostState::Ran,
        importer_exit: None,
        importer_out: String::new(),
        count_exit: None,
        count_out: String::new(),
        count_http: None,
    };

    for line in stdout.lines() {
        let line = line.trim();

        if line == "@@NOCURL" {
            run.state = HostState::NoCurl;
        } else if line == "@@DOWN" {
            run.state = HostState::Down;
        } else if let Some(rest) = line.strip_prefix("@@IMP ") {
            let mut parts = rest.split_whitespace();

            run.importer_exit = parts.next().and_then(|v| v.parse().ok());
            run.importer_out = parts.next().map(decode).unwrap_or_default();
        } else if let Some(rest) = line.strip_prefix("@@CNT ") {
            let mut parts = rest.split_whitespace();

            run.count_exit = parts.next().and_then(|v| v.parse().ok());
            run.count_out = parts.next().map(decode).unwrap_or_default();
        } else if let Some(rest) = line.strip_prefix("@@CPATH ") {
            let mut parts = rest.split_whitespace();
            let code = parts.next().and_then(|v| v.parse().ok()).unwrap_or(0);

            run.count_http = Some((code, parts.next().map(decode).unwrap_or_default()));
        }
    }

    run
}

#[cfg(test)]
mod tests {
    use base64::Engine as _;
    use serde_json::json;

    use super::{
        HostRequest, HostState, ImporterPlan, STANDARD, chunks, http_script, importer_script,
        parse_http, parse_importer, quote,
    };
    use crate::stages::build::manifest::AppManifest;

    fn manifest() -> AppManifest {
        AppManifest {
            start_cmd: "node server.js".to_owned(),
            port: 3000,
            health_path: "/health".to_owned(),
            importer_cmd: None,
            count_cmd: None,
            count_path: None,
        }
    }

    fn request(method: &str, path: &str, keys: &[&str]) -> HostRequest {
        HostRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            body: (method == "POST").then(|| json!({ "name": "it's" })),
            expect_status: 200,
            expect_keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        }
    }

    #[test]
    fn quoting_survives_single_quotes() {
        assert_eq!(quote("a'b"), r"'a'\''b'");
    }

    #[test]
    fn the_script_starts_the_app_and_stops_it() {
        let script = http_script(
            &manifest(),
            &[vec![
                request("GET", "/items?x=1", &["id", "name"]),
                request("POST", "/items", &[]),
            ]],
        );

        assert!(script.contains("command -v curl"));
        assert!(script.contains("http://127.0.0.1:3000/health"));
        assert!(script.contains("'http://127.0.0.1:3000/items?x=1'"));
        assert!(script.contains("--data-binary"));
        assert!(script.contains(r#"'"id"[[:space:]]*:'"#));
        assert!(script.contains("grep -qx 'CO_APP_RUN=1'"));
        assert!(script.trim_end().ends_with("echo '@@END'"));
        // The start command and the body travel encoded, never inside the script text
        assert!(!script.contains("node server.js"));
        assert!(!script.contains("it's"));
    }

    #[test]
    fn output_is_parsed_per_request() {
        let groups = vec![
            vec![
                request("GET", "/a", &["id", "name"]),
                request("GET", "/b", &[]),
            ],
            vec![request("GET", "/c", &["x"])],
        ];
        let snippet = STANDARD.encode("oops");
        let log = STANDARD.encode("listening");
        let out =
            format!("@@R 0 0 200 10 {snippet}\n@@R 0 1 500 - {snippet}\n@@LOG\n{log}\n@@END\n");
        let run = parse_http(&out, &groups);
        let first = run.groups[0][0].as_ref().unwrap();

        assert_eq!(run.state, HostState::Ran);
        assert_eq!(first.status, 200);
        assert_eq!(first.missing_keys, ["name"]);
        assert_eq!(first.snippet, "oops");
        assert_eq!(run.groups[0][1].as_ref().unwrap().status, 500);
        assert!(run.groups[1][0].is_none());
        assert_eq!(run.log, "listening");
    }

    #[test]
    fn down_and_missing_curl_are_states() {
        let groups = vec![vec![request("GET", "/a", &[])]];

        assert_eq!(
            parse_http("@@DOWN\n@@LOG\n\n@@END", &groups).state,
            HostState::Down
        );
        assert_eq!(parse_http("@@NOCURL", &groups).state, HostState::NoCurl);
    }

    #[test]
    fn big_runs_split_between_groups() {
        let big = HostRequest {
            method: "POST".to_owned(),
            path: "/x".to_owned(),
            body: Some(json!({ "v": "a".repeat(2000) })),
            expect_status: 200,
            expect_keys: Vec::new(),
        };
        let groups: Vec<Vec<HostRequest>> = (0..40).map(|_| vec![big.clone(); 3]).collect();
        let parts = chunks(&manifest(), &groups);

        assert!(parts.len() > 1);
        assert_eq!(parts.iter().map(Vec::len).sum::<usize>(), 40);
        assert!(
            parts
                .iter()
                .all(|part| http_script(&manifest(), part).len() <= super::MAX_SCRIPT + 20_000)
        );
    }

    #[test]
    fn importer_output_is_parsed() {
        let plan = ImporterPlan {
            importer_cmd: "bun importer".to_owned(),
            count_cmd: Some("bun count".to_owned()),
            count_path: Some("/count".to_owned()),
        };
        let script = importer_script(&manifest(), &plan);

        assert!(script.contains("SAMPLE_DIR=/sample"));
        assert!(script.contains("@@CPATH"));

        let out = format!(
            "@@IMP 0 {}\n@@CNT 0 {}\n@@CPATH 200 {}\n",
            STANDARD.encode("imported: 3"),
            STANDARD.encode("3\n"),
            STANDARD.encode(r#"{"count":3}"#)
        );
        let run = parse_importer(&out);

        assert_eq!(run.importer_exit, Some(0));
        assert_eq!(run.importer_out, "imported: 3");
        assert_eq!(run.count_out, "3\n");
        assert_eq!(run.count_http, Some((200, r#"{"count":3}"#.to_owned())));
    }
}
