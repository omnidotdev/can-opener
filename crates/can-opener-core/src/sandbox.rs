//! Build container with registry-only egress
//!
//! Per run: an internal Docker network with no route out, a tinyproxy container that reaches the
//! package registries (and only those) and is also attached to that network, and a builder
//! container on the internal network that sees only a copy of the spec sections (read-only) and
//! the build folder. Everything goes through the `docker` CLI so Podman's docker shim works too
//!
//! The CLI should install a Ctrl-C handler that calls [`Sandbox::teardown`], since a signal skips
//! destructors. [`Drop`] is a best-effort backstop that removes the containers and the network
//! synchronously

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::Path;
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

use crate::stages::spec::Spec;
use crate::stages::stacks::ResolvedStack;
use crate::{Error, Result};

/// Longest stdout or stderr one [`Sandbox::exec`] returns, in bytes
pub const OUTPUT_LIMIT: usize = 64 * 1024;

const PROXY_PORT: u16 = 8888;
const MISSING_DOCKER: &str =
    "Docker (or Podman with the docker shim) is required for the build stage";
const CONTROL_TIMEOUT: Duration = Duration::from_secs(60);
const PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const READY_TIMEOUT: Duration = Duration::from_secs(120);
const LONGEST_ID: usize = 40;

static EXEC_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Tunables for a sandbox
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOptions {
    /// Memory limit of the builder container, as `docker run --memory` takes it (default `4g`)
    pub memory: String,
    /// Image the proxy container runs (default `alpine:3`; tinyproxy is installed at start)
    pub proxy_image: String,
    /// How long to wait for the proxy to accept connections
    pub ready_timeout: Duration,
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            memory: "4g".to_owned(),
            proxy_image: "alpine:3".to_owned(),
            ready_timeout: READY_TIMEOUT,
        }
    }
}

/// What one command run inside the builder produced
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExecResult {
    /// Standard output, cut to [`OUTPUT_LIMIT`] with the middle elided
    pub stdout: String,
    /// Standard error, cut the same way
    pub stderr: String,
    /// Exit code, or -1 when the command timed out or was killed by a signal
    pub exit_code: i32,
    /// Whether the command hit the timeout and was killed
    pub timed_out: bool,
}

/// A running sandbox: internal network, proxy, and builder container
#[derive(Debug)]
pub struct Sandbox {
    run_id: String,
    torn_down: AtomicBool,
    dirs: Mutex<Option<(tempfile::TempDir, tempfile::TempDir)>>,
}

impl Sandbox {
    /// Start a sandbox for `run_id` with the default options
    ///
    /// # Errors
    ///
    /// See [`Sandbox::start_with`]
    pub async fn start(
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
    ) -> Result<Self> {
        Self::start_with(
            run_id,
            stack,
            spec_dir,
            build_dir,
            &SandboxOptions::default(),
        )
        .await
    }

    /// Start a sandbox: network, proxy, then builder
    ///
    /// Only the section files of `spec_dir` are copied in (read-only at `/spec`); `build_dir` is
    /// mounted at `/work`. Leftovers of an earlier sandbox with the same run id are removed first,
    /// and a partial start is torn down before the error returns
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] when Docker is missing or an input is malformed, and
    /// [`Error::Sandbox`] when a container or the network cannot be set up
    pub async fn start_with(
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
        options: &SandboxOptions,
    ) -> Result<Self> {
        validate_run_id(run_id)?;
        validate_memory(&options.memory)?;

        let podman = docker_is_podman().await?;
        let build_dir = std::fs::canonicalize(build_dir)?;
        let spec_copy = tempfile::Builder::new()
            .prefix("canopener-spec-")
            .tempdir()?;
        let cfg = tempfile::Builder::new()
            .prefix("canopener-cfg-")
            .tempdir()?;

        open_up(spec_copy.path())?;
        open_up(cfg.path())?;
        Spec::export_sections(spec_dir, spec_copy.path())?;
        open_up_files(spec_copy.path())?;

        let sandbox = Self {
            run_id: run_id.to_owned(),
            torn_down: AtomicBool::new(false),
            dirs: Mutex::new(None),
        };
        let spec_path = spec_copy.path().to_path_buf();
        let cfg_path = cfg.path().to_path_buf();

        *sandbox
            .dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((spec_copy, cfg));

        if let Err(err) = sandbox
            .bring_up(stack, &spec_path, &cfg_path, &build_dir, options, podman)
            .await
        {
            let _ = sandbox.teardown().await;

            return Err(err);
        }

        Ok(sandbox)
    }

    async fn bring_up(
        &self,
        stack: &ResolvedStack,
        spec_path: &Path,
        cfg_path: &Path,
        build_dir: &Path,
        options: &SandboxOptions,
        podman: bool,
    ) -> Result<()> {
        let id = &self.run_id;

        // A crashed earlier attempt may have left containers behind
        Self::cleanup_stale(id).await?;

        docker_ok(&network_create_args(id), CONTROL_TIMEOUT).await?;

        let subnet = docker(&network_subnet_args(id), CONTROL_TIMEOUT)
            .await?
            .stdout
            .split_whitespace()
            .next()
            .map(str::to_owned);

        std::fs::write(
            cfg_path.join("whitelist"),
            whitelist_file(&stack.registries)?,
        )?;
        std::fs::write(
            cfg_path.join("tinyproxy.conf"),
            tinyproxy_conf(subnet.as_deref()),
        )?;
        open_up_files(cfg_path)?;

        docker_ok(
            &proxy_run_args(id, cfg_path, &options.proxy_image),
            PULL_TIMEOUT,
        )
        .await?;
        docker_ok(&network_connect_args(id), CONTROL_TIMEOUT).await?;
        self.wait_for_proxy(options.ready_timeout).await?;

        let user = if podman { None } else { host_user(build_dir) };

        docker_ok(
            &builder_run_args(id, stack, spec_path, build_dir, options, user.as_deref()),
            PULL_TIMEOUT,
        )
        .await?;

        Ok(())
    }

    async fn wait_for_proxy(&self, timeout: Duration) -> Result<()> {
        let started = Instant::now();
        let args = proxy_probe_args(&self.run_id);

        loop {
            if docker(&args, CONTROL_TIMEOUT).await?.success {
                return Ok(());
            }

            if started.elapsed() > timeout {
                let logs = docker(
                    &[
                        "logs".to_owned(),
                        "--tail".to_owned(),
                        "20".to_owned(),
                        proxy_name(&self.run_id),
                    ],
                    CONTROL_TIMEOUT,
                )
                .await
                .map(|out| format!("{}{}", out.stdout, out.stderr))
                .unwrap_or_default();

                return Err(Error::Sandbox(format!(
                    "the registry proxy did not start in time: {}",
                    logs.trim()
                )));
            }

            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Run `cmd` in the builder with `sh -lc`, killing it after `timeout`
    ///
    /// Output beyond [`OUTPUT_LIMIT`] per stream keeps its head and tail with a marker between.
    /// On a timeout the command and its children are killed on a best-effort basis (matched by an
    /// environment tag, so other concurrent commands are left alone)
    ///
    /// # Errors
    ///
    /// Returns an error when the `docker` client cannot be run
    pub async fn exec(&self, cmd: &str, timeout: Duration) -> Result<ExecResult> {
        let token = format!(
            "{}-{}",
            std::process::id(),
            EXEC_COUNTER.fetch_add(1, Ordering::Relaxed)
        );
        let mut child = Command::new("docker")
            .args(exec_args(&self.run_id, &token, cmd))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(spawn_error)?;
        let stdout = tokio::spawn(capture(child.stdout.take()));
        let stderr = tokio::spawn(capture(child.stderr.take()));

        let (exit_code, timed_out) =
            if let Ok(status) = tokio::time::timeout(timeout, child.wait()).await {
                (status?.code().unwrap_or(-1), false)
            } else {
                let _ = child.start_kill();
                let _ = docker(&kill_exec_args(&self.run_id, &token), CONTROL_TIMEOUT).await;
                let _ = child.wait().await;

                (-1, true)
            };

        Ok(ExecResult {
            stdout: stdout.await.unwrap_or_default(),
            stderr: stderr.await.unwrap_or_default(),
            exit_code,
            timed_out,
        })
    }

    /// Remove the containers, the network, and the temp folders; safe to call again
    ///
    /// # Errors
    ///
    /// Returns [`Error::Sandbox`] when Docker refuses a removal for a reason other than the
    /// resource being gone already; everything is still attempted
    pub async fn teardown(&self) -> Result<()> {
        self.torn_down.store(true, Ordering::SeqCst);

        let result = Self::cleanup_stale(&self.run_id).await;

        self.dirs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();

        result
    }

    /// Remove leftover `canopener-*` containers and the network of `run_id`
    ///
    /// # Errors
    ///
    /// Returns [`Error::Config`] for a malformed id or missing Docker, and [`Error::Sandbox`] when
    /// Docker refuses a removal for a reason other than the resource being gone already
    pub async fn cleanup_stale(run_id: &str) -> Result<()> {
        validate_run_id(run_id)?;

        let mut failure = None;

        for args in removal_args(run_id) {
            let out = docker(&args, CONTROL_TIMEOUT).await?;

            if !out.success && !is_gone(&out.stderr) {
                failure.get_or_insert_with(|| out.stderr.trim().to_owned());
            }
        }

        failure.map_or(Ok(()), |reason| {
            Err(Error::Sandbox(format!("cleanup failed: {reason}")))
        })
    }
}

impl Drop for Sandbox {
    fn drop(&mut self) {
        if self.torn_down.swap(true, Ordering::SeqCst) {
            return;
        }

        for args in removal_args(&self.run_id) {
            let _ = std::process::Command::new("docker")
                .args(&args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
    }
}

/// Container and network names are derived from the run id, so the id is checked again here
fn validate_run_id(id: &str) -> Result<()> {
    let valid = !id.is_empty()
        && id.len() <= LONGEST_ID
        && !id.starts_with('-')
        && !id.ends_with('-')
        && !id.contains("--")
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-');

    if valid {
        Ok(())
    } else {
        Err(Error::InvalidRunId(format!("{id:?}")))
    }
}

fn validate_memory(memory: &str) -> Result<()> {
    let valid = !memory.is_empty()
        && memory.len() <= 12
        && memory.bytes().all(|b| b.is_ascii_alphanumeric());

    if valid {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "invalid sandbox memory limit {memory:?}"
        )))
    }
}

fn network_name(id: &str) -> String {
    format!("canopener-{id}")
}

fn proxy_name(id: &str) -> String {
    format!("canopener-proxy-{id}")
}

fn build_name(id: &str) -> String {
    format!("canopener-build-{id}")
}

fn strings(args: &[&str]) -> Vec<String> {
    args.iter().map(|arg| (*arg).to_owned()).collect()
}

fn network_create_args(id: &str) -> Vec<String> {
    strings(&["network", "create", "--internal", &network_name(id)])
}

fn network_subnet_args(id: &str) -> Vec<String> {
    strings(&[
        "network",
        "inspect",
        "-f",
        "{{range .IPAM.Config}}{{.Subnet}} {{end}}",
        &network_name(id),
    ])
}

fn network_connect_args(id: &str) -> Vec<String> {
    strings(&["network", "connect", &network_name(id), &proxy_name(id)])
}

fn proxy_run_args(id: &str, cfg_dir: &Path, image: &str) -> Vec<String> {
    strings(&[
        "run",
        "-d",
        "--name",
        &proxy_name(id),
        "--network",
        "bridge",
        "-v",
        &format!("{}:/cfg:ro", cfg_dir.display()),
        image,
        "sh",
        "-c",
        "apk add --no-cache tinyproxy && exec tinyproxy -d -c /cfg/tinyproxy.conf",
    ])
}

fn proxy_probe_args(id: &str) -> Vec<String> {
    strings(&[
        "exec",
        &proxy_name(id),
        "sh",
        "-c",
        &format!("nc -z 127.0.0.1 {PROXY_PORT}"),
    ])
}

fn builder_run_args(
    id: &str,
    stack: &ResolvedStack,
    spec_dir: &Path,
    build_dir: &Path,
    options: &SandboxOptions,
    user: Option<&str>,
) -> Vec<String> {
    let proxy = format!("http://{}:{PROXY_PORT}", proxy_name(id));
    let mut args = strings(&[
        "run",
        "-d",
        "--name",
        &build_name(id),
        "--network",
        &network_name(id),
    ]);

    for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
        args.push("-e".to_owned());
        args.push(format!("{key}={proxy}"));
    }

    // A non-root user cannot write the image's default tool homes, so point them at /tmp
    for setting in [
        "NO_PROXY=localhost,127.0.0.1",
        "no_proxy=localhost,127.0.0.1",
        "HOME=/tmp",
        "CARGO_HOME=/tmp/cargo",
        "GOPATH=/tmp/go",
        "GOCACHE=/tmp/go-cache",
    ] {
        args.push("-e".to_owned());
        args.push(setting.to_owned());
    }

    args.extend([
        "-v".to_owned(),
        format!("{}:/spec:ro", spec_dir.display()),
        "-v".to_owned(),
        format!("{}:/work", build_dir.display()),
        "-w".to_owned(),
        "/work".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--security-opt".to_owned(),
        "no-new-privileges".to_owned(),
        "--pids-limit".to_owned(),
        "1024".to_owned(),
        "--memory".to_owned(),
        options.memory.clone(),
    ]);

    if let Some(user) = user {
        args.push("--user".to_owned());
        args.push(user.to_owned());
    }

    args.extend([
        stack.image.clone(),
        "sleep".to_owned(),
        "infinity".to_owned(),
    ]);

    args
}

fn exec_args(id: &str, token: &str, cmd: &str) -> Vec<String> {
    strings(&[
        "exec",
        "-e",
        &format!("CANOPENER_EXEC={token}"),
        &build_name(id),
        "sh",
        "-lc",
        cmd,
    ])
}

/// Kill every process of the builder that carries the exec tag in its environment
fn kill_exec_args(id: &str, token: &str) -> Vec<String> {
    let script = format!(
        "for p in /proc/[0-9]*; do \
         if tr '\\0' '\\n' < \"$p/environ\" 2>/dev/null | grep -qx 'CANOPENER_EXEC={token}'; then \
         kill -9 \"${{p#/proc/}}\" 2>/dev/null; fi; done"
    );

    strings(&["exec", &build_name(id), "sh", "-c", &script])
}

fn removal_args(id: &str) -> [Vec<String>; 3] {
    [
        strings(&["rm", "-f", &build_name(id)]),
        strings(&["rm", "-f", &proxy_name(id)]),
        strings(&["network", "rm", &network_name(id)]),
    ]
}

/// Tinyproxy filter lines: one anchored, regex-escaped exact-host pattern per host
fn whitelist_file(hosts: &[String]) -> Result<String> {
    let mut out = String::new();

    for host in hosts {
        let valid = !host.is_empty()
            && host
                .bytes()
                .all(|b| b.is_ascii_digit() || b.is_ascii_lowercase() || b == b'-' || b == b'.');

        if !valid {
            return Err(Error::Config(format!("invalid registry host {host:?}")));
        }

        out.push('^');
        out.push_str(&host.replace('.', "\\."));
        out.push_str("$\n");
    }

    Ok(out)
}

/// Tinyproxy 1.11 config: whitelist-only filtering, HTTPS tunnels to port 443 only
fn tinyproxy_conf(subnet: Option<&str>) -> String {
    let mut conf =
        format!("User nobody\nGroup nobody\nPort {PROXY_PORT}\nListen 0.0.0.0\nTimeout 600\n");

    if let Some(subnet) = subnet {
        let _ = writeln!(conf, "Allow {subnet}");
    }

    conf.push_str(
        "FilterDefaultDeny Yes\nFilter \"/cfg/whitelist\"\nFilterType ere\nFilterCaseSensitive No\n\
         ConnectPort 443\nLogLevel Info\n",
    );

    conf
}

/// Keep the head and the tail of a stream, dropping the middle once it outgrows the limit
#[derive(Debug, Default)]
struct Capture {
    head: Vec<u8>,
    tail: VecDeque<u8>,
    total: usize,
}

impl Capture {
    const HALF: usize = OUTPUT_LIMIT / 2;

    fn push(&mut self, chunk: &[u8]) {
        self.total += chunk.len();

        let room = Self::HALF.saturating_sub(self.head.len());
        let (head, rest) = chunk.split_at(room.min(chunk.len()));

        self.head.extend_from_slice(head);
        self.tail.extend(rest);

        let excess = self.tail.len().saturating_sub(Self::HALF);

        self.tail.drain(..excess);
    }

    fn finish(self) -> String {
        let kept = self.head.len() + self.tail.len();
        let tail: Vec<u8> = self.tail.into_iter().collect();
        let mut out = String::from_utf8_lossy(&self.head).into_owned();

        if self.total > kept {
            let _ = write!(out, "\n[... {} bytes truncated ...]\n", self.total - kept);
        }

        out.push_str(&String::from_utf8_lossy(&tail));

        out
    }
}

async fn capture<R: tokio::io::AsyncRead + Unpin>(stream: Option<R>) -> String {
    let Some(mut stream) = stream else {
        return String::new();
    };
    let mut capture = Capture::default();
    let mut buf = vec![0_u8; 16 * 1024];

    loop {
        match stream.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(read) => capture.push(&buf[..read]),
        }
    }

    capture.finish()
}

struct CmdOutput {
    success: bool,
    stdout: String,
    stderr: String,
}

fn spawn_error(err: std::io::Error) -> Error {
    if err.kind() == std::io::ErrorKind::NotFound {
        Error::Config(MISSING_DOCKER.to_owned())
    } else {
        err.into()
    }
}

async fn docker(args: &[String], timeout: Duration) -> Result<CmdOutput> {
    let child = Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .kill_on_drop(true)
        .output();
    let out = tokio::time::timeout(timeout, child)
        .await
        .map_err(|_| {
            Error::Sandbox(format!(
                "docker {} timed out",
                args.first().map_or("", String::as_str)
            ))
        })?
        .map_err(spawn_error)?;

    Ok(CmdOutput {
        success: out.status.success(),
        stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
    })
}

/// Run a docker command that must succeed
async fn docker_ok(args: &[String], timeout: Duration) -> Result<CmdOutput> {
    let out = docker(args, timeout).await?;

    if out.success {
        Ok(out)
    } else {
        Err(Error::Sandbox(format!(
            "docker {} failed: {}",
            args.first().map_or("", String::as_str),
            out.stderr.trim()
        )))
    }
}

fn is_gone(stderr: &str) -> bool {
    let lowered = stderr.to_ascii_lowercase();

    lowered.contains("no such") || lowered.contains("not found")
}

async fn docker_is_podman() -> Result<bool> {
    let out = docker(&strings(&["--version"]), CONTROL_TIMEOUT).await?;

    Ok(out.stdout.to_ascii_lowercase().contains("podman"))
}

/// `uid:gid` of the build folder's owner, so files the build writes belong to the host user
///
/// Rootless Podman maps the container's root to the host user already, so it gets no `--user`
#[cfg(unix)]
fn host_user(build_dir: &Path) -> Option<String> {
    use std::os::unix::fs::MetadataExt as _;

    let meta = std::fs::metadata(build_dir).ok()?;

    Some(format!("{}:{}", meta.uid(), meta.gid()))
}

#[cfg(not(unix))]
fn host_user(_build_dir: &Path) -> Option<String> {
    None
}

/// Make a temp folder readable by the container users
#[cfg(unix)]
fn open_up(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))?;

    Ok(())
}

#[cfg(not(unix))]
fn open_up(_path: &Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn open_up_files(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt as _;

    for entry in std::fs::read_dir(dir)? {
        std::fs::set_permissions(entry?.path(), std::fs::Permissions::from_mode(0o644))?;
    }

    Ok(())
}

#[cfg(not(unix))]
fn open_up_files(_dir: &Path) -> Result<()> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::time::Duration;

    use super::{
        Capture, OUTPUT_LIMIT, Sandbox, SandboxOptions, build_name, builder_run_args, exec_args,
        network_create_args, network_name, proxy_name, proxy_run_args, removal_args,
        tinyproxy_conf, validate_run_id, whitelist_file,
    };
    use crate::Error;
    use crate::stages::stacks::ResolvedStack;

    fn stack(image: &str, registries: &[&str]) -> ResolvedStack {
        ResolvedStack {
            summary: "test".to_owned(),
            image: image.to_owned(),
            test_cmd: "true".to_owned(),
            registries: registries.iter().map(|host| (*host).to_owned()).collect(),
            guidance: String::new(),
            notes: Vec::new(),
        }
    }

    #[test]
    fn run_ids_are_rechecked() {
        assert!(validate_run_id("20260101-000000-abcd").is_ok());

        for bad in [
            "",
            "-a",
            "a-",
            "a--b",
            "A",
            "a b",
            "a/b",
            "a;rm",
            &"a".repeat(41),
        ] {
            assert!(
                matches!(validate_run_id(bad), Err(Error::InvalidRunId(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn names_derive_from_the_run_id() {
        assert_eq!(network_name("r1"), "canopener-r1");
        assert_eq!(proxy_name("r1"), "canopener-proxy-r1");
        assert_eq!(build_name("r1"), "canopener-build-r1");
        assert_eq!(
            network_create_args("r1"),
            ["network", "create", "--internal", "canopener-r1"]
        );
    }

    #[test]
    fn builder_args_are_locked_down() {
        let args = builder_run_args(
            "r1",
            &stack("rust:1", &[]),
            Path::new("/tmp/spec"),
            Path::new("/home/me/build"),
            &SandboxOptions::default(),
            Some("1000:1000"),
        );
        let joined = args.join(" ");

        for expected in [
            "--network canopener-r1",
            "-e HTTPS_PROXY=http://canopener-proxy-r1:8888",
            "-e http_proxy=http://canopener-proxy-r1:8888",
            "-e NO_PROXY=localhost,127.0.0.1",
            "-v /tmp/spec:/spec:ro",
            "-v /home/me/build:/work",
            "-w /work",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--pids-limit 1024",
            "--memory 4g",
            "--user 1000:1000",
        ] {
            assert!(joined.contains(expected), "{expected}: {joined}");
        }

        assert!(joined.ends_with("rust:1 sleep infinity"));
        assert_eq!(args.iter().filter(|arg| *arg == "-v").count(), 2);
        assert!(!joined.contains("--privileged"));

        let podman = builder_run_args(
            "r1",
            &stack("rust:1", &[]),
            Path::new("/tmp/spec"),
            Path::new("/b"),
            &SandboxOptions {
                memory: "2g".to_owned(),
                ..SandboxOptions::default()
            },
            None,
        );

        assert!(!podman.contains(&"--user".to_owned()));
        assert!(podman.join(" ").contains("--memory 2g"));
    }

    #[test]
    fn proxy_args_mount_only_the_config() {
        let args = proxy_run_args("r1", Path::new("/tmp/cfg"), "alpine:3");
        let joined = args.join(" ");

        assert!(joined.contains("--network bridge"));
        assert!(joined.contains("-v /tmp/cfg:/cfg:ro"));
        assert!(
            joined.contains(
                "apk add --no-cache tinyproxy && exec tinyproxy -d -c /cfg/tinyproxy.conf"
            )
        );
        assert_eq!(args.iter().filter(|arg| *arg == "-v").count(), 1);
    }

    #[test]
    fn exec_runs_through_a_login_shell_with_a_tag() {
        let args = exec_args("r1", "7-1", "echo hi && ls");

        assert_eq!(
            args,
            [
                "exec",
                "-e",
                "CANOPENER_EXEC=7-1",
                "canopener-build-r1",
                "sh",
                "-lc",
                "echo hi && ls"
            ]
        );
    }

    #[test]
    fn removal_covers_both_containers_and_the_network() {
        let [build, proxy, network] = removal_args("r1");

        assert_eq!(build, ["rm", "-f", "canopener-build-r1"]);
        assert_eq!(proxy, ["rm", "-f", "canopener-proxy-r1"]);
        assert_eq!(network, ["network", "rm", "canopener-r1"]);
    }

    #[test]
    fn whitelist_lines_are_anchored_and_escaped() {
        let hosts = vec!["registry.npmjs.org".to_owned(), "sum.golang.org".to_owned()];

        assert_eq!(
            whitelist_file(&hosts).unwrap(),
            "^registry\\.npmjs\\.org$\n^sum\\.golang\\.org$\n"
        );

        for bad in ["a.b|c", "", "ex ample.com", "a*.com", "Exa.com"] {
            assert!(whitelist_file(&[bad.to_owned()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tinyproxy_config_is_whitelist_only() {
        let conf = tinyproxy_conf(Some("172.20.0.0/16"));

        for line in [
            "Port 8888",
            "Listen 0.0.0.0",
            "Allow 172.20.0.0/16",
            "FilterDefaultDeny Yes",
            "Filter \"/cfg/whitelist\"",
            "FilterType ere",
            "ConnectPort 443",
        ] {
            assert!(conf.lines().any(|have| have == line), "{line}");
        }

        assert!(!tinyproxy_conf(None).contains("Allow"));
    }

    #[test]
    fn short_output_is_kept_whole() {
        let mut capture = Capture::default();

        capture.push(b"hello ");
        capture.push(b"world");

        assert_eq!(capture.finish(), "hello world");
    }

    #[test]
    fn long_output_keeps_head_and_tail_with_a_marker() {
        let mut capture = Capture::default();
        let total = 192_000;

        for chunk in 0..(total / 1000) {
            let byte = b'a' + u8::try_from(chunk % 26).unwrap();

            capture.push(&[byte; 1000]);
        }

        let out = capture.finish();

        assert!(out.starts_with("aaaa"));
        assert!(out.contains("bytes truncated"));
        assert!(out.len() < OUTPUT_LIMIT + 100);

        let marker = out.find("[...").unwrap();
        let head = &out[..marker];

        assert!(head.len() >= OUTPUT_LIMIT / 2);
        assert!(out.contains(&format!("{} bytes truncated", total - OUTPUT_LIMIT)));
    }

    // Docker integration tests: need Docker and internet, so they run only on request
    // Run with CAN_OPENER_DOCKER_TESTS=1 cargo test -p can-opener-core sandbox -- --include-ignored
    fn docker_tests_enabled() -> bool {
        std::env::var("CAN_OPENER_DOCKER_TESTS").is_ok_and(|value| value == "1")
    }

    fn unique_id(label: &str) -> String {
        format!(
            "test-{label}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        )
    }

    fn fixture_spec(dir: &Path) {
        std::fs::write(dir.join("00-overview.md"), "overview\n").unwrap();
        std::fs::write(dir.join("05-stack.md"), "stack\n").unwrap();
        std::fs::write(dir.join("notes.md"), "reviewer notes\n").unwrap();
        std::fs::write(dir.join("leak-report.json"), "{}").unwrap();
    }

    async fn sh(sandbox: &Sandbox, cmd: &str) -> super::ExecResult {
        sandbox.exec(cmd, Duration::from_secs(60)).await.unwrap()
    }

    async fn leftovers(id: &str) -> String {
        let out = tokio::process::Command::new("docker")
            .args([
                "ps",
                "-a",
                "--filter",
                &format!("name=canopener-{id}"),
                "--format",
                "{{.Names}}",
            ])
            .output()
            .await
            .unwrap();
        let net = tokio::process::Command::new("docker")
            .args([
                "network",
                "ls",
                "--filter",
                &format!("name=canopener-{id}"),
                "--format",
                "{{.Name}}",
            ])
            .output()
            .await
            .unwrap();

        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&net.stdout)
        )
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn egress_goes_through_the_registry_whitelist() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("net");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::start(
            &id,
            &stack("curlimages/curl:latest", &["registry.npmjs.org"]),
            spec.path(),
            build.path(),
        )
        .await
        .unwrap();

        let direct = sh(
            &sandbox,
            "env -u HTTPS_PROXY -u https_proxy -u HTTP_PROXY -u http_proxy \
             curl -sS -m 10 -o /dev/null https://example.com",
        )
        .await;

        assert_ne!(direct.exit_code, 0, "direct egress must fail: {direct:?}");

        let allowed = sh(
            &sandbox,
            "curl -sS -m 30 -o /dev/null -w '%{http_code}' https://registry.npmjs.org/",
        )
        .await;

        assert_eq!(allowed.exit_code, 0, "{allowed:?}");
        assert!(
            allowed.stdout.starts_with('2') || allowed.stdout.starts_with('3'),
            "{allowed:?}"
        );

        let blocked = sh(&sandbox, "curl -sS -m 20 -o /dev/null https://example.com").await;

        assert_ne!(
            blocked.exit_code, 0,
            "non-whitelisted host must fail: {blocked:?}"
        );

        let timed = sandbox
            .exec("sleep 30", Duration::from_secs(1))
            .await
            .unwrap();

        assert!(timed.timed_out);

        sandbox.teardown().await.unwrap();
        sandbox.teardown().await.unwrap();

        assert_eq!(leftovers(&id).await.trim(), "");
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn builder_sees_only_the_sections_and_the_build_folder() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("mnt");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::start(
            &id,
            &stack("curlimages/curl:latest", &["registry.npmjs.org"]),
            spec.path(),
            build.path(),
        )
        .await
        .unwrap();

        let listing = sh(&sandbox, "ls /spec").await;

        assert_eq!(listing.stdout.trim(), "00-overview.md\n05-stack.md");

        let write = sh(&sandbox, "touch /spec/x").await;

        assert_ne!(write.exit_code, 0, "{write:?}");

        let work = sh(&sandbox, "echo built > /work/out.txt").await;

        assert_eq!(work.exit_code, 0, "{work:?}");
        assert_eq!(
            std::fs::read_to_string(build.path().join("out.txt"))
                .unwrap()
                .trim(),
            "built"
        );

        // Bind mounts show up as host filesystems; only the two ours and the container files may
        let mounts = sh(&sandbox, "awk '{print $2, $3}' /proc/mounts")
            .await
            .stdout;
        let host_mounts: Vec<&str> = mounts
            .lines()
            .filter_map(|line| line.split_once(' '))
            .filter(|(point, kind)| {
                let pseudo = [
                    "overlay", "proc", "devpts", "sysfs", "cgroup", "cgroup2", "mqueue",
                ];
                let container_tmpfs = *kind == "tmpfs"
                    && ["/dev", "/proc", "/sys"]
                        .iter()
                        .any(|root| point.starts_with(root));

                !pseudo.contains(kind) && !container_tmpfs
            })
            .map(|(point, _)| point)
            .collect();

        for mount in &host_mounts {
            assert!(
                [
                    "/spec",
                    "/work",
                    "/etc/hosts",
                    "/etc/hostname",
                    "/etc/resolv.conf"
                ]
                .contains(mount),
                "unexpected host mount {mount}: {mounts}"
            );
        }

        assert!(host_mounts.contains(&"/spec") && host_mounts.contains(&"/work"));

        sandbox.teardown().await.unwrap();

        assert_eq!(leftovers(&id).await.trim(), "");
    }
}
