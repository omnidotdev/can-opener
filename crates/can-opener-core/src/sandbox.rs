//! Build container with registry-only egress
//!
//! Per run: an internal Docker network with no route out, a tinyproxy container that reaches the
//! package registries (and only those) and is also attached to that network, and a builder
//! container on the internal network that sees only a copy of the spec sections (read-only) and
//! the build folder. Everything goes through the `docker` CLI so Podman's docker shim works too
//!
//! The builder runs model-generated commands, so it is treated as hostile: read-only root file
//! system with a `/tmp` tmpfs (tool homes live there, so a [`Sandbox::exec`] timeout, which
//! recreates the container, also clears them), no capabilities, no new privileges, memory, swap,
//! CPU and PID limits, the host user, and DNS pointed at nothing so names resolve only through the
//! proxy. Images and registries are checked against the stack tables before anything starts
//!
//! The builder is paused (`docker pause`) whenever no command runs, so host-side readers and
//! writers of the build folder see a frozen tree; each [`Sandbox::exec`] unpauses it first and
//! polls the folder size while it runs
//!
//! The proxy image is built once from a pinned Alpine release (by digest) and tinyproxy version
//! ([`PROXY_IMAGE`]); bump [`ALPINE_BASE`] and [`TINYPROXY_VERSION`] together when updating the pin
//! (`apk policy tinyproxy` inside the Alpine image lists the available versions)
//!
//! Accepted risk: the registries are reachable, so the original project can be fetched if it is
//! published as a package. The Audit stage checks the rebuilt project's dependencies for that
//!
//! The CLI should install a Ctrl-C handler that calls [`Sandbox::teardown`], since a signal skips
//! destructors. [`Drop`] is a best-effort backstop that removes the containers and the network
//! synchronously, each `docker` call under a deadline

use std::collections::VecDeque;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tokio::io::AsyncReadExt as _;
use tokio::process::Command;

use crate::stages::spec::Spec;
use crate::stages::stacks::ResolvedStack;
use crate::{Error, Result};

/// Longest stdout or stderr one [`Sandbox::exec`] returns, in bytes
pub const OUTPUT_LIMIT: usize = 64 * 1024;

/// Alpine release the proxy image is built on (pinned)
pub const ALPINE_BASE: &str =
    "alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e";
/// tinyproxy package version installed in the proxy image (pinned, matches [`ALPINE_BASE`])
pub const TINYPROXY_VERSION: &str = "1.11.3-r0";
/// Local tag of the proxy image, built on first use and reused afterwards
pub const PROXY_IMAGE: &str = "can-opener/tinyproxy:1.11.3-r0";

const PROXY_PORT: u16 = 8888;
const MISSING_DOCKER: &str =
    "Docker (or Podman with the docker shim) is required for the build stage";
const CONTROL_TIMEOUT: Duration = Duration::from_secs(60);
const PULL_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const READY_TIMEOUT: Duration = Duration::from_secs(120);
const DROP_CALL_TIMEOUT: Duration = Duration::from_secs(20);
const EXEC_GRACE: Duration = Duration::from_secs(3);
const LONGEST_ID: usize = 40;
const DEFAULT_WORK_CAP: u64 = 5 * 1024 * 1024 * 1024;
const LISTED_UNSAFE: usize = 5;
const SIZE_POLL: Duration = Duration::from_secs(2);

/// Tunables for a sandbox
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxOptions {
    /// Memory limit of the builder container, as `docker run --memory` takes it (default `4g`);
    /// swap is capped to the same value
    pub memory: String,
    /// CPUs the builder may use, as `docker run --cpus` takes it (default `4`)
    pub cpus: String,
    /// Largest the build folder may grow, in bytes, polled every two seconds during an exec and
    /// checked after it (default 5 GB)
    pub max_work_bytes: u64,
    /// How long to wait for the proxy to accept connections
    pub ready_timeout: Duration,
    /// Folder mounted read-only at `/sample` in the builder, for the importer check of Verify
    ///
    /// A builder that holds a sample never has a network: no proxy, no DNS, `--network none`.
    /// The sample is the user's own data, and model-written code runs next to it
    pub sample_dir: Option<PathBuf>,
}

impl SandboxOptions {
    /// Whether the builder runs with no network at all
    #[must_use]
    pub const fn offline(&self) -> bool {
        self.sample_dir.is_some()
    }
}

impl Default for SandboxOptions {
    fn default() -> Self {
        Self {
            memory: "4g".to_owned(),
            cpus: "4".to_owned(),
            max_work_bytes: DEFAULT_WORK_CAP,
            ready_timeout: READY_TIMEOUT,
            sample_dir: None,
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
    /// Symlinks and multiply linked files now in the build folder; host-side readers must run
    /// [`Sandbox::scan_build_dir`] (or skip such entries) before reading it. Build tools create
    /// both legitimately, so this reports rather than fails the exec
    pub unsafe_entries: usize,
    /// Size of the build folder after the command, in bytes
    pub work_bytes: u64,
    /// Set when the command was stopped for a sandbox reason other than its timeout, such as the
    /// build folder outgrowing its size cap; the output above is what it produced until then
    pub error: Option<String>,
}

/// A running sandbox: internal network, proxy, and builder container
#[derive(Debug)]
pub struct Sandbox {
    run_id: String,
    torn_down: AtomicBool,
    closing: AtomicBool,
    paused: AtomicBool,
    dirs: Mutex<Option<(tempfile::TempDir, tempfile::TempDir)>>,
    builder_args: Vec<String>,
    build_dir: PathBuf,
    max_work_bytes: u64,
    exec_lock: tokio::sync::Mutex<()>,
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
    /// Returns [`Error::Config`] when Docker is missing, the stack names an unknown image or
    /// registry, or an input is malformed, and [`Error::Sandbox`] when a container or the network
    /// cannot be set up or the host user cannot be determined
    pub async fn start_with(
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
        options: &SandboxOptions,
    ) -> Result<Self> {
        stack.validate()?;

        Self::launch(run_id, stack, spec_dir, build_dir, options).await
    }

    /// Everything after the stack gate; tests use it to run images outside the stack tables
    async fn launch(
        run_id: &str,
        stack: &ResolvedStack,
        spec_dir: &Path,
        build_dir: &Path,
        options: &SandboxOptions,
    ) -> Result<Self> {
        validate_run_id(run_id)?;
        validate_memory(&options.memory)?;
        validate_cpus(&options.cpus)?;

        let podman = docker_is_podman().await?;
        let build_dir = std::fs::canonicalize(build_dir)?;
        let user = if podman {
            None
        } else {
            Some(host_user(&build_dir)?)
        };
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

        let builder_args = builder_run_args(
            run_id,
            stack,
            spec_copy.path(),
            &build_dir,
            options,
            user.as_deref(),
        )?;
        let cfg_path = cfg.path().to_path_buf();
        let sandbox = Self {
            run_id: run_id.to_owned(),
            torn_down: AtomicBool::new(false),
            closing: AtomicBool::new(false),
            paused: AtomicBool::new(false),
            dirs: Mutex::new(Some((spec_copy, cfg))),
            builder_args,
            build_dir,
            max_work_bytes: options.max_work_bytes,
            exec_lock: tokio::sync::Mutex::new(()),
        };

        if let Err(err) = sandbox.bring_up(stack, &cfg_path, options).await {
            let _ = sandbox.teardown().await;

            return Err(err);
        }

        Ok(sandbox)
    }

    async fn bring_up(
        &self,
        stack: &ResolvedStack,
        cfg_path: &Path,
        options: &SandboxOptions,
    ) -> Result<()> {
        let id = &self.run_id;

        // A crashed earlier attempt may have left containers behind
        Self::cleanup_stale(id).await?;

        if options.offline() {
            // No network and no proxy exist for this run, so there is nothing to reach out with
            docker_ok(&self.builder_args, PULL_TIMEOUT).await?;
            self.pause().await?;

            return Ok(());
        }

        ensure_proxy_image().await?;
        docker_ok(&network_create_args(id), CONTROL_TIMEOUT).await?;

        let subnet = docker(&network_subnet_args(id), CONTROL_TIMEOUT)
            .await?
            .stdout
            .split_whitespace()
            .next()
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::Sandbox(
                    "cannot read the subnet of the internal network, so the proxy cannot be restricted to it"
                        .to_owned(),
                )
            })?;

        std::fs::write(
            cfg_path.join("whitelist"),
            whitelist_file(&stack.registries)?,
        )?;
        std::fs::write(
            cfg_path.join("tinyproxy.conf"),
            tinyproxy_conf(Some(&subnet))?,
        )?;
        open_up_files(cfg_path)?;

        docker_ok(&proxy_run_args(id, cfg_path, PROXY_IMAGE)?, PULL_TIMEOUT).await?;
        docker_ok(&network_connect_args(id), CONTROL_TIMEOUT).await?;
        self.wait_for_proxy(options.ready_timeout).await?;
        docker_ok(&self.builder_args, PULL_TIMEOUT).await?;
        self.pause().await?;

        Ok(())
    }

    /// Freeze the builder so nothing it started runs while the host reads or writes the folder
    async fn pause(&self) -> Result<()> {
        docker_ok(
            &strings(&["pause", &build_name(&self.run_id)]),
            CONTROL_TIMEOUT,
        )
        .await?;
        self.paused.store(true, Ordering::SeqCst);

        Ok(())
    }

    async fn unpause(&self) -> Result<()> {
        if self.paused.load(Ordering::SeqCst) {
            docker_ok(
                &strings(&["unpause", &build_name(&self.run_id)]),
                CONTROL_TIMEOUT,
            )
            .await?;
            self.paused.store(false, Ordering::SeqCst);
        }

        Ok(())
    }

    async fn wait_for_proxy(&self, timeout: Duration) -> Result<()> {
        let started = Instant::now();
        let probe = proxy_probe_args(&self.run_id);
        let state = proxy_state_args(&self.run_id);

        loop {
            let running = docker(&state, CONTROL_TIMEOUT).await?;
            let exited = !running.success || running.stdout.trim() != "true";

            if !exited && docker(&probe, CONTROL_TIMEOUT).await?.success {
                return Ok(());
            }

            if exited || started.elapsed() > timeout {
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
                let what = if exited {
                    "the registry proxy exited"
                } else {
                    "the registry proxy did not start in time"
                };

                return Err(Error::Sandbox(format!("{what}: {}", logs.trim())));
            }

            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }

    /// Run `cmd` in the builder under `sh -c`, killing it after `timeout`
    ///
    /// The builder is unpaused for the command and paused again afterwards, so the build folder is
    /// frozen whenever this is not running. The command runs as `timeout -s KILL <secs> sh -c
    /// <cmd>` when the image has `timeout`. On a timeout (that one, or the host-side deadline a
    /// few seconds later) the builder is killed, removed and recreated with the same arguments,
    /// so nothing the command started survives, whatever it did to its environment or process
    /// group. The recreated builder has a fresh `/tmp`; the build folder is untouched. Commands
    /// run one at a time
    ///
    /// The build folder is measured every two seconds while the command runs; past the size cap
    /// the builder is reset the same way and the result carries [`ExecResult::error`]. Output
    /// beyond [`OUTPUT_LIMIT`] per stream keeps its head and tail with a marker between. After
    /// the command, the build folder is measured and scanned (see [`ExecResult`])
    ///
    /// # Errors
    ///
    /// Returns an error when the sandbox was torn down, the `docker` client cannot be run, or the
    /// builder cannot be paused, unpaused or recreated
    pub async fn exec(&self, cmd: &str, timeout: Duration) -> Result<ExecResult> {
        let _turn = self.exec_lock.lock().await;

        if self.closing.load(Ordering::SeqCst) {
            return Err(Error::Sandbox("the sandbox was torn down".to_owned()));
        }

        self.unpause().await?;

        let secs = timeout.as_secs().max(1);
        let started = Instant::now();
        let mut child = Command::new("docker")
            .args(exec_args(&self.run_id, secs, cmd))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(spawn_error)?;
        let stdout = tokio::spawn(capture(child.stdout.take()));
        let stderr = tokio::spawn(capture(child.stderr.take()));
        let monitor = tokio::spawn(watch_size(self.build_dir.clone(), self.max_work_bytes));
        let monitor_stop = monitor.abort_handle();

        let waited = tokio::select! {
            waited = tokio::time::timeout(Duration::from_secs(secs) + EXEC_GRACE, child.wait()) => {
                Waited::Finished(waited)
            }
            grown = monitor => Waited::Grew(grown.unwrap_or(self.max_work_bytes)),
        };

        monitor_stop.abort();

        let mut breach = None;
        let (code, host_timed_out) = match waited {
            Waited::Finished(Ok(status)) => (status?.code().unwrap_or(-1), false),
            Waited::Finished(Err(_)) => {
                let _ = child.start_kill();
                let _ = child.wait().await;

                (-1, true)
            }
            Waited::Grew(bytes) => {
                let _ = child.start_kill();
                let _ = child.wait().await;

                breach = Some(bytes);

                (-1, false)
            }
        };
        let timed_out = breach.is_none()
            && (host_timed_out || (code == 137 && started.elapsed() >= Duration::from_secs(secs)));

        if timed_out || breach.is_some() {
            self.reset_builder().await?;
        }

        self.pause().await?;

        let stdout = stdout.await.unwrap_or_default();
        let stderr = stderr.await.unwrap_or_default();
        let scan = scan_dir(&self.build_dir, Some(self.max_work_bytes)).await?;
        let error = if breach.is_some() || scan.bytes > self.max_work_bytes {
            Some(format!(
                "the build folder grew past the {} byte limit, so the command was stopped; \
                 delete files to get under it",
                self.max_work_bytes
            ))
        } else {
            None
        };

        Ok(ExecResult {
            stdout,
            stderr,
            exit_code: if timed_out || error.is_some() {
                -1
            } else {
                code
            },
            timed_out,
            unsafe_entries: scan.unsafe_entries,
            work_bytes: scan.bytes,
            error,
        })
    }

    /// Kill and remove the builder, then start a fresh one with the original arguments
    async fn reset_builder(&self) -> Result<()> {
        let name = build_name(&self.run_id);

        // A teardown in progress must not find a fresh builder behind its back
        if self.closing.load(Ordering::SeqCst) {
            return Err(Error::Sandbox("the sandbox was torn down".to_owned()));
        }

        let _ = docker(&strings(&["kill", &name]), CONTROL_TIMEOUT).await;
        let _ = docker(&strings(&["rm", "-f", &name]), CONTROL_TIMEOUT).await;

        self.paused.store(false, Ordering::SeqCst);
        docker_ok(&self.builder_args, PULL_TIMEOUT).await.map(drop)
    }

    /// Reject symlinks and multiply linked files anywhere under `path`
    ///
    /// Host-side stages read the build folder, which the builder fully controls. A symlink there
    /// could point at a host file, and a hard link shares an inode with one outside the folder, so
    /// readers call this first (nothing is followed; entries are checked with `symlink_metadata`)
    ///
    /// # Errors
    ///
    /// Returns [`Error::Sandbox`] naming the first offenders, or an I/O error
    pub fn scan_build_dir(path: &Path) -> Result<()> {
        let scan = scan_dir_blocking(path, None)?;

        if scan.unsafe_entries == 0 {
            Ok(())
        } else {
            Err(Error::Sandbox(format!(
                "the build folder holds {} symlink or hard-linked entries, for example {}",
                scan.unsafe_entries,
                scan.examples.join(", ")
            )))
        }
    }

    /// Remove the containers, the network, and the temp folders; safe to call again
    ///
    /// Takes the exec turn, so a running command ends first (the builder is removed to end it),
    /// and no timeout reset can recreate the builder afterwards: later [`Sandbox::exec`] calls
    /// fail
    ///
    /// The sandbox counts as torn down only once cleanup succeeded, so [`Drop`] retries a failed
    /// one
    ///
    /// # Errors
    ///
    /// Returns [`Error::Sandbox`] when Docker refuses a removal for a reason other than the
    /// resource being gone already; everything is still attempted
    pub async fn teardown(&self) -> Result<()> {
        self.closing.store(true, Ordering::SeqCst);

        // End a running command rather than wait out its timeout; removal works on a paused
        // builder too, and the cleanup below repeats it under the lock
        let _ = docker(
            &strings(&["rm", "-f", &build_name(&self.run_id)]),
            CONTROL_TIMEOUT,
        )
        .await;
        let _turn = self.exec_lock.lock().await;
        let result = Self::cleanup_stale(&self.run_id).await;

        if result.is_ok() {
            self.torn_down.store(true, Ordering::SeqCst);
            self.dirs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();
        }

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
            run_with_deadline(&args, DROP_CALL_TIMEOUT);
        }
    }
}

/// Run `docker args` synchronously, killing it when it outlives `deadline`
fn run_with_deadline(args: &[String], deadline: Duration) {
    let Ok(mut child) = std::process::Command::new("docker")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return;
    };
    let started = Instant::now();

    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => return,
            Ok(None) if started.elapsed() > deadline => {
                let _ = child.kill();
                let _ = child.wait();

                return;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(50)),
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

/// Digits with an optional `k`, `m` or `g` suffix, and not zero
fn validate_memory(memory: &str) -> Result<()> {
    let digits = memory.strip_suffix(['k', 'm', 'g']).unwrap_or(memory);
    let valid = memory.len() <= 12
        && !digits.is_empty()
        && digits.bytes().all(|b| b.is_ascii_digit())
        && digits.parse::<u64>().is_ok_and(|value| value > 0);

    if valid {
        Ok(())
    } else {
        Err(Error::Config(format!(
            "invalid sandbox memory limit {memory:?}"
        )))
    }
}

/// A positive number such as `4` or `1.5`
fn validate_cpus(cpus: &str) -> Result<()> {
    let (whole, fraction) = cpus.split_once('.').unwrap_or((cpus, "0"));
    let numeric = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit());
    let valid = cpus.len() <= 8
        && numeric(whole)
        && numeric(fraction)
        && cpus.bytes().any(|b| (b'1'..=b'9').contains(&b));

    if valid {
        Ok(())
    } else {
        Err(Error::Config(format!("invalid sandbox cpu limit {cpus:?}")))
    }
}

/// A host path that goes into a `--mount` value must not break out of its comma-separated syntax
fn validate_mount_path(path: &Path) -> Result<String> {
    let text = path
        .to_str()
        .filter(|text| {
            !text
                .chars()
                .any(|ch| ch.is_control() || ch == ',' || ch == '"')
        })
        .ok_or_else(|| Error::Config(format!("unusable sandbox mount path {}", path.display())))?;

    Ok(text.to_owned())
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

fn reject_option_like(image: &str) -> Result<()> {
    if image.is_empty() || image.starts_with('-') || image.chars().any(char::is_whitespace) {
        Err(Error::Config(format!("invalid image name {image:?}")))
    } else {
        Ok(())
    }
}

/// The proxy keeps only the capabilities tinyproxy needs to drop to `nobody`
fn proxy_run_args(id: &str, cfg_dir: &Path, image: &str) -> Result<Vec<String>> {
    reject_option_like(image)?;

    let mount = format!(
        "type=bind,src={},dst=/cfg,readonly",
        validate_mount_path(cfg_dir)?
    );

    Ok(strings(&[
        "run",
        "-d",
        "--name",
        &proxy_name(id),
        "--network",
        "bridge",
        "--mount",
        &mount,
        "--read-only",
        "--tmpfs",
        "/tmp:rw,size=16m",
        "--cap-drop",
        "ALL",
        "--cap-add",
        "SETUID",
        "--cap-add",
        "SETGID",
        "--security-opt",
        "no-new-privileges",
        "--pids-limit",
        "128",
        "--memory",
        "256m",
        "--",
        image,
        "tinyproxy",
        "-d",
        "-c",
        "/cfg/tinyproxy.conf",
    ]))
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

fn proxy_state_args(id: &str) -> Vec<String> {
    strings(&["inspect", "-f", "{{.State.Running}}", &proxy_name(id)])
}

/// Dockerfile of the proxy image
fn proxy_dockerfile() -> String {
    format!("FROM {ALPINE_BASE}\nRUN apk add --no-cache tinyproxy={TINYPROXY_VERSION}\n")
}

/// Build the proxy image once; later starts reuse it
async fn ensure_proxy_image() -> Result<()> {
    let image = PROXY_IMAGE;
    let present = docker(&strings(&["image", "inspect", image]), CONTROL_TIMEOUT)
        .await?
        .success;

    if present {
        return Ok(());
    }

    let dir = tempfile::Builder::new()
        .prefix("canopener-proxyimg-")
        .tempdir()?;

    std::fs::write(dir.path().join("Dockerfile"), proxy_dockerfile())?;

    let context = dir.path().to_string_lossy().into_owned();

    docker_ok(
        &[
            "build".to_owned(),
            "-t".to_owned(),
            image.to_owned(),
            context,
        ],
        PULL_TIMEOUT,
    )
    .await
    .map(drop)
}

fn builder_run_args(
    id: &str,
    stack: &ResolvedStack,
    spec_dir: &Path,
    build_dir: &Path,
    options: &SandboxOptions,
    user: Option<&str>,
) -> Result<Vec<String>> {
    reject_option_like(&stack.image)?;

    let offline = options.offline();
    let proxy = format!("http://{}:{PROXY_PORT}", proxy_name(id));
    let mut args = strings(&[
        "run",
        "-d",
        "--init",
        "--name",
        &build_name(id),
        "--network",
    ]);

    if offline {
        args.push("none".to_owned());
    } else {
        args.extend([
            network_name(id),
            // Names resolve through the network's own resolver; nothing outside is a nameserver
            "--dns".to_owned(),
            "127.0.0.1".to_owned(),
        ]);

        for key in ["HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"] {
            args.push("-e".to_owned());
            args.push(format!("{key}={proxy}"));
        }

        for key in ["NO_PROXY", "no_proxy"] {
            args.push("-e".to_owned());
            args.push(format!("{key}=localhost,127.0.0.1"));
        }
    }

    // The root file system is read-only, so every tool home points at the /tmp tmpfs
    for setting in [
        "HOME=/tmp",
        "XDG_CACHE_HOME=/tmp/cache",
        "CARGO_HOME=/tmp/cargo",
        "GOPATH=/tmp/go",
        "GOCACHE=/tmp/go-cache",
    ] {
        args.push("-e".to_owned());
        args.push(setting.to_owned());
    }

    args.extend([
        "--mount".to_owned(),
        format!(
            "type=bind,src={},dst=/spec,readonly",
            validate_mount_path(spec_dir)?
        ),
        "--mount".to_owned(),
        format!(
            "type=bind,src={},dst=/work",
            validate_mount_path(build_dir)?
        ),
    ]);

    if let Some(sample) = &options.sample_dir {
        args.extend([
            "--mount".to_owned(),
            format!(
                "type=bind,src={},dst=/sample,readonly",
                validate_mount_path(sample)?
            ),
        ]);
    }

    args.extend([
        "-w".to_owned(),
        "/work".to_owned(),
        "--read-only".to_owned(),
        "--tmpfs".to_owned(),
        "/tmp:rw,exec,size=2g".to_owned(),
        "--cap-drop".to_owned(),
        "ALL".to_owned(),
        "--security-opt".to_owned(),
        "no-new-privileges".to_owned(),
        "--pids-limit".to_owned(),
        "1024".to_owned(),
        "--memory".to_owned(),
        options.memory.clone(),
        "--memory-swap".to_owned(),
        options.memory.clone(),
        "--cpus".to_owned(),
        options.cpus.clone(),
    ]);

    if let Some(user) = user {
        args.push("--user".to_owned());
        args.push(user.to_owned());
    }

    args.extend([
        "--".to_owned(),
        stack.image.clone(),
        "sleep".to_owned(),
        "infinity".to_owned(),
    ]);

    Ok(args)
}

/// `sh -c` rather than a login shell: `/etc/profile` resets `PATH` on Debian images and would hide
/// the toolchains. The command rides in `$0`, so it never needs quoting
fn exec_args(id: &str, secs: u64, cmd: &str) -> Vec<String> {
    let script = format!(
        "if command -v timeout >/dev/null 2>&1; then exec timeout -s KILL {secs} sh -c \"$0\"; \
         else exec sh -c \"$0\"; fi"
    );

    strings(&["exec", &build_name(id), "sh", "-c", &script, cmd])
}

fn removal_args(id: &str) -> [Vec<String>; 3] {
    [
        strings(&["rm", "-f", &build_name(id)]),
        strings(&["rm", "-f", &proxy_name(id)]),
        strings(&["network", "rm", &network_name(id)]),
    ]
}

/// Pattern that matches no URL, so an empty list denies everything
const NEVER: &str = "a^b";

/// Tinyproxy filter lines: one anchored, regex-escaped pattern per host, matched against the
/// whole URL (`http://host:port/path`, or `host:port` for a tunnel) so only ports 80 and 443 pass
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

        out.push_str("^(https?://)?");
        out.push_str(&host.replace('.', "\\."));
        out.push_str("(:(80|443))?(/.*)?$\n");
    }

    if out.is_empty() {
        out.push_str(NEVER);
        out.push('\n');
    }

    Ok(out)
}

/// Tinyproxy 1.11 config: whitelist-only filtering on the URL, HTTPS tunnels to port 443 only
///
/// Without an `Allow` line tinyproxy serves every client, so a missing or malformed subnet is an
/// error rather than an open proxy
fn tinyproxy_conf(subnet: Option<&str>) -> Result<String> {
    let subnet = subnet
        .filter(|subnet| {
            !subnet.is_empty()
                && subnet
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() || b == b'.' || b == b':' || b == b'/')
        })
        .ok_or_else(|| {
            Error::Sandbox("the internal network subnet is unknown or malformed".to_owned())
        })?;
    let mut conf =
        format!("User nobody\nGroup nobody\nPort {PROXY_PORT}\nListen 0.0.0.0\nTimeout 600\n");

    let _ = writeln!(conf, "Allow {subnet}");

    conf.push_str(
        "FilterDefaultDeny Yes\nFilter \"/cfg/whitelist\"\nFilterURLs Yes\nFilterType ere\n\
         FilterCaseSensitive No\nConnectPort 443\nLogLevel Info\n",
    );

    Ok(conf)
}

#[derive(Debug, Default)]
struct DirScan {
    bytes: u64,
    unsafe_entries: usize,
    examples: Vec<String>,
}

enum Waited {
    Finished(
        std::result::Result<std::io::Result<std::process::ExitStatus>, tokio::time::error::Elapsed>,
    ),
    Grew(u64),
}

/// Poll the folder size until it passes `limit`, then return the size seen
async fn watch_size(path: PathBuf, limit: u64) -> u64 {
    loop {
        tokio::time::sleep(SIZE_POLL).await;

        // An unreadable folder is for the final scan to report
        if let Ok(scan) = scan_dir(&path, Some(limit)).await
            && scan.bytes > limit
        {
            return scan.bytes;
        }
    }
}

async fn scan_dir(path: &Path, limit: Option<u64>) -> Result<DirScan> {
    let path = path.to_path_buf();

    tokio::task::spawn_blocking(move || scan_dir_blocking(&path, limit))
        .await
        .map_err(|err| Error::Sandbox(format!("build folder scan failed: {err}")))?
}

/// Total size of regular files under `path`, plus the symlinks and hard-linked files in it
///
/// With a `limit` the walk stops as soon as the total passes it, so a huge tree costs no more than
/// the cap does (the unsafe-entry count is then partial, which only matters for a breach). Sizes
/// are the larger of the apparent and the allocated size, so sparse files cannot hide
fn scan_dir_blocking(path: &Path, limit: Option<u64>) -> Result<DirScan> {
    let mut scan = DirScan::default();
    let mut pending = vec![path.to_path_buf()];

    while let Some(dir) = pending.pop() {
        if limit.is_some_and(|limit| scan.bytes > limit) {
            break;
        }

        for entry in std::fs::read_dir(&dir)? {
            let entry = entry?;
            let meta = std::fs::symlink_metadata(entry.path())?;
            let kind = meta.file_type();

            let linked = kind.is_symlink() || (kind.is_file() && hard_links(&meta) > 1);

            if linked {
                scan.unsafe_entries += 1;

                if scan.examples.len() < LISTED_UNSAFE {
                    scan.examples.push(
                        entry
                            .path()
                            .strip_prefix(path)
                            .unwrap_or(&entry.path())
                            .display()
                            .to_string(),
                    );
                }
            }

            if kind.is_dir() {
                pending.push(entry.path());
            } else if kind.is_file() {
                scan.bytes += file_size(&meta);
            }
        }
    }

    Ok(scan)
}

#[cfg(unix)]
fn file_size(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;

    meta.len().max(meta.blocks() * 512)
}

#[cfg(not(unix))]
fn file_size(meta: &std::fs::Metadata) -> u64 {
    meta.len()
}

#[cfg(unix)]
fn hard_links(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt as _;

    meta.nlink()
}

#[cfg(not(unix))]
fn hard_links(_meta: &std::fs::Metadata) -> u64 {
    1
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
fn host_user(build_dir: &Path) -> Result<String> {
    use std::os::unix::fs::MetadataExt as _;

    let meta = std::fs::metadata(build_dir).map_err(|err| {
        Error::Sandbox(format!("cannot read the owner of the build folder: {err}"))
    })?;

    if meta.uid() == 0 {
        return Err(Error::Sandbox(
            "refusing to run the builder as root; run Can Opener as a non-root user".to_owned(),
        ));
    }

    Ok(format!("{}:{}", meta.uid(), meta.gid()))
}

#[cfg(not(unix))]
fn host_user(_build_dir: &Path) -> Result<String> {
    Err(Error::Sandbox(
        "cannot determine the host user of the build folder; refusing to run the builder as root"
            .to_owned(),
    ))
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
    use std::path::{Path, PathBuf};
    use std::time::Duration;

    use super::{
        ALPINE_BASE, Capture, OUTPUT_LIMIT, PROXY_IMAGE, Sandbox, SandboxOptions,
        TINYPROXY_VERSION, build_name, builder_run_args, exec_args, network_create_args,
        network_name, proxy_dockerfile, proxy_name, proxy_run_args, removal_args, tinyproxy_conf,
        validate_cpus, validate_memory, validate_run_id, whitelist_file,
    };
    use crate::Error;
    use crate::stages::stacks::ResolvedStack;

    fn stack(image: &str, registries: &[&str]) -> ResolvedStack {
        ResolvedStack {
            summary: "test".to_owned(),
            image: image.to_owned(),
            test_cmd: "true".to_owned(),
            registries: registries.iter().map(|host| (*host).to_owned()).collect(),
            languages: Vec::new(),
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

    fn builder(user: Option<&str>, options: &SandboxOptions) -> Vec<String> {
        builder_run_args(
            "r1",
            &stack("rust:1", &[]),
            Path::new("/tmp/spec"),
            Path::new("/home/me/build"),
            options,
            user,
        )
        .unwrap()
    }

    #[test]
    fn builder_args_are_locked_down() {
        let args = builder(Some("1000:1000"), &SandboxOptions::default());
        let joined = args.join(" ");

        for expected in [
            "--init",
            "--network canopener-r1",
            "--dns 127.0.0.1",
            "-e HTTPS_PROXY=http://canopener-proxy-r1:8888",
            "-e http_proxy=http://canopener-proxy-r1:8888",
            "-e NO_PROXY=localhost,127.0.0.1",
            "--mount type=bind,src=/tmp/spec,dst=/spec,readonly",
            "--mount type=bind,src=/home/me/build,dst=/work",
            "-w /work",
            "--read-only",
            "--tmpfs /tmp:rw,exec,size=2g",
            "--cap-drop ALL",
            "--security-opt no-new-privileges",
            "--pids-limit 1024",
            "--memory 4g",
            "--memory-swap 4g",
            "--cpus 4",
            "--user 1000:1000",
        ] {
            assert!(joined.contains(expected), "{expected}: {joined}");
        }

        assert!(joined.ends_with("-- rust:1 sleep infinity"));
        assert!(!args.contains(&"-v".to_owned()));
        assert!(!joined.contains("--privileged"));

        let podman = builder(
            None,
            &SandboxOptions {
                memory: "2g".to_owned(),
                ..SandboxOptions::default()
            },
        );

        assert!(!podman.contains(&"--user".to_owned()));
        assert!(podman.join(" ").contains("--memory 2g --memory-swap 2g"));
    }

    #[test]
    fn a_builder_with_a_sample_has_no_network_and_no_proxy() {
        let args = builder(
            Some("1000:1000"),
            &SandboxOptions {
                sample_dir: Some(PathBuf::from("/home/me/sample")),
                ..SandboxOptions::default()
            },
        );
        let joined = args.join(" ");

        assert!(joined.contains("--network none"), "{joined}");
        assert!(!joined.contains("canopener-r1 "), "{joined}");
        assert!(!joined.to_ascii_lowercase().contains("proxy"), "{joined}");
        assert!(!args.contains(&"--dns".to_owned()), "{joined}");
        assert!(joined.contains("dst=/sample,readonly"), "{joined}");
    }

    #[test]
    fn a_sample_mounts_read_only_and_only_when_given() {
        let plain = builder(None, &SandboxOptions::default()).join(" ");

        assert!(!plain.contains("/sample"));

        let with = builder(
            None,
            &SandboxOptions {
                sample_dir: Some(PathBuf::from("/home/me/sample")),
                ..SandboxOptions::default()
            },
        )
        .join(" ");

        assert!(with.contains("--mount type=bind,src=/home/me/sample,dst=/sample,readonly"));

        let bad = builder_run_args(
            "r1",
            &stack("rust:1", &[]),
            Path::new("/tmp/spec"),
            Path::new("/home/me/build"),
            &SandboxOptions {
                sample_dir: Some(PathBuf::from("/home/me/a,b")),
                ..SandboxOptions::default()
            },
            None,
        );

        assert!(bad.is_err());
    }

    #[test]
    fn hostile_builder_inputs_are_refused() {
        let options = SandboxOptions::default();

        for image in ["--privileged", "-v", "", "a b"] {
            assert!(
                builder_run_args(
                    "r1",
                    &stack(image, &[]),
                    Path::new("/s"),
                    Path::new("/b"),
                    &options,
                    None
                )
                .is_err(),
                "{image:?}"
            );
        }

        for path in ["/b,dst=/etc", "/b\"x", "/b\nx"] {
            assert!(
                builder_run_args(
                    "r1",
                    &stack("rust:1", &[]),
                    Path::new("/s"),
                    Path::new(path),
                    &options,
                    None
                )
                .is_err(),
                "{path:?}"
            );
        }

        assert!(proxy_run_args("r1", Path::new("/c"), "-x").is_err());
    }

    #[test]
    fn limits_are_validated() {
        for good in ["4g", "512m", "100k", "1024"] {
            assert!(validate_memory(good).is_ok(), "{good}");
        }

        for bad in [
            "",
            "g",
            "0",
            "0g",
            "4gb",
            "-1",
            "4 g",
            "1e9",
            "99999999999999999999g",
        ] {
            assert!(validate_memory(bad).is_err(), "{bad}");
        }

        for good in ["4", "0.5", "1.25"] {
            assert!(validate_cpus(good).is_ok(), "{good}");
        }

        for bad in ["", "0", "0.0", ".5", "4.", "-1", "1,5", "a"] {
            assert!(validate_cpus(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn proxy_args_drop_everything_but_the_identity_change() {
        let args = proxy_run_args("r1", Path::new("/tmp/cfg"), PROXY_IMAGE).unwrap();
        let joined = args.join(" ");

        assert!(joined.contains("--network bridge"));
        assert!(joined.contains("--mount type=bind,src=/tmp/cfg,dst=/cfg,readonly"));
        assert!(joined.contains("--cap-drop ALL --cap-add SETUID --cap-add SETGID"));
        assert!(joined.contains("--security-opt no-new-privileges"));
        assert!(joined.contains("--read-only"));
        assert!(
            joined
                .ends_with("-- can-opener/tinyproxy:1.11.3-r0 tinyproxy -d -c /cfg/tinyproxy.conf")
        );
        assert!(!joined.contains("apk"));
    }

    #[test]
    fn proxy_image_pin_is_consistent() {
        assert!(PROXY_IMAGE.ends_with(TINYPROXY_VERSION));
        assert!(proxy_dockerfile().contains(&format!("FROM {ALPINE_BASE}")));
        assert!(proxy_dockerfile().contains(&format!("tinyproxy={TINYPROXY_VERSION}")));
    }

    #[test]
    fn exec_runs_under_sh_c_with_a_kill_timeout() {
        let args = exec_args("r1", 30, "echo hi && ls");

        assert_eq!(&args[..4], ["exec", "canopener-build-r1", "sh", "-c"]);
        assert!(args[4].contains("exec timeout -s KILL 30 sh -c \"$0\""));
        assert!(!args.contains(&"-lc".to_owned()));
        assert_eq!(args[5], "echo hi && ls");
    }

    #[test]
    fn removal_covers_both_containers_and_the_network() {
        let [build, proxy, network] = removal_args("r1");

        assert_eq!(build, ["rm", "-f", "canopener-build-r1"]);
        assert_eq!(proxy, ["rm", "-f", "canopener-proxy-r1"]);
        assert_eq!(network, ["network", "rm", "canopener-r1"]);
    }

    #[test]
    fn whitelist_lines_are_anchored_escaped_and_port_limited() {
        let hosts = vec!["registry.npmjs.org".to_owned(), "sum.golang.org".to_owned()];
        let file = whitelist_file(&hosts).unwrap();

        assert_eq!(
            file,
            "^(https?://)?registry\\.npmjs\\.org(:(80|443))?(/.*)?$\n\
             ^(https?://)?sum\\.golang\\.org(:(80|443))?(/.*)?$\n"
        );
        assert_eq!(whitelist_file(&[]).unwrap(), "a^b\n");

        for bad in ["a.b|c", "", "ex ample.com", "a*.com", "Exa.com"] {
            assert!(whitelist_file(&[bad.to_owned()]).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn tinyproxy_config_is_whitelist_only() {
        let conf = tinyproxy_conf(Some("172.20.0.0/16")).unwrap();

        for line in [
            "Port 8888",
            "Listen 0.0.0.0",
            "Allow 172.20.0.0/16",
            "FilterDefaultDeny Yes",
            "Filter \"/cfg/whitelist\"",
            "FilterURLs Yes",
            "FilterType ere",
            "ConnectPort 443",
        ] {
            assert!(conf.lines().any(|have| have == line), "{line}");
        }

        assert!(tinyproxy_conf(Some("172.20.0.0/16")).is_ok());
        assert!(tinyproxy_conf(None).is_err());
        assert!(tinyproxy_conf(Some("")).is_err());
        assert!(tinyproxy_conf(Some("1.2.3.4/16\nAllow 0.0.0.0/0")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn scan_rejects_symlinks_and_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        std::fs::create_dir(root.join("sub")).unwrap();
        std::fs::write(root.join("sub/a.txt"), "12345").unwrap();
        Sandbox::scan_build_dir(root).unwrap();

        std::os::unix::fs::symlink("/etc/passwd", root.join("sub/link")).unwrap();

        let Err(Error::Sandbox(message)) = Sandbox::scan_build_dir(root) else {
            panic!("a symlink must be rejected");
        };

        assert!(message.contains("sub/link"), "{message}");

        std::fs::remove_file(root.join("sub/link")).unwrap();
        std::os::unix::fs::symlink("sub", root.join("dirlink")).unwrap();
        assert!(Sandbox::scan_build_dir(root).is_err());

        std::fs::remove_file(root.join("dirlink")).unwrap();
        std::fs::hard_link(root.join("sub/a.txt"), root.join("b.txt")).unwrap();
        assert!(Sandbox::scan_build_dir(root).is_err());

        let scan = super::scan_dir_blocking(root, None).unwrap();

        assert_eq!(scan.unsafe_entries, 2);
        assert!(scan.bytes >= 10);

        let capped = super::scan_dir_blocking(root, Some(1)).unwrap();

        assert!(capped.bytes > 1);
    }

    #[cfg(unix)]
    #[test]
    fn root_owned_build_folders_are_refused() {
        let dir = tempfile::tempdir().unwrap();

        // Owned by the test user, never root
        assert!(super::host_user(dir.path()).is_ok());
        assert!(super::host_user(Path::new("/")).is_err());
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
    #[ignore = "needs Docker; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    #[allow(clippy::too_many_lines)]
    async fn verify_host_runs_the_app_and_the_importer_inside_the_sandbox() {
        use std::sync::Arc;

        use crate::stages::build::BuildSandbox;
        use crate::stages::build::manifest::AppManifest;
        use crate::stages::verify::host::{
            HostRequest, HostState, ImporterPlan, RebuildHost, SandboxHost,
        };

        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("host");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();
        let sample = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());
        std::fs::write(sample.path().join("export.csv"), "a\nb\n").unwrap();
        std::fs::write(
            build.path().join("server.sh"),
            "while true; do printf 'HTTP/1.1 200 OK\\r\\nContent-Length: 14\\r\\nConnection: close\\r\\n\\r\\n{\"id\":1,\"a\":2}' | nc -l -p 8080; done\n",
        )
        .unwrap();

        let sandbox = Arc::new(
            Sandbox::launch(
                &id,
                &stack("curlimages/curl:latest", &[]),
                spec.path(),
                build.path(),
                &SandboxOptions {
                    sample_dir: Some(sample.path().to_path_buf()),
                    ..SandboxOptions::default()
                },
            )
            .await
            .unwrap(),
        );
        let host = SandboxHost::new(Arc::clone(&sandbox) as Arc<dyn BuildSandbox>);
        let manifest = AppManifest {
            start_cmd: "sh server.sh".to_owned(),
            port: 8080,
            health_path: "/health".to_owned(),
            importer_cmd: Some("echo \"imported: $(ls /sample | wc -l)\"".to_owned()),
            count_cmd: Some("echo 2".to_owned()),
            count_path: Some("/count".to_owned()),
            health_timeout_secs: None,
        };
        let request = |keys: &[&str]| HostRequest {
            method: "GET".to_owned(),
            path: "/items?x=1".to_owned(),
            body: None,
            expect_status: 200,
            expect_keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        };
        let run = host
            .run_http(
                &manifest,
                &[vec![request(&["id", "a"]), request(&["id", "zzz"])]],
            )
            .await
            .unwrap();

        assert_eq!(run.state, HostState::Ran, "{run:?}");

        let first = run.groups[0][0].as_ref().unwrap();
        let second = run.groups[0][1].as_ref().unwrap();

        assert_eq!(first.status, 200);
        assert!(first.missing_keys.is_empty(), "{first:?}");

        // A path with brackets and braces is sent as written, not taken for a glob
        let globbed = host
            .run_http(
                &manifest,
                &[vec![HostRequest {
                    path: "/a[0]/b{1}".to_owned(),
                    ..request(&[])
                }]],
            )
            .await
            .unwrap();

        assert_eq!(
            globbed.groups[0][0].as_ref().unwrap().status,
            200,
            "{globbed:?}"
        );
        assert_eq!(second.missing_keys, ["zzz"]);
        assert!(second.snippet.contains("\"id\""), "{second:?}");

        // Nothing the app started survives the run
        let left = sh(&sandbox, "ps | grep -c '[n]c -l' || true").await;

        assert_eq!(left.stdout.trim(), "0", "{left:?}");

        // A wrong start command is reported as down, not as a hang
        let broken = AppManifest {
            start_cmd: "exit 1".to_owned(),
            ..manifest.clone()
        };
        let down = host.run_http(&broken, &[vec![request(&[])]]).await.unwrap();

        assert_eq!(down.state, HostState::Down);

        // The importer sees the sample read-only, and the count is read both ways
        let imported = host
            .run_importer(
                &manifest,
                &ImporterPlan {
                    importer_cmd: manifest.importer_cmd.clone().unwrap(),
                    count_cmd: manifest.count_cmd.clone(),
                    count_path: manifest.count_path.clone(),
                },
            )
            .await
            .unwrap();

        assert_eq!(imported.state, HostState::Ran, "{imported:?}");
        assert_eq!(imported.importer_exit, Some(0));
        assert_eq!(imported.importer_out.trim(), "imported: 1");
        assert_eq!(imported.count_out.trim(), "2");
        assert_eq!(imported.count_http.as_ref().map(|c| c.0), Some(200));

        let write = sh(&sandbox, "touch /sample/new").await;

        assert_ne!(
            write.exit_code, 0,
            "the sample must be read-only: {write:?}"
        );

        sandbox.teardown().await.unwrap();

        assert_eq!(leftovers(&id).await.trim(), "");
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn verify_host_sends_requests_in_an_image_without_curl() {
        use std::sync::Arc;

        use crate::stages::build::BuildSandbox;
        use crate::stages::build::manifest::AppManifest;
        use crate::stages::verify::host::{HostRequest, HostState, RebuildHost, SandboxHost};

        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("nocurl");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());
        std::fs::write(
            build.path().join("server.ts"),
            r#"Bun.serve({ port: 8080, fetch(req) {
  const u = new URL(req.url);
  if (u.pathname === "/redir") return new Response(null, { status: 302, headers: { location: "/x" } });
  return new Response(JSON.stringify({ id: 1, path: u.pathname + u.search }), {
    status: u.pathname === "/missing" ? 404 : 200,
    headers: { "content-type": "application/json" },
  });
} });
"#,
        )
        .unwrap();

        let sandbox = Arc::new(
            Sandbox::start(&id, &plain_stack("oven/bun:1"), spec.path(), build.path())
                .await
                .unwrap(),
        );
        let host = SandboxHost::new(Arc::clone(&sandbox) as Arc<dyn BuildSandbox>);
        let manifest = AppManifest {
            start_cmd: "bun server.ts".to_owned(),
            port: 8080,
            health_path: "/health".to_owned(),
            importer_cmd: None,
            count_cmd: None,
            count_path: None,
            health_timeout_secs: None,
        };
        let request = |method: &str, path: &str, status: u16, keys: &[&str]| HostRequest {
            method: method.to_owned(),
            path: path.to_owned(),
            body: (method == "POST").then(|| serde_json::json!({ "name": "it's" })),
            expect_status: status,
            expect_keys: keys.iter().map(|k| (*k).to_owned()).collect(),
        };
        let run = host
            .run_http(
                &manifest,
                &[vec![
                    request("GET", "/items?x=1", 200, &["id", "path"]),
                    request("GET", "/a[0]/b{1}", 200, &["id"]),
                    request("POST", "/items", 200, &["id"]),
                    request("GET", "/missing", 404, &[]),
                    request("GET", "/redir", 302, &[]),
                    request("GET", "/items", 200, &["zzz"]),
                ]],
            )
            .await
            .unwrap();

        assert_eq!(run.state, HostState::Ran, "{run:?}");

        let group = &run.groups[0];
        let statuses: Vec<u16> = group.iter().map(|r| r.as_ref().unwrap().status).collect();

        assert_eq!(statuses, [200, 200, 200, 404, 302, 200], "{run:?}");
        assert_eq!(group[0].as_ref().unwrap().missing_keys.len(), 0);
        assert_eq!(group[5].as_ref().unwrap().missing_keys, ["zzz"]);

        // Nothing the app started survives the run
        let left = sh(
            &sandbox,
            "for d in /proc/[0-9]*; do tr '\\0' '\\n' < $d/environ 2>/dev/null | grep -qx CO_APP_RUN=1 && echo alive; done; true",
        )
        .await;

        assert_eq!(left.stdout.trim(), "", "{left:?}");

        sandbox.teardown().await.unwrap();

        assert_eq!(leftovers(&id).await.trim(), "");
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

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &["registry.npmjs.org"]),
            spec.path(),
            build.path(),
            &SandboxOptions::default(),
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

        // No external name resolution from the builder (getent exits 2 for an unknown name)
        let lookup = sh(&sandbox, "getent hosts example.com").await;

        assert_eq!(lookup.exit_code, 2, "external DNS must fail: {lookup:?}");

        // Whitelisted hosts on other ports are refused too
        for url in [
            "https://registry.npmjs.org:8443/",
            "http://registry.npmjs.org:8080/",
        ] {
            let odd = sh(
                &sandbox,
                &format!("curl -sS -m 20 -o /dev/null -w '%{{http_code}}' {url}"),
            )
            .await;

            assert!(
                odd.exit_code != 0 || odd.stdout.starts_with('4'),
                "{url}: {odd:?}"
            );
        }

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

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &["registry.npmjs.org"]),
            spec.path(),
            build.path(),
            &SandboxOptions::default(),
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
                    "/tmp",
                    "/sbin/docker-init",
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

    fn plain_stack(image: &str) -> ResolvedStack {
        stack(image, &["deb.debian.org"])
    }

    #[tokio::test]
    async fn hostile_stacks_never_reach_docker() {
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        for bad in [
            stack("--privileged", &[]),
            stack("alpine:3", &[]),
            stack("rust:1", &["example.com"]),
            stack("rust:1", &["-x"]),
        ] {
            let result = Sandbox::start(&unique_id("bad"), &bad, spec.path(), build.path()).await;

            assert!(matches!(result, Err(Error::Config(_))), "{bad:?}");
        }
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn toolchains_run_on_a_read_only_root() {
        if !docker_tests_enabled() {
            return;
        }

        for (image, cmd, expect) in [
            ("rust:1", "cargo --version", "cargo "),
            ("golang:1", "go version", "go version"),
            ("oven/bun:1", "bun --version", "."),
        ] {
            let id = unique_id("tool");
            let spec = tempfile::tempdir().unwrap();
            let build = tempfile::tempdir().unwrap();

            fixture_spec(spec.path());

            let sandbox = Sandbox::start(&id, &plain_stack(image), spec.path(), build.path())
                .await
                .unwrap();
            let version = sh(&sandbox, cmd).await;

            assert_eq!(version.exit_code, 0, "{image}: {version:?}");
            assert!(version.stdout.contains(expect), "{image}: {version:?}");

            let root = sh(&sandbox, "touch /usr/x").await;
            let tmp = sh(&sandbox, "echo ok > /tmp/x && cat /tmp/x").await;

            assert_ne!(root.exit_code, 0, "{image}: the root fs must be read-only");
            assert_eq!(tmp.stdout.trim(), "ok", "{image}: {tmp:?}");

            if image == "rust:1" {
                let compiled = sh(
                    &sandbox,
                    "cd /tmp && cargo new --offline --vcs none hello -q && cd hello && cargo build --offline -q && ./target/debug/hello",
                )
                .await;

                assert_eq!(compiled.stdout.trim(), "Hello, world!", "{compiled:?}");
            }

            sandbox.teardown().await.unwrap();
        }
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn a_timeout_kills_survivors_even_with_a_cleared_env() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("kill");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &[]),
            spec.path(),
            build.path(),
            &SandboxOptions::default(),
        )
        .await
        .unwrap();
        let started = std::time::Instant::now();
        let hung = sandbox
            .exec(
                "env -i /bin/sh -c '(sleep 4173 >/dev/null 2>&1 &); sleep 4174'",
                Duration::from_secs(2),
            )
            .await
            .unwrap();

        assert!(hung.timed_out, "{hung:?}");
        assert_eq!(hung.exit_code, -1);
        assert!(started.elapsed() < Duration::from_secs(30));

        let left = sh(&sandbox, "ps").await;

        assert!(!left.stdout.contains("417"), "survivor: {left:?}");

        let again = sh(&sandbox, "echo alive").await;

        assert_eq!(again.stdout.trim(), "alive");

        sandbox.teardown().await.unwrap();

        assert_eq!(leftovers(&id).await.trim(), "");
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn the_build_folder_is_capped_and_scanned() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("cap");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &[]),
            spec.path(),
            build.path(),
            &SandboxOptions {
                max_work_bytes: 1_000_000,
                ..SandboxOptions::default()
            },
        )
        .await
        .unwrap();

        let linked = sh(&sandbox, "ln -s /etc/passwd /work/l && echo x > /work/f").await;

        assert_eq!(linked.exit_code, 0, "{linked:?}");
        assert_eq!(linked.unsafe_entries, 1);
        assert!(Sandbox::scan_build_dir(build.path()).is_err());

        let big = sandbox
            .exec(
                "head -c 3000000 /dev/zero > /work/big",
                Duration::from_secs(30),
            )
            .await;

        let big = big.unwrap();

        assert!(big.error.is_some(), "{big:?}");
        assert_ne!(big.exit_code, 0);

        // One exec that keeps writing is stopped while it runs, not after
        let started = std::time::Instant::now();
        let flood = sandbox
            .exec(
                "rm -f /work/big; head -c 900000000 /dev/zero > /work/flood; sleep 60",
                Duration::from_secs(120),
            )
            .await
            .unwrap();

        assert!(flood.error.is_some(), "{flood:?}");
        assert!(started.elapsed() < Duration::from_secs(40));

        let cleaned = sh(&sandbox, "rm -f /work/flood /work/big").await;

        assert!(cleaned.error.is_none(), "{cleaned:?}");

        sandbox.teardown().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn the_builder_is_paused_between_execs_and_teardown_is_final() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("pause");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &[]),
            spec.path(),
            build.path(),
            &SandboxOptions::default(),
        )
        .await
        .unwrap();
        let state = |id: String| async move {
            let out = tokio::process::Command::new("docker")
                .args([
                    "inspect",
                    "-f",
                    "{{.State.Paused}}",
                    &format!("canopener-build-{id}"),
                ])
                .output()
                .await
                .unwrap();

            String::from_utf8_lossy(&out.stdout).trim().to_owned()
        };

        assert_eq!(state(id.clone()).await, "true");

        // A background writer keeps going only while an exec runs
        let started = sh(
            &sandbox,
            "(while true; do date +%s%N >> /work/tick; sleep 0.1; done) &",
        )
        .await;

        assert_eq!(started.exit_code, 0, "{started:?}");
        assert_eq!(state(id.clone()).await, "true");

        let first = std::fs::metadata(build.path().join("tick")).unwrap().len();

        tokio::time::sleep(Duration::from_secs(2)).await;

        assert_eq!(
            std::fs::metadata(build.path().join("tick")).unwrap().len(),
            first
        );

        sandbox.teardown().await.unwrap();

        assert!(sandbox.exec("true", Duration::from_secs(5)).await.is_err());
        assert_eq!(leftovers(&id).await.trim(), "");
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn connect_passes_only_whitelisted_hosts_on_443() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("conn");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &["registry.npmjs.org"]),
            spec.path(),
            build.path(),
            &SandboxOptions::default(),
        )
        .await
        .unwrap();

        // Raw CONNECT requests; the status line is the first line of the proxy's answer
        let connect = |target: &'static str| {
            format!(
                "curl -sS -m 20 -o /dev/null -w '%{{http_code}}' --proxytunnel -x \"$HTTPS_PROXY\" \
             https://{target}/ || true"
            )
        };

        let ok = sh(&sandbox, &connect("registry.npmjs.org:443")).await;

        assert!(
            ok.stdout.starts_with('2') || ok.stdout.starts_with('3'),
            "{ok:?}"
        );

        for denied in [
            "example.com:443",
            "1.1.1.1:443",
            "registry.npmjs.org:22",
            "registry.npmjs.org.evil.com:443",
        ] {
            // curl reports the proxy's refusal as 000 plus a CONNECT error, never a 2xx or 3xx
            let out = sh(&sandbox, &connect(denied)).await;

            assert!(
                !out.stdout.starts_with('2') && !out.stdout.starts_with('3'),
                "{denied} must be denied: {out:?}"
            );
        }

        sandbox.teardown().await.unwrap();
    }

    #[tokio::test]
    #[ignore = "needs Docker and internet; set CAN_OPENER_DOCKER_TESTS=1 and run with --include-ignored"]
    async fn an_empty_registry_list_still_starts_and_denies_everything() {
        if !docker_tests_enabled() {
            return;
        }

        let id = unique_id("none");
        let spec = tempfile::tempdir().unwrap();
        let build = tempfile::tempdir().unwrap();

        fixture_spec(spec.path());

        let sandbox = Sandbox::launch(
            &id,
            &stack("curlimages/curl:latest", &[]),
            spec.path(),
            build.path(),
            &SandboxOptions::default(),
        )
        .await
        .unwrap();
        let out = sh(
            &sandbox,
            "curl -sS -m 20 -o /dev/null https://registry.npmjs.org/",
        )
        .await;

        assert_ne!(out.exit_code, 0, "{out:?}");

        sandbox.teardown().await.unwrap();
    }
}
