//! One Ctrl-C handler for the whole command

use std::sync::Mutex;
use std::time::Duration;

use can_opener_core::sandbox::Sandbox;

/// Exit code for a command ended by SIGINT
const EXIT_INTERRUPTED: i32 = 130;

/// Longest the sandbox teardown may take before the process exits anyway
const TEARDOWN_TIMEOUT: Duration = Duration::from_secs(8);

static RUN_ID: Mutex<Option<String>> = Mutex::new(None);

/// Tell the handler which run to name and clean up after
pub fn set_run(id: &str) {
    *RUN_ID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(id.to_owned());
}

fn current_run() -> Option<String> {
    RUN_ID
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
}

/// A stream of SIGINT events
struct Interrupts {
    #[cfg(unix)]
    stream: tokio::signal::unix::Signal,
}

impl Interrupts {
    #[cfg(unix)]
    fn new() -> Option<Self> {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())
            .ok()
            .map(|stream| Self { stream })
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)]
    const fn new() -> Option<Self> {
        Some(Self {})
    }

    /// Wait for the next Ctrl-C
    #[cfg(unix)]
    async fn next(&mut self) -> bool {
        self.stream.recv().await.is_some()
    }

    #[cfg(not(unix))]
    async fn next(&mut self) -> bool {
        tokio::signal::ctrl_c().await.is_ok()
    }
}

/// Start the handler task; the first Ctrl-C stops the command, a second one exits at once
pub fn install() {
    // Register before spawning so a Ctrl-C right after startup is not missed
    let Some(mut interrupts) = Interrupts::new() else {
        return;
    };

    tokio::spawn(async move {
        if !interrupts.next().await {
            return;
        }

        let run = current_run();

        match &run {
            Some(run) => eprintln!("\nStopped. Resume with `can-opener resume {run}`."),
            None => eprintln!("\nStopped."),
        }

        if let Some(run) = run {
            // A second Ctrl-C skips the teardown
            tokio::select! {
                () = teardown(&run) => {}
                _ = interrupts.next() => {}
            }
        }

        // Exit directly: destructors do not run, and a blocking audit cannot be waited on
        std::process::exit(EXIT_INTERRUPTED);
    });
}

/// Best-effort removal of the run's sandbox containers and network
async fn teardown(run: &str) {
    let _ = tokio::time::timeout(TEARDOWN_TIMEOUT, Sandbox::cleanup_stale(run)).await;
}
