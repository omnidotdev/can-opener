//! One Ctrl-C handler for the whole command

use std::sync::Mutex;
use std::time::Duration;

use can_opener_core::sandbox::Sandbox;

/// Exit code for a command ended by SIGINT
const EXIT_INTERRUPTED: i32 = 130;

/// Exit code for a command ended by SIGTERM
const EXIT_TERMINATED: i32 = 143;

/// Exit code for a command ended by SIGHUP
const EXIT_HANGUP: i32 = 129;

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

/// Streams of the signals that stop the command: Ctrl-C, terminate, and hangup
struct Interrupts {
    #[cfg(unix)]
    int: tokio::signal::unix::Signal,
    #[cfg(unix)]
    term: tokio::signal::unix::Signal,
    #[cfg(unix)]
    hup: tokio::signal::unix::Signal,
}

impl Interrupts {
    #[cfg(unix)]
    fn new() -> Option<Self> {
        use tokio::signal::unix::{SignalKind, signal};

        Some(Self {
            int: signal(SignalKind::interrupt()).ok()?,
            term: signal(SignalKind::terminate()).ok()?,
            hup: signal(SignalKind::hangup()).ok()?,
        })
    }

    #[cfg(not(unix))]
    #[allow(clippy::unnecessary_wraps)]
    const fn new() -> Option<Self> {
        Some(Self {})
    }

    /// Wait for the next signal and return the exit code it maps to
    #[cfg(unix)]
    async fn next(&mut self) -> Option<i32> {
        tokio::select! {
            got = self.int.recv() => got.map(|()| EXIT_INTERRUPTED),
            got = self.term.recv() => got.map(|()| EXIT_TERMINATED),
            got = self.hup.recv() => got.map(|()| EXIT_HANGUP),
        }
    }

    #[cfg(not(unix))]
    async fn next(&mut self) -> Option<i32> {
        tokio::signal::ctrl_c()
            .await
            .ok()
            .map(|()| EXIT_INTERRUPTED)
    }
}

/// Start the handler task; the first signal stops the command, a second one exits at once
pub fn install() {
    // Register before spawning so a signal right after startup is not missed
    let Some(mut interrupts) = Interrupts::new() else {
        return;
    };

    tokio::spawn(async move {
        let Some(code) = interrupts.next().await else {
            return;
        };

        // A spinner or prompt may have hidden the cursor, and exiting here skips its cleanup
        restore_cursor();

        let run = current_run();

        match &run {
            Some(run) => eprintln!("\nStopped. Resume with `can-opener resume {run}`."),
            None => eprintln!("\nStopped."),
        }

        if let Some(run) = run {
            // A second signal skips the teardown
            tokio::select! {
                () = teardown(&run) => {}
                _ = interrupts.next() => {}
            }
        }

        // Exit directly: destructors do not run, and a blocking audit cannot be waited on
        std::process::exit(code);
    });
}

/// Show the terminal cursor again
fn restore_cursor() {
    let _ = console::Term::stderr().show_cursor();
    let _ = console::Term::stdout().show_cursor();
}

/// Best-effort removal of the run's sandbox containers and network
async fn teardown(run: &str) {
    let _ = tokio::time::timeout(TEARDOWN_TIMEOUT, Sandbox::cleanup_stale(run)).await;
}
