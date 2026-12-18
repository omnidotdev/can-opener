//! Friendly prerequisite checks

use std::process::Stdio;

use tokio::process::Command;

use crate::error::{CliError, CliResult};

pub const DOCKER_HINT: &str = "Docker is needed for the build and verify stages. Install it from https://docs.docker.com/get-docker/ and start it.";

pub const CHROMIUM_HINT: &str = "Chromium or Google Chrome is needed to study a web target. Install Chromium (for example `apt install chromium` or `brew install --cask chromium`) or set CHROME to its path.";

/// Fail with install guidance when Docker is not usable
pub async fn require_docker() -> CliResult<()> {
    let usable = Command::new("docker")
        .arg("info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .status()
        .await
        .is_ok_and(|status| status.success());

    if usable {
        Ok(())
    } else {
        Err(CliError::failed(DOCKER_HINT))
    }
}

/// Fail with install guidance when no Chromium or Chrome can be found
pub fn require_chromium() -> CliResult<()> {
    if chromium_found(std::env::var_os("CHROME"), std::env::var_os("PATH")) {
        Ok(())
    } else {
        Err(CliError::failed(CHROMIUM_HINT))
    }
}

const BROWSERS: [&str; 5] = [
    "chromium",
    "chromium-browser",
    "google-chrome",
    "google-chrome-stable",
    "chrome",
];

const MAC_BROWSERS: [&str; 2] = [
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
    "/Applications/Chromium.app/Contents/MacOS/Chromium",
];

fn chromium_found(chrome: Option<std::ffi::OsString>, path: Option<std::ffi::OsString>) -> bool {
    // An explicit CHROME is taken as given; the launch reports a bad path
    if chrome.is_some_and(|value| !value.is_empty()) {
        return true;
    }

    if MAC_BROWSERS
        .iter()
        .any(|path| std::path::Path::new(path).is_file())
    {
        return true;
    }

    path.is_some_and(|path| {
        std::env::split_paths(&path).any(|dir| BROWSERS.iter().any(|name| dir.join(name).is_file()))
    })
}

#[cfg(test)]
mod tests {
    use super::chromium_found;

    #[test]
    fn finds_a_browser_on_path_or_via_chrome() {
        let dir = tempfile::tempdir().unwrap();
        let path = Some(dir.path().as_os_str().to_owned());

        assert!(!chromium_found(None, path.clone()) || cfg!(target_os = "macos"));

        std::fs::write(dir.path().join("chromium"), "").unwrap();

        assert!(chromium_found(None, path));
        assert!(chromium_found(Some("/opt/chrome".into()), None));
    }
}
