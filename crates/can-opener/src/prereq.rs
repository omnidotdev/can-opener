//! Friendly prerequisite checks

use std::process::{Command, Stdio};

use crate::error::{CliError, CliResult};

pub const DOCKER_HINT: &str = "Docker is needed for the build and verify stages. Install it from https://docs.docker.com/get-docker/ and start it.";

/// Fail with install guidance when Docker is not usable
pub fn require_docker() -> CliResult<()> {
    let usable = Command::new("docker")
        .arg("info")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success());

    if usable {
        Ok(())
    } else {
        Err(CliError::failed(DOCKER_HINT))
    }
}
