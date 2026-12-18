//! CLI errors and exit codes

use std::process::ExitCode;

use can_opener_core::Error as CoreError;

/// Why a command stopped, which decides the exit code
#[derive(Debug)]
pub enum CliError {
    /// Something went wrong (exit 1)
    Failed(String),
    /// Human input is needed before the run can go on (exit 4)
    Paused(String),
    /// The audit found a problem (exit 3)
    AuditFailed(String),
    /// The user pressed Ctrl-C; carries the run id when a run exists (exit 130)
    Interrupted(Option<String>),
}

impl CliError {
    pub fn failed(message: impl Into<String>) -> Self {
        Self::Failed(message.into())
    }

    pub fn paused(message: impl Into<String>) -> Self {
        Self::Paused(message.into())
    }

    pub const fn exit_code(&self) -> u8 {
        match self {
            Self::Failed(_) => 1,
            Self::Paused(_) => 4,
            Self::AuditFailed(_) => 3,
            Self::Interrupted(_) => 130,
        }
    }

    pub fn code(&self) -> ExitCode {
        ExitCode::from(self.exit_code())
    }
}

impl From<CoreError> for CliError {
    fn from(error: CoreError) -> Self {
        match error {
            CoreError::AuditFailed { report, failures } => Self::AuditFailed(format!(
                "The audit failed:\n  {}\nReport: {}",
                failures.join("\n  "),
                report.display()
            )),
            CoreError::Config(message) if mentions_browser(&message) => Self::Failed(format!(
                "{message}\nInstall Chromium (for example `apt install chromium` or `brew install --cask chromium`) or set CHROME to its path."
            )),
            CoreError::Sandbox(message) if mentions_docker(&message) => {
                Self::Failed(format!("{message}\n{}", crate::prereq::DOCKER_HINT))
            }
            other => Self::Failed(other.to_string()),
        }
    }
}

impl From<std::io::Error> for CliError {
    fn from(error: std::io::Error) -> Self {
        if error.kind() == std::io::ErrorKind::Interrupted {
            Self::Interrupted(None)
        } else {
            Self::Failed(error.to_string())
        }
    }
}

impl From<dialoguer::Error> for CliError {
    fn from(error: dialoguer::Error) -> Self {
        let dialoguer::Error::IO(error) = error;

        error.into()
    }
}

impl From<serde_json::Error> for CliError {
    fn from(error: serde_json::Error) -> Self {
        Self::Failed(error.to_string())
    }
}

fn mentions_browser(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();

    lower.contains("chromium") || lower.contains("chrome")
}

fn mentions_docker(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();

    lower.contains("docker") || lower.contains("podman")
}

pub type CliResult<T> = Result<T, CliError>;

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use can_opener_core::Error as CoreError;

    use super::CliError;

    #[test]
    fn exit_codes_match_the_contract() {
        assert_eq!(CliError::failed("x").exit_code(), 1);
        assert_eq!(CliError::paused("x").exit_code(), 4);
        assert_eq!(CliError::AuditFailed("x".into()).exit_code(), 3);
    }

    #[test]
    fn audit_failure_maps_to_exit_three() {
        let error = CliError::from(CoreError::AuditFailed {
            report: PathBuf::from("/tmp/REPORT.md"),
            failures: vec!["leak check".to_owned()],
        });

        assert_eq!(error.exit_code(), 3);
    }

    #[test]
    fn missing_browser_gets_an_install_hint() {
        let error = CliError::from(CoreError::Config(
            "Chromium or Google Chrome is required for web targets".to_owned(),
        ));

        assert!(matches!(&error, CliError::Failed(text) if text.contains("apt install chromium")));
    }

    #[test]
    fn docker_problems_get_an_install_hint() {
        let error = CliError::from(CoreError::Sandbox("docker is not running".to_owned()));

        assert!(matches!(&error, CliError::Failed(text) if text.contains("docs.docker.com")));
    }
}
