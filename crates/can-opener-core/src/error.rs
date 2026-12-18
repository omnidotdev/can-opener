//! Core error type

/// Core errors
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// The user has not accepted the terms
    #[error("terms not accepted (run `can-opener terms --accept`)")]
    TermsNotAccepted,
    /// The user declined a required attestation
    #[error("attestation declined")]
    AttestationDeclined,
    /// The rebuild target could not be classified
    #[error("invalid target: {0}")]
    InvalidTarget(String),
    /// A run id is malformed or does not match its folder
    #[error("invalid run id: {0}")]
    InvalidRunId(String),
    /// A policy check blocked the run
    #[error("blocked: {0}")]
    Blocked(String),
    /// The model settings or credentials cannot be used
    #[error("model config: {0}")]
    Config(String),
    /// The model refused the request
    #[error("model refused ({category}): {explanation}")]
    Refusal {
        /// Refusal category reported by the model
        category: String,
        /// Explanation reported by the model
        explanation: String,
    },
    /// The model API returned an error response
    #[error("model API error {status}: {message}")]
    Api {
        /// HTTP status code
        status: u16,
        /// Error message from the API
        message: String,
    },
    /// The token budget of a stage was spent
    #[error("token budget of {budget} input and output tokens exceeded ({spent} used)")]
    BudgetExceeded {
        /// Tokens the stage may use
        budget: u64,
        /// Tokens used so far
        spent: u64,
    },
    /// The build sandbox failed
    #[error("sandbox: {0}")]
    Sandbox(String),
    /// A pipeline stage failed
    #[error("stage {stage} failed: {reason}")]
    Stage {
        /// Stage name
        stage: &'static str,
        /// Failure reason
        reason: String,
    },
    /// The clean spec still leaks material from the original after every fix round
    ///
    /// The message carries only counts per kind; the excerpts stay in the report file
    #[error(
        "the clean spec still leaks material from the original ({}); details in {}",
        crate::audit::leak::count_kinds(findings),
        report.display()
    )]
    Leak {
        /// Findings left after the last fix round
        findings: Vec<crate::audit::leak::LeakFinding>,
        /// The leak check report with the details
        report: std::path::PathBuf,
    },
    /// The audit found copied material or a forbidden name in the rebuild
    ///
    /// The message carries only the failed checks; the details are in the report. The CLI maps
    /// this error to exit code 3
    #[error("the audit failed ({}); report in {}", failures.join("; "), report.display())]
    AuditFailed {
        /// The provenance report with the failures listed
        report: std::path::PathBuf,
        /// One line per failed check, with counts and no excerpts
        failures: Vec<String>,
    },
    /// Filesystem or process I/O failed
    #[error(transparent)]
    Io(#[from] std::io::Error),
    /// JSON serialization or deserialization failed
    #[error(transparent)]
    Json(#[from] serde_json::Error),
    /// HTTP request failed
    #[error(transparent)]
    Http(#[from] reqwest::Error),
}

/// Core result type
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;

    #[test]
    fn terms_not_accepted_mentions_accept_command() {
        let message = Error::TermsNotAccepted.to_string();

        assert!(message.contains("can-opener terms --accept"));
    }
}
