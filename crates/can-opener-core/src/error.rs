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
    #[error(
        "token budget of {budget} tokens exceeded ({spent} used). Run `can-opener resume` to run the stage again with a fresh budget"
    )]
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
    /// A reply broke off after it began; carries the tokens the failed attempt already used
    #[error("{cause}")]
    Partial {
        /// What went wrong
        cause: Box<Self>,
        /// Usage the broken reply reported before it ended
        usage: crate::model::Usage,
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

impl Error {
    /// Whether repeating the same request may succeed: a dropped or idle stream, a timeout, a
    /// 5xx, or 408, 409, and 429; any other 4xx is final
    #[must_use]
    pub fn is_transient(&self) -> bool {
        match self {
            Self::Partial { cause, .. } => cause.is_transient(),
            // Status 0 marks a stream that ended early or went idle
            Self::Api { status, .. } => {
                matches!(status, 0 | 408 | 409 | 429) || (500..=599).contains(status)
            }
            Self::Http(error) => {
                error.is_timeout() || error.is_connect() || error.is_body() || error.is_decode()
            }
            _ => false,
        }
    }

    /// Usage a failed attempt reported before it broke off
    #[must_use]
    pub fn partial_usage(&self) -> crate::model::Usage {
        match self {
            Self::Partial { usage, .. } => *usage,
            _ => crate::model::Usage::default(),
        }
    }

    /// The error without its usage wrapper
    #[must_use]
    pub fn into_cause(self) -> Self {
        match self {
            Self::Partial { cause, .. } => cause.into_cause(),
            other => other,
        }
    }
}

/// Core result type
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {
    use super::Error;
    use crate::model::Usage;

    fn api(status: u16) -> Error {
        Error::Api {
            status,
            message: String::new(),
        }
    }

    #[test]
    fn transient_errors_are_the_retryable_ones() {
        for status in [0, 408, 409, 429, 500, 503, 529] {
            assert!(api(status).is_transient(), "{status}");
        }

        for status in [400, 401, 403, 404, 422] {
            assert!(!api(status).is_transient(), "{status}");
        }

        assert!(!Error::TermsNotAccepted.is_transient());
    }

    #[test]
    fn partial_carries_usage_and_unwraps() {
        let usage = Usage {
            input_tokens: 5,
            ..Usage::default()
        };
        let error = Error::Partial {
            cause: Box::new(api(0)),
            usage,
        };

        assert!(error.is_transient());
        assert_eq!(error.partial_usage(), usage);
        assert!(matches!(error.into_cause(), Error::Api { status: 0, .. }));
    }

    #[test]
    fn terms_not_accepted_mentions_accept_command() {
        let message = Error::TermsNotAccepted.to_string();

        assert!(message.contains("can-opener terms --accept"));
    }
}
