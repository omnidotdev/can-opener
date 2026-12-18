//! Token usage per stage, kept next to the run state

use std::collections::BTreeMap;
use std::path::PathBuf;

use std::sync::Mutex;

use can_opener_core::model::{Provider, Reply, Turn, Usage};
use can_opener_core::run::{Run, Stage};

use crate::ui;

const FILE: &str = "cli-usage.json";

/// Usage by stage name, saved to `<run>/cli-usage.json`
pub struct UsageLog {
    path: PathBuf,
    stages: BTreeMap<String, Usage>,
}

impl UsageLog {
    /// Load the log; a missing or unreadable file counts as empty
    pub fn load(run: &Run) -> Self {
        let path = run.root.join(FILE);
        let stages = std::fs::read(&path)
            .ok()
            .and_then(|bytes| serde_json::from_slice(&bytes).ok())
            .unwrap_or_default();

        Self { path, stages }
    }

    /// Add the usage of a stage run, finished or failed, and save; saving is best effort
    ///
    /// A stage is only run again when it did not finish, so what is already recorded for it is
    /// the cost of earlier failed attempts
    pub fn add(&mut self, stage: Stage, usage: &Usage) {
        ui::add_usage(
            self.stages.entry(stage.name().to_owned()).or_default(),
            usage,
        );

        let saved = serde_json::to_vec_pretty(&self.stages)
            .map_err(|error| error.to_string())
            .and_then(|bytes| std::fs::write(&self.path, bytes).map_err(|error| error.to_string()));

        if let Err(error) = saved {
            eprintln!("note: could not save the token usage ({error})");
        }
    }

    pub fn total(&self) -> Usage {
        let mut total = Usage::default();

        for usage in self.stages.values() {
            ui::add_usage(&mut total, usage);
        }

        total
    }
}

/// A provider that counts every token the inner provider reports, including the part of a reply
/// that broke off, so the cost of a stage that fails is still known
pub struct Metered {
    inner: Box<dyn Provider>,
    total: Mutex<Usage>,
}

impl Metered {
    pub fn new(inner: Box<dyn Provider>) -> Self {
        Self {
            inner,
            total: Mutex::new(Usage::default()),
        }
    }

    /// Tokens counted so far
    pub fn total(&self) -> Usage {
        *self
            .total
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn count(&self, usage: &Usage) {
        ui::add_usage(
            &mut self
                .total
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
            usage,
        );
    }
}

#[async_trait::async_trait]
impl Provider for Metered {
    async fn send(&self, turn: &Turn) -> can_opener_core::Result<Reply> {
        match self.inner.send(turn).await {
            Ok(reply) => {
                self.count(&reply.usage);

                Ok(reply)
            }
            Err(error) => {
                self.count(&error.partial_usage());

                Err(error)
            }
        }
    }

    fn id(&self) -> String {
        self.inner.id()
    }
}

/// What `now` has used beyond `before`
pub const fn since(now: &Usage, before: &Usage) -> Usage {
    Usage {
        input_tokens: now.input_tokens.saturating_sub(before.input_tokens),
        output_tokens: now.output_tokens.saturating_sub(before.output_tokens),
        cache_read_input_tokens: now
            .cache_read_input_tokens
            .saturating_sub(before.cache_read_input_tokens),
        cache_creation_input_tokens: now
            .cache_creation_input_tokens
            .saturating_sub(before.cache_creation_input_tokens),
    }
}

#[cfg(test)]
mod tests {
    use can_opener_core::model::Usage;

    use super::since;

    #[test]
    fn since_subtracts_each_counter() {
        let before = Usage {
            input_tokens: 5,
            output_tokens: 2,
            ..Usage::default()
        };
        let now = Usage {
            input_tokens: 9,
            output_tokens: 2,
            cache_read_input_tokens: 4,
            ..Usage::default()
        };

        assert_eq!(
            since(&now, &before),
            Usage {
                input_tokens: 4,
                cache_read_input_tokens: 4,
                ..Usage::default()
            }
        );
    }
}
