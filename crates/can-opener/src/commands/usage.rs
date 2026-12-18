//! Token usage per stage, kept next to the run state

use std::collections::BTreeMap;
use std::path::PathBuf;

use can_opener_core::model::Usage;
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

    /// Record the usage of a finished stage and save; saving is best effort
    pub fn set(&mut self, stage: Stage, usage: Usage) {
        self.stages.insert(stage.name().to_owned(), usage);

        if let Ok(bytes) = serde_json::to_vec_pretty(&self.stages) {
            let _ = std::fs::write(&self.path, bytes);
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
