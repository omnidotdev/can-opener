//! Save the text of every page the Study agent reads
//!
//! Filter's leak checks compare the clean spec against what Study saw. For a web target that is
//! the page text, so a decorator over the browser session writes each snapshot to
//! `study/pages/<n>.txt`

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::browser::{BrowserSession, ElementInfo, Loaded, NetRecord, PageSnapshot};

/// Most bytes of one saved page
const MAX_PAGE_BYTES: usize = 1024 * 1024;

/// A browser session that saves the text of each snapshot it returns
pub struct PageLog {
    inner: Arc<dyn BrowserSession>,
    dir: PathBuf,
    count: AtomicUsize,
}

impl PageLog {
    /// Wrap `inner`, saving pages into `dir`; a stale folder from an earlier run is removed
    ///
    /// # Errors
    ///
    /// Returns an error when the folder cannot be reset
    pub fn new(inner: Arc<dyn BrowserSession>, dir: PathBuf) -> crate::Result<Self> {
        match std::fs::remove_dir_all(&dir) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }

        std::fs::create_dir_all(&dir)?;

        Ok(Self {
            inner,
            dir,
            count: AtomicUsize::new(0),
        })
    }

    fn save(&self, snapshot: &PageSnapshot) -> std::io::Result<()> {
        let mut text = format!("{}\n{}\n", snapshot.title, snapshot.text);

        for element in &snapshot.elements {
            for part in [&element.text, element.label.as_deref().unwrap_or_default()] {
                if !part.is_empty() {
                    text.push_str(part);
                    text.push('\n');
                }
            }
        }

        let mut end = text.len().min(MAX_PAGE_BYTES);

        while !text.is_char_boundary(end) {
            end -= 1;
        }

        let number = self.count.fetch_add(1, Ordering::Relaxed) + 1;

        std::fs::write(self.dir.join(format!("{number}.txt")), &text[..end])
    }
}

#[async_trait::async_trait]
impl BrowserSession for PageLog {
    async fn goto(&self, url: &str) -> Result<Loaded, String> {
        self.inner.goto(url).await
    }

    async fn current_url(&self) -> Option<String> {
        self.inner.current_url().await
    }

    async fn snapshot(&self) -> Result<PageSnapshot, String> {
        let snapshot = self.inner.snapshot().await?;

        self.save(&snapshot)
            .map_err(|_| "could not save the page text".to_owned())?;

        Ok(snapshot)
    }

    async fn element(&self, element_ref: &str) -> Result<ElementInfo, String> {
        self.inner.element(element_ref).await
    }

    async fn click(&self, element_ref: &str) -> Result<String, String> {
        self.inner.click(element_ref).await
    }

    async fn type_text(&self, element_ref: &str, text: &str) -> Result<(), String> {
        self.inner.type_text(element_ref, text).await
    }

    async fn screenshot(&self) -> Result<Vec<u8>, String> {
        self.inner.screenshot().await
    }

    async fn drain_network(&self) -> Vec<NetRecord> {
        self.inner.drain_network().await
    }

    async fn back(&self) -> Result<(), String> {
        self.inner.back().await
    }

    async fn close(&self) {
        self.inner.close().await;
    }
}
