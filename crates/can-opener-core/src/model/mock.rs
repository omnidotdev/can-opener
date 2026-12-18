//! Scripted provider for tests and offline runs

use std::collections::VecDeque;
use std::sync::Mutex;

use serde_json::{Value, json};

use super::{Provider, Reply, Stop, Turn, Usage};
use crate::{Error, Result};

impl Reply {
    fn scripted(content: Vec<Value>, stop: Stop) -> Self {
        Self {
            content,
            stop,
            usage: Usage::default(),
            model: "mock".to_owned(),
            invalid_tool_inputs: Vec::new(),
        }
    }

    /// A reply with one text block that ends the turn
    #[must_use]
    pub fn text(text: impl Into<String>) -> Self {
        Self::scripted(
            vec![json!({ "type": "text", "text": text.into() })],
            Stop::EndTurn,
        )
    }

    /// A reply with one tool call
    #[must_use]
    pub fn tool_use(id: impl Into<String>, name: impl Into<String>, input: Value) -> Self {
        Self::tool_uses(vec![(id.into(), name.into(), input)])
    }

    /// A reply with several tool calls, in order
    #[must_use]
    pub fn tool_uses(calls: Vec<(String, String, Value)>) -> Self {
        let content = calls
            .into_iter()
            .map(|(id, name, input)| {
                json!({ "type": "tool_use", "id": id, "name": name, "input": input })
            })
            .collect();

        Self::scripted(content, Stop::ToolUse)
    }

    /// A refusal with no content
    #[must_use]
    pub fn refusal(category: impl Into<String>, explanation: impl Into<String>) -> Self {
        Self::scripted(
            Vec::new(),
            Stop::Refusal {
                category: category.into(),
                explanation: explanation.into(),
            },
        )
    }
}

/// Replays canned replies in order and records every turn it receives
#[derive(Debug)]
pub struct ScriptedProvider {
    replies: Mutex<VecDeque<Result<Reply>>>,
    turns: Mutex<Vec<Turn>>,
}

impl ScriptedProvider {
    /// Script the replies, returned one per `send`
    #[must_use]
    pub fn new(replies: Vec<Reply>) -> Self {
        Self::from_results(replies.into_iter().map(Ok).collect())
    }

    /// Script replies and errors, returned one per `send`
    #[must_use]
    pub fn from_results(results: Vec<Result<Reply>>) -> Self {
        Self {
            replies: Mutex::new(results.into()),
            turns: Mutex::new(Vec::new()),
        }
    }

    /// Every turn received so far, in order
    ///
    /// # Panics
    ///
    /// Panics if another thread panicked while recording a turn
    #[must_use]
    pub fn turns(&self) -> Vec<Turn> {
        self.turns.lock().expect("turns lock poisoned").clone()
    }
}

#[async_trait::async_trait]
impl Provider for ScriptedProvider {
    async fn send(&self, turn: &Turn) -> Result<Reply> {
        self.turns
            .lock()
            .expect("turns lock poisoned")
            .push(turn.clone());

        self.replies
            .lock()
            .expect("replies lock poisoned")
            .pop_front()
            .unwrap_or_else(|| Err(Error::Config("script exhausted".to_owned())))
    }

    fn id(&self) -> String {
        "mock:scripted".to_owned()
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::ScriptedProvider;
    use crate::Error;
    use crate::model::{Effort, Provider, Reply, Stop, Turn};

    fn turn(text: &str) -> Turn {
        Turn {
            system: text.to_owned(),
            tools: Vec::new(),
            messages: Vec::new(),
            effort: Effort::Low,
        }
    }

    #[tokio::test]
    async fn replies_in_order_and_records_turns() {
        let provider = ScriptedProvider::new(vec![
            Reply::text("one"),
            Reply::tool_use("t1", "read", json!({ "a": 1 })),
        ]);

        let first = provider.send(&turn("a")).await.unwrap();
        let second = provider.send(&turn("b")).await.unwrap();

        assert_eq!(first.content[0]["text"], "one");
        assert_eq!(first.stop, Stop::EndTurn);
        assert_eq!(second.stop, Stop::ToolUse);
        assert_eq!(second.content[0]["input"], json!({ "a": 1 }));

        let systems: Vec<String> = provider.turns().into_iter().map(|t| t.system).collect();

        assert_eq!(systems, ["a", "b"]);
        assert_eq!(provider.id(), "mock:scripted");
    }

    #[tokio::test]
    async fn exhausted_script_is_a_config_error_and_still_records() {
        let provider = ScriptedProvider::new(vec![]);

        let err = provider.send(&turn("a")).await.unwrap_err();

        assert!(matches!(err, Error::Config(ref m) if m == "script exhausted"));
        assert_eq!(provider.turns().len(), 1);
    }

    #[test]
    fn constructors_build_expected_replies() {
        let multi = Reply::tool_uses(vec![
            ("a".to_owned(), "x".to_owned(), json!({})),
            ("b".to_owned(), "y".to_owned(), json!({})),
        ]);
        let refusal = Reply::refusal("cyber", "no");

        assert_eq!(multi.content.len(), 2);
        assert_eq!(multi.content[1]["id"], "b");
        assert_eq!(
            refusal.stop,
            Stop::Refusal {
                category: "cyber".to_owned(),
                explanation: "no".to_owned()
            }
        );
    }
}
