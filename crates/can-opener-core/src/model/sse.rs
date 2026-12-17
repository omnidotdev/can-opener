//! Minimal server-sent events parser

/// One dispatched event
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
    /// Event name, `message` when the stream gave none
    pub event: String,
    /// Data lines joined with `\n`
    pub data: String,
}

/// Incremental parser fed with raw response chunks
#[derive(Debug, Default)]
pub struct SseParser {
    buf: Vec<u8>,
    event: String,
    data: Vec<String>,
}

impl SseParser {
    /// Feed a chunk and return every event it completes
    pub fn feed(&mut self, chunk: &[u8]) -> Vec<SseEvent> {
        self.buf.extend_from_slice(chunk);

        let mut events = Vec::new();
        let mut start = 0;

        // Lines split on LF only; a newline byte never appears inside a UTF-8 sequence
        while let Some(offset) = self.buf[start..].iter().position(|&b| b == b'\n') {
            let end = start + offset;
            let raw = &self.buf[start..end];
            let raw = raw.strip_suffix(b"\r").unwrap_or(raw);
            let line = String::from_utf8_lossy(raw).into_owned();

            start = end + 1;

            if let Some(event) = self.line(&line) {
                events.push(event);
            }
        }

        self.buf.drain(..start);

        events
    }

    /// Flush a final event the stream did not terminate with a blank line
    pub fn finish(&mut self) -> Option<SseEvent> {
        if !self.buf.is_empty() {
            let raw = std::mem::take(&mut self.buf);
            let raw = raw.strip_suffix(b"\r").unwrap_or(&raw);

            self.line(&String::from_utf8_lossy(raw));
        }

        self.dispatch()
    }

    fn line(&mut self, line: &str) -> Option<SseEvent> {
        if line.is_empty() {
            return self.dispatch();
        }

        if line.starts_with(':') {
            return None;
        }

        let (field, value) = line.split_once(':').map_or((line, ""), |(field, value)| {
            (field, value.strip_prefix(' ').unwrap_or(value))
        });

        match field {
            "event" => value.clone_into(&mut self.event),
            "data" => self.data.push(value.to_owned()),
            _ => {}
        }

        None
    }

    fn dispatch(&mut self) -> Option<SseEvent> {
        let event = std::mem::take(&mut self.event);

        if self.data.is_empty() {
            return None;
        }

        Some(SseEvent {
            event: if event.is_empty() {
                "message".to_owned()
            } else {
                event
            },
            data: std::mem::take(&mut self.data).join("\n"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{SseEvent, SseParser};

    fn event(event: &str, data: &str) -> SseEvent {
        SseEvent {
            event: event.to_owned(),
            data: data.to_owned(),
        }
    }

    #[test]
    fn parses_lf_events() {
        let mut parser = SseParser::default();

        let events = parser.feed(b"event: ping\ndata: {}\n\nevent: a\ndata: 1\n\n");

        assert_eq!(events, vec![event("ping", "{}"), event("a", "1")]);
    }

    #[test]
    fn parses_crlf_events() {
        let mut parser = SseParser::default();

        let events = parser.feed(b"event: ping\r\ndata: {}\r\n\r\n");

        assert_eq!(events, vec![event("ping", "{}")]);
    }

    #[test]
    fn joins_multi_line_data() {
        let mut parser = SseParser::default();

        let events = parser.feed(b"data: one\ndata:two\n\n");

        assert_eq!(events, vec![event("message", "one\ntwo")]);
    }

    #[test]
    fn skips_comments_and_unknown_fields() {
        let mut parser = SseParser::default();

        let events = parser.feed(b": keepalive\nid: 7\nretry: 100\nevent: x\ndata: y\n\n");

        assert_eq!(events, vec![event("x", "y")]);
    }

    #[test]
    fn blank_line_without_data_dispatches_nothing() {
        let mut parser = SseParser::default();

        let events = parser.feed(b"\n\nevent: lonely\n\ndata: z\n\n");

        assert_eq!(events, vec![event("message", "z")]);
    }

    #[test]
    fn handles_events_split_across_chunks() {
        let mut parser = SseParser::default();
        let input = "event: delta\r\ndata: {\"text\":\"héllo\"}\r\n\r\n".as_bytes();

        let events: Vec<_> = input
            .iter()
            .flat_map(|byte| parser.feed(&[*byte]))
            .collect();

        assert_eq!(events, vec![event("delta", "{\"text\":\"héllo\"}")]);
    }

    #[test]
    fn finish_flushes_a_final_event_without_trailing_blank_line() {
        let mut parser = SseParser::default();

        assert_eq!(parser.feed(b"event: end\ndata: last"), Vec::new());
        assert_eq!(parser.finish(), Some(event("end", "last")));
    }
}
