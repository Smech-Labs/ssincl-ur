//! QMP connection layer: handshake + id-correlated request/response.
//!
//! Generic over `BufRead` + `Write` so the protocol logic can be
//! unit-tested with `Cursor` / `Vec<u8>` mocks. Production wraps it
//! around a single `UnixStream` -- a `BufReader` over the reading
//! half and a `try_clone()` for the writing half.

#![allow(dead_code)]

use std::io::{BufRead, Write};

use serde_json::Value;

use crate::qmp::{self, Execute, Message};

pub(crate) struct QmpConn<R: BufRead, W: Write> {
    reader: R,
    writer: W,
    next_id: u64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConnError {
    #[error("QMP socket I/O failed: {0}")]
    Io(#[from] std::io::Error),

    #[error("QMP wire parse failed: {0}")]
    Parse(#[from] qmp::ParseError),

    #[error("QMP encode failed: {0}")]
    Encode(#[from] qmp::EncodeError),

    #[error("QMP server returned error ({class}): {desc}")]
    Server { class: String, desc: String },

    #[error("expected greeting on connect, got something else")]
    GreetingMissing,

    #[error("QMP socket closed unexpectedly")]
    Eof,
}

impl<R: BufRead, W: Write> QmpConn<R, W> {
    pub(crate) fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            next_id: 1,
        }
    }

    /// Consume the greeting and send `qmp_capabilities`. Must be
    /// the first operation; QEMU rejects every other command until
    /// the handshake completes. The capabilities response carries
    /// no id, so we accept the next non-event response.
    pub(crate) fn handshake(&mut self) -> Result<(), ConnError> {
        match self.read_message()? {
            Message::Greeting(_) => {}
            _ => return Err(ConnError::GreetingMissing),
        }
        self.send_execute(&qmp::negotiate_capabilities())?;
        loop {
            match self.read_message()? {
                Message::Response(r) => {
                    return match r.result {
                        Ok(_) => Ok(()),
                        Err(e) => Err(ConnError::Server {
                            class: e.class,
                            desc: e.desc,
                        }),
                    };
                }
                Message::Event(_) => continue,
                Message::Greeting(_) => return Err(ConnError::GreetingMissing),
            }
        }
    }

    /// Send `name` with optional `args`, await the id-correlated
    /// response, and return the unwrapped `return` value. Async
    /// events arriving in the meantime are discarded: the harness
    /// has no use for asynchronous notifications.
    pub(crate) fn execute(
        &mut self,
        name: &str,
        args: Option<Value>,
    ) -> Result<Value, ConnError> {
        let id = self.next_id;
        self.next_id += 1;
        let mut cmd = Execute::new(name).with_id(id);
        if let Some(a) = args {
            cmd = cmd.with_args(a)?;
        }
        self.send_execute(&cmd)?;

        loop {
            match self.read_message()? {
                Message::Response(r) if r.id == Some(id) => {
                    return match r.result {
                        Ok(v) => Ok(v),
                        Err(e) => Err(ConnError::Server {
                            class: e.class,
                            desc: e.desc,
                        }),
                    };
                }
                _ => continue,
            }
        }
    }

    fn send_execute(&mut self, cmd: &Execute) -> Result<(), ConnError> {
        let line = qmp::encode_execute(cmd)?;
        self.writer.write_all(line.as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        Ok(())
    }

    fn read_message(&mut self) -> Result<Message, ConnError> {
        let mut line = String::new();
        let n = self.reader.read_line(&mut line)?;
        if n == 0 {
            return Err(ConnError::Eof);
        }
        Ok(qmp::parse_message(line.trim())?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{BufReader, Cursor};

    type MockConn = QmpConn<BufReader<Cursor<Vec<u8>>>, Vec<u8>>;

    fn drive(server: &str) -> MockConn {
        let r = BufReader::new(Cursor::new(server.as_bytes().to_vec()));
        QmpConn::new(r, Vec::new())
    }

    fn written_lines(conn: &MockConn) -> Vec<String> {
        String::from_utf8(conn.writer.clone())
            .unwrap()
            .lines()
            .map(String::from)
            .collect()
    }

    const GREETING: &str = r#"{"QMP":{"version":{},"capabilities":[]}}"#;

    #[test]
    fn handshake_consumes_greeting_and_sends_capabilities() {
        let server = format!("{GREETING}\n{{\"return\":{{}}}}\n");
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let lines = written_lines(&conn);
        assert_eq!(lines.len(), 1);
        let cmd: Value = serde_json::from_str(&lines[0]).unwrap();
        assert_eq!(cmd["execute"], "qmp_capabilities");
        assert!(cmd.get("id").is_none());
    }

    #[test]
    fn handshake_skips_intervening_event_before_capabilities_response() {
        let evt = r#"{"event":"X","timestamp":{"seconds":0,"microseconds":0}}"#;
        let server = format!("{GREETING}\n{evt}\n{{\"return\":{{}}}}\n");
        let mut conn = drive(&server);
        conn.handshake().unwrap();
    }

    #[test]
    fn handshake_rejects_event_in_place_of_greeting() {
        let evt = r#"{"event":"X","timestamp":{"seconds":0,"microseconds":0}}"#;
        let mut conn = drive(evt);
        let e = conn.handshake().unwrap_err();
        assert!(matches!(e, ConnError::GreetingMissing));
    }

    #[test]
    fn handshake_surfaces_server_error_on_capabilities() {
        let server = format!(
            "{GREETING}\n{{\"error\":{{\"class\":\"GenericError\",\"desc\":\"nope\"}}}}\n"
        );
        let mut conn = drive(&server);
        let e = conn.handshake().unwrap_err();
        match e {
            ConnError::Server { class, desc } => {
                assert_eq!(class, "GenericError");
                assert_eq!(desc, "nope");
            }
            other => panic!("expected server err, got {other:?}"),
        }
    }

    #[test]
    fn handshake_errors_on_eof_before_greeting() {
        let mut conn = drive("");
        let e = conn.handshake().unwrap_err();
        assert!(matches!(e, ConnError::Eof));
    }

    #[test]
    fn execute_returns_response_value() {
        let server = format!(
            "{GREETING}\n{{\"return\":{{}}}}\n{{\"return\":{{\"status\":\"running\"}},\"id\":1}}\n"
        );
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let v = conn.execute("query-status", None).unwrap();
        assert_eq!(v["status"], "running");
    }

    #[test]
    fn execute_discards_events_then_returns() {
        let evt = r#"{"event":"STOP","timestamp":{"seconds":1,"microseconds":2}}"#;
        let server = format!(
            "{GREETING}\n{{\"return\":{{}}}}\n{evt}\n{{\"return\":{{\"x\":1}},\"id\":1}}\n"
        );
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let v = conn.execute("ping", None).unwrap();
        assert_eq!(v["x"], 1);
    }

    #[test]
    fn execute_surfaces_server_error() {
        let server = format!(
            "{GREETING}\n{{\"return\":{{}}}}\n{{\"error\":{{\"class\":\"X\",\"desc\":\"y\"}},\"id\":1}}\n"
        );
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let e = conn.execute("foo", None).unwrap_err();
        match e {
            ConnError::Server { class, desc } => {
                assert_eq!(class, "X");
                assert_eq!(desc, "y");
            }
            other => panic!("expected server err, got {other:?}"),
        }
    }

    #[test]
    fn execute_correlates_by_id_discarding_stale_responses() {
        // Server emits a stale response (id=99) followed by the
        // real one (id=1). The first must be discarded.
        let server = format!(
            "{GREETING}\n{{\"return\":{{}}}}\n{{\"return\":{{}},\"id\":99}}\n{{\"return\":{{\"ok\":true}},\"id\":1}}\n"
        );
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let v = conn.execute("foo", None).unwrap();
        assert_eq!(v["ok"], true);
    }

    #[test]
    fn execute_serialises_args_and_id() {
        let server = format!(
            "{GREETING}\n{{\"return\":{{}}}}\n{{\"return\":{{}},\"id\":1}}\n"
        );
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        conn.execute("snapshot-save", Some(json!({"tag":"snap1"})))
            .unwrap();
        let lines = written_lines(&conn);
        assert_eq!(lines.len(), 2);
        let cmd: Value = serde_json::from_str(&lines[1]).unwrap();
        assert_eq!(cmd["execute"], "snapshot-save");
        assert_eq!(cmd["arguments"]["tag"], "snap1");
        assert_eq!(cmd["id"], 1);
    }

    #[test]
    fn execute_assigns_monotonically_increasing_ids() {
        let server = format!(
            "{GREETING}\n{{\"return\":{{}}}}\n{{\"return\":{{}},\"id\":1}}\n{{\"return\":{{}},\"id\":2}}\n"
        );
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        conn.execute("a", None).unwrap();
        conn.execute("b", None).unwrap();
        let lines = written_lines(&conn);
        let c1: Value = serde_json::from_str(&lines[1]).unwrap();
        let c2: Value = serde_json::from_str(&lines[2]).unwrap();
        assert_eq!(c1["id"], 1);
        assert_eq!(c2["id"], 2);
    }

    #[test]
    fn read_surfaces_parse_error_when_server_garbles_a_line() {
        let server = format!("{GREETING}\n{{\"return\":{{}}}}\n{{ garbage }}\n");
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let e = conn.execute("x", None).unwrap_err();
        assert!(matches!(e, ConnError::Parse(_)));
    }

    #[test]
    fn eof_mid_command_surfaces_as_eof() {
        let server = format!("{GREETING}\n{{\"return\":{{}}}}\n");
        let mut conn = drive(&server);
        conn.handshake().unwrap();
        let e = conn.execute("x", None).unwrap_err();
        assert!(matches!(e, ConnError::Eof));
    }
}
