use std::io::{BufRead, BufReader, Write};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::Duration;

use serde_json::{Value, json};

#[derive(Debug)]
pub enum ClientError {
    Io(std::io::Error),
    /// The server closed its output before answering a request.
    Eof,
    Parse {
        line: String,
        source: serde_json::Error,
    },
    /// JSON-RPC error envelope from the server.
    Rpc {
        code: i64,
        message: String,
    },
    /// A `tools/call` answered with `isError: true`; `message` is
    /// the tool's error text.
    Tool {
        message: String,
    },
    /// Structurally valid JSON that violates the response contract
    /// (wrong id, missing result, missing content text).
    Protocol {
        message: String,
    },
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Io(e) => write!(f, "io: {e}"),
            Self::Eof => write!(f, "server closed the stream mid-request"),
            Self::Parse { line, source } => write!(f, "unparseable response {line:?}: {source}"),
            Self::Rpc { code, message } => write!(f, "rpc error {code}: {message}"),
            Self::Tool { message } => write!(f, "tool error: {message}"),
            Self::Protocol { message } => write!(f, "protocol violation: {message}"),
        }
    }
}

impl std::error::Error for ClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(e) => Some(e),
            Self::Parse { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl From<std::io::Error> for ClientError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

/// A synchronous JSON-RPC client over any line-oriented byte pair.
/// Generic so tests drive it over in-process pipes; production use
/// goes through [`SpawnedClient`].
pub struct Client<R: BufRead, W: Write> {
    reader: R,
    writer: W,
    next_id: u64,
}

impl<R: BufRead, W: Write> Client<R, W> {
    pub fn new(reader: R, writer: W) -> Self {
        Self {
            reader,
            writer,
            next_id: 1,
        }
    }

    fn send(&mut self, msg: &Value) -> Result<(), ClientError> {
        self.writer.write_all(msg.to_string().as_bytes())?;
        self.writer.write_all(b"\n")?;
        self.writer.flush()?;
        Ok(())
    }

    pub fn notify(&mut self, method: &str, params: Value) -> Result<(), ClientError> {
        self.send(&json!({
            "jsonrpc": "2.0",
            "method": method,
            "params": params,
        }))
    }

    pub fn request(&mut self, method: &str, params: Value) -> Result<Value, ClientError> {
        let id = self.next_id;
        self.next_id += 1;
        self.send(&json!({
            "jsonrpc": "2.0",
            "id": id,
            "method": method,
            "params": params,
        }))?;
        let mut line = Vec::new();
        loop {
            match crate::read_json_line(&mut self.reader, &mut line)? {
                crate::Line::Eof => return Err(ClientError::Eof),
                crate::Line::TooLong => {
                    return Err(ClientError::Protocol {
                        message: format!("response line exceeds {} bytes", crate::MAX_LINE),
                    });
                }
                crate::Line::Data => {}
            }
            let mut v: Value = serde_json::from_slice(&line).map_err(|source| ClientError::Parse {
                line: String::from_utf8_lossy(&line).into_owned(),
                source,
            })?;
            if v.get("id").is_none() && v.get("method").is_some() {
                continue;
            }
            let null_id_error = v.get("id") == Some(&Value::Null) && v.get("error").is_some();
            if !null_id_error && v.get("id").and_then(Value::as_u64) != Some(id) {
                return Err(ClientError::Protocol {
                    message: format!(
                        "response id {:?} does not match request id {id}",
                        v.get("id")
                    ),
                });
            }
            if let Some(err) = v.get("error") {
                return Err(ClientError::Rpc {
                    code: err.get("code").and_then(Value::as_i64).unwrap_or(0),
                    message: err
                        .get("message")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                });
            }
            return v.get_mut("result").map(Value::take).ok_or(ClientError::Protocol {
                message: "response carries neither result nor error".to_string(),
            });
        }
    }

    /// Perform the MCP initialize handshake: an `initialize` request
    /// followed by the `notifications/initialized` notification.
    /// Returns the server's initialize result.
    pub fn initialize(&mut self, name: &str, version: &str) -> Result<Value, ClientError> {
        let result = self.request(
            "initialize",
            json!({
                "protocolVersion": crate::PROTOCOL_VERSION,
                "clientInfo": { "name": name, "version": version },
                "capabilities": {},
            }),
        )?;
        self.notify("notifications/initialized", json!({}))?;
        Ok(result)
    }

    /// Call an MCP tool and unwrap the content envelope. The first
    /// content entry's text is parsed as JSON when possible (the
    /// workspace's servers emit JSON payloads as text), otherwise
    /// returned as a JSON string. `isError: true` becomes
    /// [`ClientError::Tool`] carrying the tool's message.
    pub fn tool_call(&mut self, tool: &str, arguments: Value) -> Result<Value, ClientError> {
        let result = self.request(
            "tools/call",
            json!({ "name": tool, "arguments": arguments }),
        )?;
        let text = result
            .get("content")
            .and_then(|c| c.get(0))
            .and_then(|e| e.get("text"))
            .and_then(Value::as_str)
            .ok_or_else(|| ClientError::Protocol {
                message: format!("tools/call result for {tool:?} has no content text"),
            })?;
        if result.get("isError").and_then(Value::as_bool) == Some(true) {
            return Err(ClientError::Tool {
                message: text.to_string(),
            });
        }
        Ok(serde_json::from_str(text).unwrap_or_else(|_| Value::String(text.to_string())))
    }
}

const EXIT_POLL: Duration = Duration::from_millis(20);
/// How many [`EXIT_POLL`]s a server gets to exit after its stdin closes
/// before it is killed.
#[cfg(not(test))]
const EXIT_POLLS: u32 = 500;
#[cfg(test)]
const EXIT_POLLS: u32 = 50;

/// A [`Client`] wired to a spawned MCP server process over its
/// stdin/stdout. Dropping it closes the server's stdin and waits for
/// exit -- the workspace's servers all return from their serve loop
/// at EOF, which is the shutdown contract -- killing it after
/// [`EXIT_POLLS`] polls (10s).
pub struct SpawnedClient {
    client: Option<Client<BufReader<ChildStdout>, ChildStdin>>,
    child: Arc<Mutex<Child>>,
    watchdog: Option<(mpsc::Sender<()>, JoinHandle<()>)>,
    timed_out: Arc<AtomicBool>,
}

impl SpawnedClient {
    pub fn spawn(cmd: &mut Command) -> std::io::Result<Self> {
        Self::spawn_inner(cmd, None)
    }

    /// As [`Self::spawn`], but the server is killed if it is still
    /// running `deadline` after spawn, so a wedged server fails the
    /// pending request (EOF) instead of blocking it forever.
    pub fn spawn_with_deadline(cmd: &mut Command, deadline: Duration) -> std::io::Result<Self> {
        Self::spawn_inner(cmd, Some(deadline))
    }

    fn spawn_inner(cmd: &mut Command, deadline: Option<Duration>) -> std::io::Result<Self> {
        let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
        let stdin = child.stdin.take().expect("piped stdin");
        let stdout = child.stdout.take().expect("piped stdout");
        let child = Arc::new(Mutex::new(child));
        let timed_out = Arc::new(AtomicBool::new(false));
        let watchdog = deadline.map(|deadline| {
            let (tx, rx) = mpsc::channel::<()>();
            let (child, timed_out) = (Arc::clone(&child), Arc::clone(&timed_out));
            let handle = std::thread::spawn(move || {
                if let Err(RecvTimeoutError::Timeout) = rx.recv_timeout(deadline) {
                    timed_out.store(true, Ordering::SeqCst);
                    let _ = child.lock().unwrap_or_else(PoisonError::into_inner).kill();
                }
            });
            (tx, handle)
        });
        Ok(Self {
            client: Some(Client::new(BufReader::new(stdout), stdin)),
            child,
            watchdog,
            timed_out,
        })
    }

    pub fn client(&mut self) -> &mut Client<BufReader<ChildStdout>, ChildStdin> {
        self.client.as_mut().expect("present until drop")
    }

    /// Whether the deadline passed and the server was killed.
    pub fn timed_out(&self) -> bool {
        self.timed_out.load(Ordering::SeqCst)
    }
}

impl Drop for SpawnedClient {
    fn drop(&mut self) {
        // Drop the client first so the child sees stdin EOF and
        // exits; only then reap it.
        self.client = None;
        // The watchdog stays armed through the grace: a deadline shorter than
        // it still cuts a server that answered but will not exit. Its kill
        // is a no-op once the child is reaped, so no pid can be reused.
        let lock = || self.child.lock().unwrap_or_else(PoisonError::into_inner);
        for _ in 0..EXIT_POLLS {
            // Bound first: a guard held across the sleep would block the watchdog.
            let running = matches!(lock().try_wait(), Ok(None));
            if !running {
                break;
            }
            std::thread::sleep(EXIT_POLL);
        }
        if let Some((tx, handle)) = self.watchdog.take() {
            drop(tx);
            let _ = handle.join();
        }
        let mut child = lock();
        if let Ok(None) = child.try_wait() {
            let _ = child.kill();
        }
        let _ = child.wait();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixStream;
    use std::time::Instant;
    use crate::tests::EofGuard;
    use crate::{Request, error_response, serve, success_response};

    fn paired(
        handle: impl FnMut(Request) -> Option<String> + Send + 'static,
    ) -> Client<BufReader<UnixStream>, UnixStream> {
        let (client, server) = UnixStream::pair().unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let server_rx = BufReader::new(server.try_clone().unwrap());
        std::thread::spawn(move || {
            let _ = serve(server_rx, server, handle);
        });
        Client::new(BufReader::new(client.try_clone().unwrap()), client)
    }

    #[test]
    fn error_display_and_source_per_variant() {
        use std::error::Error as _;
        let io = ClientError::Io(std::io::Error::other("boom"));
        assert_eq!(io.to_string(), "io: boom");
        assert!(io.source().is_some());

        assert_eq!(ClientError::Eof.to_string(), "server closed the stream mid-request");
        assert!(ClientError::Eof.source().is_none());

        let parse = ClientError::Parse {
            line: "{".into(),
            source: serde_json::from_str::<Value>("{").unwrap_err(),
        };
        assert!(parse.to_string().starts_with("unparseable response"));
        assert!(parse.source().is_some());

        assert_eq!(
            ClientError::Rpc { code: -7, message: "nope".into() }.to_string(),
            "rpc error -7: nope"
        );
        assert!(ClientError::Rpc { code: -7, message: "nope".into() }.source().is_none());
        assert_eq!(ClientError::Tool { message: "broke".into() }.to_string(), "tool error: broke");
        assert_eq!(
            ClientError::Protocol { message: "bad".into() }.to_string(),
            "protocol violation: bad"
        );
    }

    #[test]
    fn request_ids_increment_per_call() {
        // The server records each request id; `next_id += 1 -> *= 1` would
        // freeze the id at 1, so the captured ids stay [1, 1].
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_srv = seen.clone();
        let mut c = paired(move |req| {
            let id = req.id?;
            seen_srv.lock().unwrap().push(id.clone());
            Some(success_response(&id, json!({})))
        });
        c.request("a", json!({})).unwrap();
        c.request("b", json!({})).unwrap();
        assert_eq!(*seen.lock().unwrap(), vec![json!(1), json!(2)]);
    }

    #[test]
    fn request_round_trips_result() {
        let mut c = paired(|req| {
            let id = req.id?;
            Some(success_response(
                &id,
                json!({ "method": req.method, "params": req.params }),
            ))
        });
        let v = c.request("ping", json!({ "k": 1 })).unwrap();
        assert_eq!(v["method"], "ping");
        assert_eq!(v["params"]["k"], 1);
        let v2 = c.request("pong", json!(null)).unwrap();
        assert_eq!(v2["method"], "pong");
    }

    #[test]
    fn rpc_error_envelope_surfaces_as_rpc_error() {
        let mut c = paired(|req| Some(error_response(req.id.as_ref(), -32601, "nope")));
        match c.request("missing", json!({})).unwrap_err() {
            ClientError::Rpc { code, message } => {
                assert_eq!(code, -32601);
                assert_eq!(message, "nope");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn mismatched_id_is_a_protocol_error() {
        let mut c = paired(|req| {
            req.id.as_ref()?;
            Some(success_response(&json!(999), json!({})))
        });
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Protocol { message } => assert!(message.contains("999"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn notification_before_response_is_skipped() {
        let mut c = paired(|req| {
            let id = req.id?;
            let note = json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": {} });
            Some(format!("{note}\n{}", success_response(&id, json!({ "ok": 1 }))))
        });
        assert_eq!(c.request("ping", json!({})).unwrap()["ok"], 1);
    }

    #[test]
    fn null_id_error_reply_surfaces_as_rpc_error() {
        let mut c = paired(|req| {
            req.id?;
            Some(error_response(None, crate::PARSE_ERROR, "parse error: x"))
        });
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Rpc { code, message } => {
                assert_eq!(code, crate::PARSE_ERROR);
                assert_eq!(message, "parse error: x");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn null_id_without_error_is_a_protocol_error() {
        let mut c = paired(|req| {
            req.id?;
            Some(success_response(&Value::Null, json!({})))
        });
        assert!(matches!(c.request("ping", json!({})), Err(ClientError::Protocol { .. })));
    }

    #[test]
    fn string_id_does_not_match_numeric_request_id() {
        let mut c = paired(|req| {
            req.id?;
            Some(success_response(&json!("1"), json!({})))
        });
        assert!(matches!(c.request("ping", json!({})), Err(ClientError::Protocol { .. })));
    }

    #[test]
    fn response_with_result_and_error_is_an_rpc_error() {
        let mut c = paired(|req| {
            let id = req.id?;
            let err = json!({ "code": -1, "message": "m" });
            Some(json!({ "jsonrpc": "2.0", "id": id, "result": {}, "error": err }).to_string())
        });
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Rpc { code, message } => assert_eq!((code, message.as_str()), (-1, "m")),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn blank_lines_before_response_are_skipped() {
        let input = b"\n  \n\t\n{\"id\":1,\"result\":7}\n";
        let mut c = Client::new(EofGuard::new(&input[..]), Vec::new());
        assert_eq!(c.request("ping", json!({})).unwrap(), json!(7));
    }

    #[test]
    fn response_without_id_or_method_is_a_protocol_error() {
        let mut c = Client::new(EofGuard::new(&b"{\"result\":7}\n"[..]), Vec::new());
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Protocol { message } => assert!(message.contains("None"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn missing_result_is_a_protocol_error() {
        let mut c = paired(|req| {
            let id = req.id?;
            Some(json!({ "jsonrpc": "2.0", "id": id }).to_string())
        });
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Protocol { message } => {
                assert!(message.contains("neither result nor error"), "{message}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn eof_before_response_is_eof_error() {
        let mut c = Client::new(EofGuard::new(&b""[..]), Vec::new());
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Eof => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn unparseable_response_line_is_a_parse_error() {
        let mut c = Client::new(EofGuard::new(&b"}}garbage\n"[..]), Vec::new());
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Parse { line, .. } => assert_eq!(line, "}}garbage"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn invalid_utf8_response_line_is_a_parse_error() {
        let mut c = Client::new(EofGuard::new(&b"\xff\xfe\n"[..]), Vec::new());
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Parse { line, .. } => assert_eq!(line, "\u{fffd}\u{fffd}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn overlong_response_line_is_a_protocol_error() {
        let input = vec![b'a'; crate::MAX_LINE as usize + 2];
        let mut c = Client::new(EofGuard::new(&input[..]), Vec::new());
        match c.request("ping", json!({})).unwrap_err() {
            ClientError::Protocol { message } => assert!(message.contains("exceeds"), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn initialize_handshake_sends_initialized_notification() {
        let seen = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen_srv = seen.clone();
        let mut c = paired(move |req| {
            seen_srv
                .lock()
                .unwrap()
                .push((req.method.clone(), req.id.is_some()));
            let id = req.id?;
            Some(success_response(&id, json!({ "serverInfo": {} })))
        });
        let v = c.initialize("test-client", "0.0.0").unwrap();
        assert!(v.get("serverInfo").is_some());
        // request a second time so the notification has definitely
        // been consumed by the serve loop before we assert
        c.request("ping", json!({})).unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0], ("initialize".to_string(), true));
        assert_eq!(seen[1], ("notifications/initialized".to_string(), false));
    }

    #[test]
    fn tool_call_unwraps_json_text_payload() {
        let mut c = paired(|req| {
            let id = req.id?;
            assert_eq!(req.method, "tools/call");
            assert_eq!(req.params["name"], "frob");
            assert_eq!(req.params["arguments"]["x"], 7);
            Some(success_response(
                &id,
                json!({
                    "content": [ { "type": "text", "text": "{\"ok\": true}" } ],
                    "isError": false,
                }),
            ))
        });
        let v = c.tool_call("frob", json!({ "x": 7 })).unwrap();
        assert_eq!(v["ok"], true);
    }

    #[test]
    fn tool_call_error_envelope_carries_tool_message() {
        let mut c = paired(|req| {
            let id = req.id?;
            Some(success_response(
                &id,
                json!({
                    "content": [ { "type": "text", "text": "frob: it broke" } ],
                    "isError": true,
                }),
            ))
        });
        match c.tool_call("frob", json!({})).unwrap_err() {
            ClientError::Tool { message } => assert_eq!(message, "frob: it broke"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tool_call_non_json_text_passes_through_as_string() {
        let mut c = paired(|req| {
            let id = req.id?;
            Some(success_response(
                &id,
                json!({ "content": [ { "type": "text", "text": "plain words" } ] }),
            ))
        });
        assert_eq!(c.tool_call("t", json!({})).unwrap(), json!("plain words"));
    }

    #[test]
    fn tool_call_without_content_text_is_a_protocol_error() {
        let mut c = paired(|req| {
            let id = req.id?;
            Some(success_response(&id, json!({ "content": [] })))
        });
        match c.tool_call("t", json!({})).unwrap_err() {
            ClientError::Protocol { message } => assert!(message.contains("\"t\""), "{message}"),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn tool_call_is_error_without_content_text_is_a_protocol_error() {
        let mut c = paired(|req| {
            let id = req.id?;
            Some(success_response(&id, json!({ "content": [], "isError": true })))
        });
        assert!(matches!(c.tool_call("t", json!({})), Err(ClientError::Protocol { .. })));
    }

    #[test]
    fn spawned_client_round_trips_and_reaps_on_drop() {
        let mut sc = SpawnedClient::spawn_with_deadline(
            Command::new("sh").args([
                "-c",
                r#"read line; printf '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n'"#,
            ]),
            Duration::from_secs(5),
        )
        .unwrap();
        let v = sc.client().request("ping", json!({})).unwrap();
        assert_eq!(v["ok"], true);
        drop(sc);
    }

    #[test]
    fn spawned_client_drop_closes_stdin_so_the_child_exits() {
        let sc = SpawnedClient::spawn(&mut Command::new("cat")).unwrap();
        drop(sc);
    }

    #[test]
    fn a_server_past_its_deadline_is_killed_and_the_request_fails() {
        let started = Instant::now();
        let mut sc = SpawnedClient::spawn_with_deadline(
            Command::new("sh").args(["-c", "exec sleep 100"]),
            Duration::from_millis(200),
        )
        .unwrap();
        assert!(sc.client().request("ping", json!({})).is_err());
        assert!(sc.timed_out());
        drop(sc);
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    fn a_server_that_ignores_eof_is_killed_at_drop() {
        let started = Instant::now();
        let sc = SpawnedClient::spawn(Command::new("sh").args(["-c", "exec sleep 100"])).unwrap();
        assert!(!sc.timed_out());
        let child = Arc::clone(&sc.child);
        drop(sc);
        assert!(started.elapsed() < Duration::from_secs(5));
        let status = child.lock().unwrap().try_wait().unwrap();
        assert!(status.is_some_and(|s| s.code().is_none()), "{status:?}");
    }

    #[test]
    fn a_server_exiting_after_eof_is_reaped_not_killed() {
        let sc = SpawnedClient::spawn(
            Command::new("sh").args(["-c", "cat >/dev/null; sleep 0.1; exit 3"]),
        )
        .unwrap();
        let child = Arc::clone(&sc.child);
        drop(sc);
        let status = child.lock().unwrap().try_wait().unwrap();
        assert_eq!(status.and_then(|s| s.code()), Some(3), "{status:?}");
    }

    #[test]
    fn a_prompt_server_is_not_killed_by_its_deadline() {
        let mut sc = SpawnedClient::spawn_with_deadline(
            Command::new("sh").args([
                "-c",
                r#"read line; printf '{"jsonrpc":"2.0","id":1,"result":{"ok":true}}\n'"#,
            ]),
            Duration::from_secs(5),
        )
        .unwrap();
        assert_eq!(sc.client().request("ping", json!({})).unwrap()["ok"], true);
        assert!(!sc.timed_out());
    }

    #[test]
    fn spawn_of_missing_binary_is_an_error() {
        assert!(SpawnedClient::spawn(&mut Command::new("/nonexistent/mcp-server")).is_err());
    }

    #[test]
    fn child_exiting_before_responding_is_eof() {
        let mut sc = SpawnedClient::spawn_with_deadline(
            Command::new("sh").args(["-c", "read line; exit 0"]),
            Duration::from_secs(5),
        )
        .unwrap();
        match sc.client().request("ping", json!({})).unwrap_err() {
            ClientError::Eof => {}
            other => panic!("{other:?}"),
        }
    }
}
