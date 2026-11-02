use std::io::{BufReader, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::Duration;

use crate::error::Error;
use crate::request::{self, Request};

/// A client that cannot get its request in, or take its response, in
/// this long loses the worker rather than holding it.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

const PANICKED: &str = r#"{"error":"internal error: request handler panicked"}"#;

type Handler = dyn Fn(&mut Request<'_>) -> HttpResponse + Send + Sync;

pub struct HttpResponse {
    pub status: u16,
    pub content_type: String,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn new(status: u16, content_type: &str, body: impl Into<Vec<u8>>) -> HttpResponse {
        HttpResponse {
            status,
            content_type: content_type.to_string(),
            body: body.into(),
        }
    }

    pub fn json(status: u16, body: impl Into<Vec<u8>>) -> HttpResponse {
        HttpResponse::new(status, "application/json", body)
    }
}

/// Running server. `join` blocks until the workers exit; `shutdown`
/// wakes the accept loop and joins them.
pub struct ServerHandle {
    listener: Arc<UnixListener>,
    path: PathBuf,
    stop: Arc<AtomicBool>,
    workers: Vec<JoinHandle<()>>,
}

impl ServerHandle {
    pub fn join(self) {
        for w in self.workers {
            let _ = w.join();
        }
    }

    pub fn shutdown(self) {
        self.stop.store(true, Ordering::SeqCst);
        // A worker parked in accept() wakes only for a connection, so
        // give each one. std's UnixListener never unlinks its path, so
        // an adopted socket file survives this.
        let path = self
            .listener
            .local_addr()
            .ok()
            .and_then(|a| a.as_pathname().map(Path::to_path_buf))
            .unwrap_or(self.path);
        for _ in 0..self.workers.len() {
            let _ = UnixStream::connect(&path);
        }
        for w in self.workers {
            let _ = w.join();
        }
    }
}

/// N-worker accept loop with per-request panic isolation: a handler
/// panic returns 500 and the worker survives.
///
/// Prefers the socket systemd passed, when a `.socket` unit is active,
/// and binds `socket` itself otherwise. Activation is what lets the
/// socket carry a `SocketMode` and `SocketGroup` the service's own
/// umask cannot set, so callers get it without a call-site change --
/// `socket` is then only the path reported in errors.
///
/// One request per connection: the response carries `Connection: close`
/// and the worker drops the stream. Nothing here streams, so there is
/// no keep-alive to starve.
pub fn serve_unix(
    socket: &Path,
    workers: usize,
    handle: impl Fn(&mut Request<'_>) -> HttpResponse + Send + Sync + 'static,
) -> Result<ServerHandle, Error> {
    let adopted = crate::activation::listener_from_env()?;
    let listener = match adopted {
        // systemd owns the socket file: binding, unlinking or
        // replacing it here would drop the mode and group it set.
        Some(listener) => listener,
        None => {
            // A stale socket file from a previous run would make bind fail.
            let _ = std::fs::remove_file(socket);
            UnixListener::bind(socket).map_err(|e| Error::Bind {
                path: socket.to_path_buf(),
                msg: e.to_string(),
            })?
        }
    };
    let listener = Arc::new(listener);
    let handle: Arc<Handler> = Arc::new(handle);
    let stop = Arc::new(AtomicBool::new(false));

    let mut pool = Vec::new();
    for _ in 0..workers.max(1) {
        let listener = Arc::clone(&listener);
        let handle = Arc::clone(&handle);
        let stop = Arc::clone(&stop);
        pool.push(std::thread::spawn(move || {
            while !stop.load(Ordering::SeqCst) {
                let stream = match listener.accept() {
                    Ok((stream, _)) => stream,
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                };
                if stop.load(Ordering::SeqCst) {
                    break;
                }
                serve_one(&*handle, stream);
            }
        }));
    }
    Ok(ServerHandle {
        listener,
        path: socket.to_path_buf(),
        stop,
        workers: pool,
    })
}

fn serve_one(handle: &Handler, stream: UnixStream) {
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    let Ok(peer) = stream.try_clone() else { return };
    let mut writer = stream;
    let mut reader = BufReader::new(peer);
    let head = match request::read_head(&mut reader) {
        Ok(Some(head)) => head,
        // A connect that sent nothing: our own shutdown wake-up looks
        // like this, as does a client that changed its mind.
        Ok(None) => return,
        Err(e) => {
            let body = serde_error(&e.to_string());
            let _ = write_response(&mut writer, &HttpResponse::json(400, body));
            return;
        }
    };
    let head_only = head.method.eq_ignore_ascii_case("HEAD");
    let mut request = request::request(head, &mut reader);
    let response = catch_unwind(AssertUnwindSafe(|| handle(&mut request)))
        .unwrap_or_else(|_| HttpResponse::json(500, PANICKED));
    let _ = if head_only {
        write_head_only(&mut writer, &response)
    } else {
        write_response(&mut writer, &response)
    };
}

fn serde_error(msg: &str) -> String {
    let escaped: String = msg
        .chars()
        .filter(|c| !c.is_control())
        .flat_map(|c| match c {
            '"' | '\\' => vec!['\\', c],
            _ => vec![c],
        })
        .collect();
    format!(r#"{{"error":"{escaped}"}}"#)
}

/// A HEAD reports the length a GET would send but carries no body.
fn write_head_only<W: Write>(writer: &mut W, response: &HttpResponse) -> std::io::Result<()> {
    writer.write_all(response_head(response).as_bytes())?;
    writer.flush()
}

fn write_response<W: Write>(writer: &mut W, response: &HttpResponse) -> std::io::Result<()> {
    writer.write_all(response_head(response).as_bytes())?;
    writer.write_all(&response.body)?;
    writer.flush()
}

fn response_head(response: &HttpResponse) -> String {
    // A header value is written verbatim, so anything that could end
    // the line early is replaced rather than escaped.
    let visible = response
        .content_type
        .bytes()
        .all(|b| b == b'\t' || (0x20..0x7f).contains(&b));
    let content_type = if visible {
        response.content_type.as_str()
    } else {
        "application/octet-stream"
    };
    format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        response.status,
        reason(response.status),
        content_type,
        response.body.len(),
    )
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        409 => "Conflict",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        _ if status < 400 => "OK",
        _ => "Error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rendered(response: &HttpResponse) -> String {
        let mut out = Vec::new();
        write_response(&mut out, response).unwrap();
        String::from_utf8_lossy(&out).into_owned()
    }

    #[test]
    fn a_response_carries_its_length_and_closes_the_connection() {
        let out = rendered(&HttpResponse::json(200, "{}"));
        assert_eq!(
            out,
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\
             Content-Length: 2\r\nConnection: close\r\n\r\n{}"
        );
    }

    #[test]
    fn a_content_type_that_could_split_the_response_is_replaced() {
        for bad in ["text/x\r\nX-Evil: 1", "text/x\nX-Evil: 1", "text/\u{0}x"] {
            let out = rendered(&HttpResponse::new(200, bad, ""));
            assert!(
                out.contains("Content-Type: application/octet-stream"),
                "{bad:?} gave {out:?}"
            );
            assert!(!out.contains("X-Evil"), "{bad:?} gave {out:?}");
        }
    }

    #[test]
    fn a_tab_is_a_legal_header_value_byte_and_survives() {
        let out = rendered(&HttpResponse::new(200, "text/x;\ta=b", ""));
        assert!(out.contains("Content-Type: text/x;\ta=b"), "{out:?}");
    }

    #[test]
    fn an_unknown_status_still_renders_a_reason() {
        assert!(rendered(&HttpResponse::json(599, "")).starts_with("HTTP/1.1 599 Error\r\n"));
        assert!(rendered(&HttpResponse::json(302, "")).starts_with("HTTP/1.1 302 OK\r\n"));
    }

    #[test]
    fn a_head_reports_the_length_it_withholds() {
        let response = HttpResponse::json(200, "{\"a\":1}");
        let mut out = Vec::new();
        write_head_only(&mut out, &response).unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("Content-Length: 7\r\n"), "{out:?}");
        assert!(out.ends_with("\r\n\r\n"), "{out:?}");
        assert!(!out.contains("{\"a\":1}"), "{out:?}");
    }

    #[test]
    fn a_protocol_error_renders_as_json_without_control_bytes() {
        let body = serde_error("bad \"quote\" and \n newline");
        assert_eq!(body, r#"{"error":"bad \"quote\" and  newline"}"#);
    }
}
