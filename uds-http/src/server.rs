use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::Arc;
use std::thread::JoinHandle;

use crate::error::Error;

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
/// unblocks the accept loop and joins them.
pub struct ServerHandle {
    server: Arc<tiny_http::Server>,
    workers: Vec<JoinHandle<()>>,
    activated: bool,
}

impl ServerHandle {
    pub fn join(self) {
        for w in self.workers {
            let _ = w.join();
        }
        release(self.server, self.activated);
    }

    pub fn shutdown(self) {
        // tiny_http's unblock() queues a single wake-up sentinel;
        // each blocked worker consumes one.
        for _ in 0..self.workers.len() {
            self.server.unblock();
        }
        for w in self.workers {
            let _ = w.join();
        }
        release(self.server, self.activated);
    }
}

// tiny_http's Drop unlinks the listener's path, which for an adopted
// socket is the file systemd owns.
fn release(server: Arc<tiny_http::Server>, activated: bool) {
    if activated {
        std::mem::forget(server);
    }
}

/// N-worker accept loop over tiny_http with per-request panic
/// isolation: a handler panic returns 500 and the worker survives.
///
/// Prefers the socket systemd passed, when a `.socket` unit is active,
/// and binds `socket` itself otherwise. Activation is what lets the
/// socket carry a `SocketMode` and `SocketGroup` the service's own
/// umask cannot set, so callers get it without a call-site change --
/// `socket` is then only the path reported in errors.
pub fn serve_unix(
    socket: &Path,
    workers: usize,
    handle: impl Fn(&mut tiny_http::Request) -> HttpResponse + Send + Sync + 'static,
) -> Result<ServerHandle, Error> {
    let listener = crate::activation::listener_from_env()?;
    let activated = listener.is_some();
    let server = match listener {
        // systemd owns the socket file: binding, unlinking or
        // replacing it here would drop the mode and group it set.
        Some(listener) => {
            tiny_http::Server::from_listener(listener, None).map_err(|e| Error::Bind {
                path: socket.to_path_buf(),
                msg: format!("adopting the activation socket: {e}"),
            })?
        }
        None => {
            // A stale socket file from a previous run would make bind fail.
            let _ = std::fs::remove_file(socket);
            tiny_http::Server::http_unix(socket).map_err(|e| Error::Bind {
                path: socket.to_path_buf(),
                msg: e.to_string(),
            })?
        }
    };
    let server = Arc::new(server);
    let handle = Arc::new(handle);

    let mut pool = Vec::new();
    for _ in 0..workers.max(1) {
        let server = Arc::clone(&server);
        let handle = Arc::clone(&handle);
        pool.push(std::thread::spawn(move || {
            for mut request in server.incoming_requests() {
                let resp =
                    catch_unwind(AssertUnwindSafe(|| handle(&mut request))).unwrap_or_else(|_| {
                        HttpResponse::json(
                            500,
                            r#"{"error":"internal error: request handler panicked"}"#,
                        )
                    });
                // tiny_http accepts any ASCII, CR and LF included, and
                // writes it verbatim.
                let visible = resp
                    .content_type
                    .bytes()
                    .all(|b| b == b'\t' || (0x20..0x7f).contains(&b));
                let value = if visible {
                    resp.content_type.as_bytes()
                } else {
                    b"application/octet-stream"
                };
                let header = tiny_http::Header::from_bytes(&b"Content-Type"[..], value)
                    .expect("visible ASCII is a valid header value");
                let response = tiny_http::Response::from_data(resp.body)
                    .with_status_code(resp.status)
                    .with_header(header);
                let _ = request.respond(response);
            }
        }));
    }
    Ok(ServerHandle {
        server,
        workers: pool,
        activated,
    })
}
