//! UDS reverse proxy.
//!
//! For each incoming request matched by the router (any path under
//! `/api/v1/`), open a fresh HTTP/1.1 connection to the dispatcher's
//! Unix domain socket, forward request line + headers + body, and
//! stream the response back end-to-end.
//!
//! Streaming end-to-end matters: SSE endpoints
//! (`/api/v1/jobs/{id}/events`, `/api/v1/jobs/{id}/log?live=true`)
//! never produce a complete body in the daemon's view -- the
//! connection stays open and frames trickle in over time. The proxy
//! must surface each frame to the browser as it arrives, not wait
//! for a full body that will never come.
//!
//! v0 opens a new connection per request (no pool). Loopback UDS
//! makes this cheap; pooling is a later optimisation.
//!
//! Failure mode: dispatcher absent or refusing -> 502 with a
//! plain-text body naming the failed step. The proxy itself stays
//! alive across these failures.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use http_body_util::LengthLimitError;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use tokio::net::UnixStream;

#[derive(Clone)]
pub struct ProxyTarget {
    pub socket_path: Arc<PathBuf>,
    /// Optional Viewer-role bearer token. Injected into outbound
    /// requests as `Authorization: Bearer <token>` only when the
    /// inbound request did not already carry an Authorization
    /// header. The browser does not see or hold the token; this is
    /// the v0 trust-bridge.
    pub viewer_token: Option<Arc<crate::mint::ViewerToken>>,
}

pub async fn handler(State(target): State<ProxyTarget>, mut req: Request) -> Response {
    if let Some(token) = target.viewer_token.as_deref().map(|t| t.bearer()) {
        if !req.headers().contains_key(header::AUTHORIZATION) {
            match HeaderValue::from_str(&format!("Bearer {token}")) {
                Ok(v) => {
                    req.headers_mut().insert(header::AUTHORIZATION, v);
                }
                Err(_) => {
                    return bad_gateway(
                        "viewer token contains characters invalid for an HTTP header".into(),
                    );
                }
            }
        }
    }

    let stream = match UnixStream::connect(target.socket_path.as_path()).await {
        Ok(s) => s,
        Err(e) => {
            return bad_gateway(format!(
                "connect unix:{}: {e}",
                target.socket_path.display()
            ));
        }
    };

    let (mut sender, conn) = match http1::handshake::<_, Body>(TokioIo::new(stream)).await {
        Ok(pair) => pair,
        Err(e) => return bad_gateway(format!("handshake: {e}")),
    };

    // Drive the connection in the background. The future resolves
    // when the connection closes; we don't care about its result
    // here -- any in-flight request errors surface through
    // `send_request`.
    tokio::spawn(async move {
        let _ = conn.await;
    });

    match sender.send_request(req).await {
        Ok(resp) => {
            let (parts, incoming) = resp.into_parts();
            Response::from_parts(parts, Body::new(incoming))
        }
        Err(e) => bad_gateway(format!("send: {e}")),
    }
}

/// Cap on a request body bound for a tiny_http *-api, which buffers
/// the whole body before it checks the token.
pub const MAX_REQUEST_BODY: usize = 16 * 1024 * 1024;
/// A body trickled slower than this would pin one of the api's workers.
pub const REQUEST_BODY_DEADLINE: Duration = Duration::from_secs(30);

/// [`handler`] for the tiny_http-backed apis: the body is read here,
/// under a size cap and a deadline, before anything is forwarded.
pub async fn bounded_handler(State(target): State<ProxyTarget>, req: Request) -> Response {
    bounded(target, req, MAX_REQUEST_BODY, REQUEST_BODY_DEADLINE).await
}

async fn bounded(target: ProxyTarget, req: Request, max: usize, deadline: Duration) -> Response {
    let (mut parts, body) = req.into_parts();
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > max as u64) {
        return too_large(max);
    }
    let bytes: Bytes = match tokio::time::timeout(deadline, axum::body::to_bytes(body, max)).await
    {
        Ok(Ok(b)) => b,
        Ok(Err(e)) if is_length_limit(&e) => return too_large(max),
        Ok(Err(e)) => {
            return (StatusCode::BAD_REQUEST, format!("dispatch-web: request body: {e}\n"))
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::REQUEST_TIMEOUT,
                format!("dispatch-web: request body not received within {deadline:?}\n"),
            )
                .into_response();
        }
    };
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts.headers.insert(header::CONTENT_LENGTH, bytes.len().into());
    handler(State(target), Request::from_parts(parts, Body::from(bytes))).await
}

fn is_length_limit(e: &axum::Error) -> bool {
    let mut source: Option<&(dyn std::error::Error + 'static)> = Some(e);
    while let Some(err) = source {
        if err.is::<LengthLimitError>() {
            return true;
        }
        source = err.source();
    }
    false
}

fn too_large(max: usize) -> Response {
    (
        StatusCode::PAYLOAD_TOO_LARGE,
        format!("dispatch-web: request body exceeds {max} bytes\n"),
    )
        .into_response()
}

fn bad_gateway(detail: String) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        format!("dispatch-web: bad gateway -- {detail}\n"),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAX: usize = 16;
    const DEADLINE: Duration = Duration::from_millis(100);

    fn nowhere() -> ProxyTarget {
        ProxyTarget {
            socket_path: Arc::new(PathBuf::from("/nonexistent/api.sock")),
            viewer_token: None,
        }
    }

    fn post(body: Body, content_length: Option<usize>) -> Request {
        let mut b = axum::http::Request::builder().method("POST").uri("/designer/v1/x");
        if let Some(n) = content_length {
            b = b.header(header::CONTENT_LENGTH, n);
        }
        b.body(body).unwrap()
    }

    async fn status(req: Request) -> StatusCode {
        bounded(nowhere(), req, MAX, DEADLINE).await.status()
    }

    #[tokio::test]
    async fn a_body_within_the_cap_is_forwarded() {
        // 502: it got as far as connecting to the (absent) api.
        let s = status(post(Body::from(vec![b'x'; MAX]), Some(MAX))).await;
        assert_eq!(s, StatusCode::BAD_GATEWAY);
    }

    #[tokio::test]
    async fn an_over_cap_declared_length_is_refused_unread() {
        let (_tx, body) = http_body_util::channel::Channel::<Bytes, axum::Error>::new(1);
        let s = status(post(Body::new(body), Some(MAX + 1))).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn an_over_cap_undeclared_body_is_refused() {
        let s = status(post(Body::from(vec![b'x'; MAX + 1]), None)).await;
        assert_eq!(s, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn a_stalled_body_times_out() {
        let (_tx, body) = http_body_util::channel::Channel::<Bytes, axum::Error>::new(1);
        let s = status(post(Body::new(body), None)).await;
        assert_eq!(s, StatusCode::REQUEST_TIMEOUT);
    }

    #[tokio::test]
    async fn a_broken_body_is_a_bad_request() {
        let (tx, body) = http_body_util::channel::Channel::<Bytes, axum::Error>::new(1);
        tx.abort(axum::Error::new("peer went away"));
        let s = status(post(Body::new(body), None)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
    }
}
