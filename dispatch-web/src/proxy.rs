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

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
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

fn bad_gateway(detail: String) -> Response {
    (
        StatusCode::BAD_GATEWAY,
        format!("dispatch-web: bad gateway -- {detail}\n"),
    )
        .into_response()
}
