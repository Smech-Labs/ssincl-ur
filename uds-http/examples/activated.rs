//! Serve over a systemd-passed socket. Drive it with:
//!
//!     systemd-socket-activate -l /tmp/x.sock \
//!         target/debug/examples/activated
//!     curl --unix-socket /tmp/x.sock http://localhost/ping

fn main() {
    let handle = uds_http::serve_unix(
        std::path::Path::new("/nonexistent/must-not-bind.sock"),
        2,
        |req| {
            uds_http::HttpResponse::json(
                200,
                format!(r#"{{"path":"{}"}}"#, req.url()).into_bytes(),
            )
        },
    )
    .expect("serve");
    handle.join();
}
