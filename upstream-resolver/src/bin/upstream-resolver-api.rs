//! `upstream-resolver-api` -- HTTP/UDS surface over the resolver tools.
//!
//! Serves the RBAC-gated `/upstream/v1/*` endpoints on a Unix socket
//! for non-LLM callers. Verification + authorization come from the
//! shared dispatch-token crate, same as designer-api.

use std::process::ExitCode;
use std::sync::Arc;

use dispatch_token::keyfile::resolve_verify_key;
use dispatch_token::verify::PasetoVerifier;
use upstream_resolver::config::Config;
use upstream_resolver::http::{ApiState, serve_unix};
use upstream_resolver::layout::DataDirs;
use upstream_resolver::probe::UreqFetcher;

fn main() -> ExitCode {
    uds_http::cli::api_main(
        "upstream-resolver-api",
        version_stamp::VERSION,
        USAGE,
        std::env::args().skip(1),
        serve,
    )
}

fn serve<I: Iterator<Item = String>>(args: I) -> ExitCode {
    let flags = match uds_http::cli::parse_serve_flags("upstream-resolver-api", USAGE, args) {
        Ok(f) => f,
        Err(code) => return code,
    };
    let dirs = DataDirs::new(flags.layout());

    // No key means no authenticated calls are possible -- refuse.
    let verify_key_hex = match resolve_verify_key(&dirs.layout.keys()) {
        Ok(k) => k,
        Err(msg) => {
            eprintln!("upstream-resolver-api serve: {msg}");
            return ExitCode::FAILURE;
        }
    };
    let verifier = match PasetoVerifier::from_hex_key(&verify_key_hex) {
        Ok(v) => v,
        Err(e) => {
            eprintln!("upstream-resolver-api serve: verification key: {e}");
            return ExitCode::FAILURE;
        }
    };

    let cfg = match Config::read_or_default(&dirs.config_file()) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("upstream-resolver-api serve: config: {e}");
            return ExitCode::FAILURE;
        }
    };

    let socket = dirs.default_socket();
    if let Some(parent) = socket.parent() {
        let _ = std::fs::create_dir_all(parent);
    }

    let state = Arc::new(ApiState {
        fetcher: Box::new(UreqFetcher::new(&cfg)),
        cache_dir: dirs.keys_cache.clone(),
        bootstrap_list: dirs.bootstrap_list.clone(),
        cfg,
        verifier,
    });

    eprintln!(
        "upstream-resolver-api serve: listening on {}",
        socket.display()
    );
    if let Err(e) = serve_unix(&socket, state) {
        eprintln!("upstream-resolver-api serve: {e}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

const USAGE: &str = "\
upstream-resolver-api -- HTTP/UDS surface over the resolver tools

usage:
    upstream-resolver-api serve
        Serve /upstream/v1/* on /run/dispatcher/upstream-resolver-api.sock.
        Config is /etc/dispatcher/upstream-resolver.toml and the PASETO
        verification key is /var/lib/dispatcher/keys/auth.pub.hex. Paths
        are fixed by the deployment layout; see
        docs/design/deployment-layout.md.
    upstream-resolver-api version

Endpoints (POST unless noted; actor verified, not stamped):
    viewer   suggest, probe, sig-inspect, key-lookup (persist=false)
    curator  key-lookup (persist=true -- writes the key cache + bootstrap list)
    public   GET healthz

See docs/design/rbac.md for the role model.
";
