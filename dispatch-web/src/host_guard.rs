//! DNS-rebinding guard: refuse a request whose `Host` names something
//! other than this machine. dispatch-web serves the LAN with no auth on
//! its reads, so a page on attacker.example that re-resolves to this box
//! would otherwise read the dashboard through the visitor's browser.

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};

#[derive(Debug, Clone)]
pub(crate) struct HostAllowlist {
    names: Vec<String>,
}

impl HostAllowlist {
    /// `localhost`, this machine's hostname and its first label, plus
    /// `extra`. IP literals are always allowed: a rebinding page's
    /// origin is a DNS name, never the address it rebinds to.
    pub(crate) fn new(extra: &[String]) -> Self {
        let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        Self::from_hostname(hostname.trim(), extra)
    }

    fn from_hostname(hostname: &str, extra: &[String]) -> Self {
        let mut names = vec!["localhost".to_string()];
        names.extend(own_names(hostname));
        names.extend(extra.iter().map(|n| normalize(n)));
        names.retain(|n| !n.is_empty());
        names.sort();
        names.dedup();
        Self { names }
    }

    fn allows(&self, host: &str) -> bool {
        let name = strip_port(host);
        if name.starts_with('[') || name.parse::<IpAddr>().is_ok() {
            return true;
        }
        let name = normalize(name);
        self.names.contains(&name)
    }
}

fn own_names(hostname: &str) -> Vec<String> {
    let full = normalize(hostname);
    let short = full.split('.').next().unwrap_or_default().to_string();
    vec![full, short]
}

fn normalize(name: &str) -> String {
    name.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn strip_port(host: &str) -> &str {
    match host.rsplit_once(':') {
        Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => name,
        _ => host,
    }
}

pub(crate) async fn check(
    State(allow): State<Arc<HostAllowlist>>,
    req: Request,
    next: Next,
) -> Response {
    // Rebinding needs a browser, and a browser always sends Host.
    let Some(host) = req.headers().get(header::HOST) else {
        return next.run(req).await;
    };
    match host.to_str() {
        Ok(h) if allow.allows(h) => next.run(req).await,
        _ => (
            StatusCode::MISDIRECTED_REQUEST,
            "Host is not this machine; add it with --allow-host or allowed_hosts\n",
        )
            .into_response(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn list(extra: &[&str]) -> HostAllowlist {
        let extra: Vec<String> = extra.iter().map(|n| n.to_string()).collect();
        HostAllowlist::from_hostname("ur-build.lan", &extra)
    }

    #[test]
    fn own_names_ip_literals_and_extras_pass() {
        let a = list(&["Dash.Example."]);
        for h in [
            "localhost", "localhost:8081", "ur-build.lan:8081", "UR-BUILD.LAN.", "ur-build",
            "127.0.0.1:8081", "192.168.2.10", "[::1]:8081", "[fe80::1]", "dash.example:80",
        ] {
            assert!(a.allows(h), "{h}");
        }
    }

    #[test]
    fn foreign_names_are_refused() {
        let a = list(&[]);
        for h in [
            "attacker.example", "attacker.example:8081", "ur-build.lan.attacker.example", "ur-build.evil", "",
            "localhost:evil", "ur-build.lan:80x",
        ] {
            assert!(!a.allows(h), "{h}");
        }
    }

    #[test]
    fn an_empty_hostname_or_extra_adds_no_name() {
        let a = HostAllowlist::from_hostname("", &["".into(), " . ".into()]);
        assert_eq!(a.names, ["localhost"]);
    }

    #[test]
    fn new_reads_the_kernel_hostname() {
        let h = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap();
        assert!(HostAllowlist::new(&[]).allows(h.trim()));
        assert!(HostAllowlist::new(&["extra.lan".into()]).allows("extra.lan:1"));
    }
}
