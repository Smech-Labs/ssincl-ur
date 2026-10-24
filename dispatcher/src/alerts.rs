//! ntfy delivery for the trust alarms (docs/components/dispatcher.md, "Trust
//! heartbeat"). Every alert is logged; a send that fails is logged too and
//! never fails the caller.

use std::time::Duration;

use crate::config::AlertsConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Priority {
    Default,
    High,
    /// Clients are already refusing the repo.
    Urgent,
}

impl Priority {
    fn header(self) -> &'static str {
        match self {
            Priority::Default => "default",
            Priority::High => "high",
            Priority::Urgent => "urgent",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Alert {
    pub title: String,
    pub body: String,
    pub priority: Priority,
}

pub struct Alerter {
    url: Option<String>,
    token: Option<String>,
}

impl Alerter {
    /// Reads the token once. A token file that is set but unreadable or
    /// empty is an error: sending without it would fail every alert at ntfy.
    pub fn from_config(cfg: &AlertsConfig) -> Result<Alerter, String> {
        let token = match &cfg.ntfy_token_file {
            None => None,
            Some(p) => {
                let t = std::fs::read_to_string(p).map_err(|e| format!("ntfy_token_file {}: {e}", p.display()))?;
                let t = t.trim();
                if t.is_empty() {
                    return Err(format!("ntfy_token_file {} is empty", p.display()));
                }
                Some(t.to_string())
            }
        };
        Ok(Alerter {
            url: cfg.ntfy_url.clone(),
            token,
        })
    }

    /// Blocking: call from a blocking thread.
    pub fn send(&self, alert: &Alert) {
        eprintln!("ALERT [{}] {}: {}", alert.priority.header(), alert.title, alert.body);
        let Some(url) = &self.url else {
            return;
        };
        let route = match net_proxy::Route::for_url(url) {
            Ok(route) => route,
            Err(e) => {
                eprintln!("alerts: ntfy send to {url} failed: {e}");
                return;
            }
        };
        let builder = system_tls::apply(ureq::AgentBuilder::new()).timeout(Duration::from_secs(15));
        let agent = route.apply(builder).build();
        let mut req = agent
            .post(url)
            .set("Title", &header_safe(&alert.title))
            .set("Priority", alert.priority.header())
            .set("Tags", "warning");
        if let Some(token) = &self.token {
            req = req.set("Authorization", &format!("Bearer {token}"));
        }
        if let Err(e) = req.send_string(&alert.body) {
            eprintln!("alerts: ntfy send to {url} failed: {e}{}", route.via());
        }
    }
}

/// HTTP header values are visible ASCII; a repo name never needs more.
fn header_safe(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_ascii_graphic() || c == ' ' { c } else { '?' })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    type Received = (Vec<(String, String)>, String);

    fn stub() -> (String, std::sync::mpsc::Receiver<Received>) {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            if let Ok(mut req) = server.recv() {
                let headers = req
                    .headers()
                    .iter()
                    .map(|h| (h.field.to_string().to_ascii_lowercase(), h.value.to_string()))
                    .collect();
                let mut body = String::new();
                req.as_reader().read_to_string(&mut body).unwrap();
                let _ = req.respond(tiny_http::Response::empty(200));
                tx.send((headers, body)).unwrap();
            }
        });
        (format!("http://{addr}/ur"), rx)
    }

    #[test]
    fn an_alert_reaches_ntfy_with_title_priority_and_token() {
        let (url, rx) = stub();
        let token = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token.path(), "tk_secret\n").unwrap();
        let a = Alerter::from_config(&AlertsConfig {
            ntfy_url: Some(url),
            ntfy_token_file: Some(token.path().to_path_buf()),
        })
        .unwrap();
        a.send(&Alert {
            title: "ur: Sandcastle-Base heartbeat failed\n".into(),
            body: "refresh failed: io".into(),
            priority: Priority::High,
        });
        let (headers, body) = rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let get = |k: &str| headers.iter().find(|(h, _)| h == k).map(|(_, v)| v.clone());
        assert_eq!(get("title").as_deref(), Some("ur: Sandcastle-Base heartbeat failed?"));
        assert_eq!(get("priority").as_deref(), Some("high"));
        assert_eq!(get("authorization").as_deref(), Some("Bearer tk_secret"));
        assert_eq!(body, "refresh failed: io");
    }

    #[test]
    fn no_url_or_a_dead_server_only_logs() {
        let a = Alerter::from_config(&AlertsConfig::default()).unwrap();
        a.send(&Alert { title: "t".into(), body: "b".into(), priority: Priority::Default });
        let dead = Alerter::from_config(&AlertsConfig {
            ntfy_url: Some("http://127.0.0.1:1/ur".into()),
            ntfy_token_file: None,
        })
        .unwrap();
        dead.send(&Alert { title: "t".into(), body: "b".into(), priority: Priority::High });
    }

    #[test]
    fn a_title_is_reduced_to_visible_ascii() {
        assert_eq!(header_safe("ur: Base-\u{e9}\r\nX-Evil: 1\tend"), "ur: Base-???X-Evil: 1?end");
    }

    #[test]
    fn the_token_never_follows_a_redirect() {
        let (target, rx) = stub();
        let hop = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let hop_url = format!("http://{}/ur", hop.server_addr().to_ip().unwrap());
        std::thread::spawn(move || {
            if let Ok(req) = hop.recv() {
                let to = tiny_http::Header::from_bytes("Location", target.as_bytes()).unwrap();
                let _ = req.respond(tiny_http::Response::empty(302).with_header(to));
            }
        });
        let token = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(token.path(), "tk_secret\n").unwrap();
        let a = Alerter::from_config(&AlertsConfig {
            ntfy_url: Some(hop_url),
            ntfy_token_file: Some(token.path().to_path_buf()),
        })
        .unwrap();
        a.send(&Alert { title: "t".into(), body: "b".into(), priority: Priority::High });
        let (headers, _) = rx.recv_timeout(Duration::from_secs(5)).expect("the redirect was followed");
        assert!(headers.iter().all(|(h, _)| h != "authorization"), "{headers:?}");
    }

    #[test]
    fn a_missing_or_empty_token_file_is_refused() {
        let cfg = |p: &std::path::Path| AlertsConfig {
            ntfy_url: Some("http://127.0.0.1:1/ur".into()),
            ntfy_token_file: Some(p.to_path_buf()),
        };
        let e = Alerter::from_config(&cfg("/nonexistent/token".as_ref())).err().unwrap();
        assert!(e.contains("/nonexistent/token"), "{e}");
        let empty = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(empty.path(), " \n").unwrap();
        assert!(Alerter::from_config(&cfg(empty.path())).err().unwrap().contains("empty"));
    }
}
