//! `net-proxy` -- which HTTP proxy, if any, a request goes through.
//!
//! The environment wins over [`configure_proxy`], one setting at a time, read
//! the way curl reads it. A proxy is transport only: nothing it returns is
//! trusted any more than a direct answer would be. Shared by every ureq
//! client that should honour a proxy, so they all agree on the rules.

#![forbid(unsafe_code)]

use std::net::IpAddr;
use std::sync::RwLock;

#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("invalid URL `{0}`")]
    InvalidUrl(String),
    #[error("invalid proxy `{value}` in {origin}: {reason}")]
    InvalidProxy {
        origin: String,
        value: String,
        reason: &'static str,
    },
    #[error(
        "{url} would go through proxy {proxy} ({origin}) with credentials, which are only \
         sent for https:// URLs: list its host in no_proxy, or use its https:// URL"
    )]
    ProxyAuthNeedsHttps {
        url: String,
        proxy: String,
        origin: String,
    },
}

/// The process-wide fallback for when the environment names no proxy.
/// `origin` names where it came from in messages (`[network]` for pkg.toml).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyConfig {
    pub proxy: Option<String>,
    pub no_proxy: Vec<String>,
    pub origin: String,
}

impl ProxyConfig {
    fn label(&self, key: &str) -> String {
        if self.origin.is_empty() {
            format!("configured {key}")
        } else {
            format!("{} {key}", self.origin)
        }
    }
}

static CONFIGURED: RwLock<ProxyConfig> = RwLock::new(ProxyConfig {
    proxy: None,
    no_proxy: Vec::new(),
    origin: String::new(),
});

/// Set the fallback every later [`Route::for_url`] resolves against.
/// Validated here, so a bad value fails when it is loaded rather than on the
/// first request.
pub fn configure_proxy(config: ProxyConfig) -> Result<(), Error> {
    if let Some(p) = &config.proxy {
        parse_proxy(p, &config.label("proxy"))?;
    }
    check_no_proxy(&config.no_proxy, &config.label("no_proxy"))?;
    *CONFIGURED.write().unwrap_or_else(|e| e.into_inner()) = config;
    Ok(())
}

/// The proxy one URL is reached through. Never prints credentials.
#[derive(Clone, Default)]
pub struct Route {
    proxy: Option<(ureq::Proxy, String)>,
}

impl std::fmt::Debug for Route {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.proxy {
            Some((_, shown)) => write!(f, "Route({shown})"),
            None => f.write_str("Route(direct)"),
        }
    }
}

impl Route {
    pub fn for_url(url: &str) -> Result<Self, Error> {
        let config = CONFIGURED.read().unwrap_or_else(|e| e.into_inner()).clone();
        resolve(url, &|name| std::env::var(name).ok(), &config)
    }

    /// `builder` with this route's proxy set, when it has one.
    pub fn apply(&self, builder: ureq::AgentBuilder) -> ureq::AgentBuilder {
        match &self.proxy {
            Some((proxy, _)) => builder.proxy(proxy.clone()),
            None => builder,
        }
    }

    /// Appended to a transport error, so "connection refused" says whose.
    pub fn via(&self) -> String {
        match &self.proxy {
            Some((_, shown)) => format!(" (via proxy {shown})"),
            None => String::new(),
        }
    }
}

fn resolve(
    url: &str,
    env: &dyn Fn(&str) -> Option<String>,
    config: &ProxyConfig,
) -> Result<Route, Error> {
    let parsed = url::Url::parse(url).map_err(|_| Error::InvalidUrl(url.to_string()))?;
    let var = |names: &[&str]| {
        names
            .iter()
            .find_map(|n| env(n).filter(|v| !v.is_empty()).map(|v| (v, n.to_string())))
    };
    let scheme_vars: &[&str] = match parsed.scheme() {
        "https" => &["https_proxy", "HTTPS_PROXY"],
        _ => &["http_proxy", "HTTP_PROXY"],
    };
    let chosen = var(scheme_vars)
        .or_else(|| var(&["all_proxy", "ALL_PROXY"]))
        .or_else(|| config.proxy.clone().map(|p| (p, config.label("proxy"))));
    let Some((value, origin)) = chosen else {
        log::debug!("{url}: direct");
        return Ok(Route::default());
    };
    let proxy = parse_proxy(&value, &origin)?;
    let no_proxy = match var(&["no_proxy", "NO_PROXY"]) {
        Some((list, origin)) => {
            let list: Vec<String> = list.split(',').map(|e| e.trim().to_string()).collect();
            check_no_proxy(&list, &origin)?;
            list
        }
        None => config.no_proxy.clone(),
    };
    if bypassed(&parsed, &no_proxy) {
        log::debug!("{url}: direct (no_proxy)");
        return Ok(Route::default());
    }
    // ureq 2 sends proxy credentials only in an https CONNECT. Adding the
    // header ourselves would follow a redirect to https into the tunnel.
    if parsed.scheme() == "http" && has_credentials(&value) {
        return Err(Error::ProxyAuthNeedsHttps {
            url: url.to_string(),
            proxy: proxy.1,
            origin,
        });
    }
    log::debug!("{url}: via proxy {} ({origin})", proxy.1);
    Ok(Route { proxy: Some(proxy) })
}

/// ureq parses a proxy leniently: a path or a bad port silently becomes port
/// 80, and a bracketed IPv6 host is split at its first colon. Refuse those
/// rather than connect somewhere the operator never named.
fn parse_proxy(value: &str, origin: &str) -> Result<(ureq::Proxy, String), Error> {
    let invalid = |reason: &'static str| Error::InvalidProxy {
        origin: origin.to_string(),
        value: redact(value),
        reason,
    };
    let trimmed = value.trim_end_matches('/');
    let rest = match trimmed.split_once("://") {
        Some(("http", rest)) => rest,
        Some(_) => return Err(invalid("only http:// proxies are supported")),
        None => trimmed,
    };
    let hostport = rest.rsplit_once('@').map_or(rest, |(_, h)| h);
    if hostport.contains('/') {
        return Err(invalid("a proxy URL has no path"));
    }
    if hostport.starts_with('[') {
        return Err(invalid("IPv6 proxy addresses are not supported"));
    }
    let (host, port) = match hostport.split_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| invalid("bad port"))?),
        None => (hostport, 80),
    };
    if host.is_empty() {
        return Err(invalid("no host"));
    }
    let proxy = ureq::Proxy::new(trimmed).map_err(|_| invalid("not a proxy URL"))?;
    Ok((proxy, format!("http://{host}:{port}")))
}

fn has_credentials(value: &str) -> bool {
    value.split_once("://").map_or(value, |(_, rest)| rest).contains('@')
}

fn redact(value: &str) -> String {
    match (value.split_once("://"), value.rsplit_once('@')) {
        (Some((scheme, _)), Some((_, host))) => format!("{scheme}://<credentials>@{host}"),
        (None, Some((_, host))) => format!("<credentials>@{host}"),
        _ => value.to_string(),
    }
}

fn check_no_proxy(list: &[String], origin: &str) -> Result<(), Error> {
    for entry in list {
        if entry.contains('/') && parse_cidr(entry).is_none() {
            return Err(Error::InvalidProxy {
                origin: origin.to_string(),
                value: entry.clone(),
                reason: "not an address range",
            });
        }
    }
    Ok(())
}

fn bypassed(url: &url::Url, no_proxy: &[String]) -> bool {
    let host_ip = match url.host() {
        Some(url::Host::Ipv4(a)) => Some(IpAddr::V4(a)),
        Some(url::Host::Ipv6(a)) => Some(IpAddr::V6(a)),
        _ => None,
    };
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    no_proxy.iter().any(|entry| {
        let entry = entry.trim().to_ascii_lowercase();
        if entry == "*" {
            return true;
        }
        if let Some((net, prefix)) = parse_cidr(&entry) {
            return host_ip.is_some_and(|ip| in_net(ip, net, prefix));
        }
        if let Ok(ip) = entry.trim_matches(|c| c == '[' || c == ']').parse::<IpAddr>() {
            return host_ip == Some(ip);
        }
        let domain = entry.trim_start_matches('.');
        !domain.is_empty()
            && host_ip.is_none()
            && (host == domain || host.ends_with(&format!(".{domain}")))
    })
}

fn parse_cidr(entry: &str) -> Option<(IpAddr, u8)> {
    let (addr, prefix) = entry.split_once('/')?;
    let addr: IpAddr = addr.parse().ok()?;
    let prefix: u8 = prefix.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    (prefix <= max).then_some((addr, prefix))
}

fn in_net(ip: IpAddr, net: IpAddr, prefix: u8) -> bool {
    let (ip, net, bits) = match (ip, net) {
        (IpAddr::V4(i), IpAddr::V4(n)) => (u32::from(i) as u128, u32::from(n) as u128, 32),
        (IpAddr::V6(i), IpAddr::V6(n)) => (u128::from(i), u128::from(n), 128),
        _ => return false,
    };
    let shift = bits - u32::from(prefix);
    shift >= bits || ip >> shift == net >> shift
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn route(url: &str, env: &[(&str, &str)], config: &ProxyConfig) -> Result<Route, Error> {
        let env: HashMap<String, String> =
            env.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect();
        resolve(url, &|n| env.get(n).cloned(), config)
    }

    fn shown(url: &str, env: &[(&str, &str)], config: &ProxyConfig) -> Option<String> {
        route(url, env, config).unwrap().proxy.map(|(_, s)| s)
    }

    fn config(proxy: Option<&str>, no_proxy: &[&str]) -> ProxyConfig {
        ProxyConfig {
            proxy: proxy.map(String::from),
            no_proxy: no_proxy.iter().map(|s| s.to_string()).collect(),
            origin: "[network]".into(),
        }
    }

    const REPO: &str = "https://download.example.org/repo/Base";

    #[test]
    fn nothing_configured_is_direct() {
        assert_eq!(shown(REPO, &[], &ProxyConfig::default()), None);
    }

    #[test]
    fn the_config_applies_when_the_environment_is_silent() {
        let c = config(Some("http://proxy.corp:3128"), &[]);
        assert_eq!(shown(REPO, &[], &c).as_deref(), Some("http://proxy.corp:3128"));
    }

    #[test]
    fn the_environment_beats_the_config() {
        let c = config(Some("http://cfg:3128"), &[]);
        let env = [("https_proxy", "http://env:8080")];
        assert_eq!(shown(REPO, &env, &c).as_deref(), Some("http://env:8080"));
    }

    #[test]
    fn the_scheme_picks_the_variable() {
        let env = [("https_proxy", "http://s:1"), ("http_proxy", "http://p:2")];
        let none = ProxyConfig::default();
        assert_eq!(shown(REPO, &env, &none).as_deref(), Some("http://s:1"));
        assert_eq!(shown("http://ur-build.lan/Base", &env, &none).as_deref(), Some("http://p:2"));
        let upper = [("HTTPS_PROXY", "http://u:3")];
        assert_eq!(shown(REPO, &upper, &none).as_deref(), Some("http://u:3"));
    }

    #[test]
    fn all_proxy_backs_up_the_scheme_variable() {
        let env = [("http_proxy", "http://p:2"), ("ALL_PROXY", "http://a:4")];
        assert_eq!(shown(REPO, &env, &ProxyConfig::default()).as_deref(), Some("http://a:4"));
    }

    #[test]
    fn an_empty_variable_is_unset() {
        let c = config(Some("http://cfg:3128"), &["download.example.org"]);
        let env = [("https_proxy", ""), ("no_proxy", "")];
        assert_eq!(shown(REPO, &env, &c), None);
        assert_eq!(shown(REPO, &[("https_proxy", "")], &config(Some("http://cfg:1"), &[])).as_deref(), Some("http://cfg:1"));
    }

    #[test]
    fn no_proxy_in_the_environment_replaces_the_list() {
        let c = config(Some("http://cfg:3128"), &["example.org"]);
        assert_eq!(shown(REPO, &[], &c), None);
        let env = [("NO_PROXY", "other.net")];
        assert_eq!(shown(REPO, &env, &c).as_deref(), Some("http://cfg:3128"));
    }

    #[test]
    fn a_star_turns_the_proxy_off() {
        let c = config(Some("http://cfg:3128"), &[]);
        assert_eq!(shown(REPO, &[("no_proxy", "*")], &c), None);
    }

    #[test]
    fn a_domain_covers_its_subdomains_on_a_label_boundary() {
        let p = Some("http://cfg:3128");
        for entry in ["example.org", ".example.org", "EXAMPLE.org", "download.example.org"] {
            assert_eq!(shown(REPO, &[], &config(p, &[entry])), None, "{entry}");
        }
        for entry in ["ample.org", "load.example.org", "example.org.evil", "."] {
            assert!(shown(REPO, &[], &config(p, &[entry])).is_some(), "{entry}");
        }
    }

    #[test]
    fn addresses_and_ranges_match_only_address_urls() {
        let p = Some("http://cfg:3128");
        let v4 = "http://10.1.2.3/repo";
        assert_eq!(shown(v4, &[], &config(p, &["10.0.0.0/8"])), None);
        assert_eq!(shown(v4, &[], &config(p, &["10.1.2.3"])), None);
        assert!(shown(v4, &[], &config(p, &["10.1.2.4"])).is_some());
        assert!(shown(v4, &[], &config(p, &["11.0.0.0/8"])).is_some());
        assert_eq!(shown(v4, &[], &config(p, &["0.0.0.0/0"])), None);
        let v6 = "http://[fd00::5]/repo";
        assert_eq!(shown(v6, &[], &config(p, &["fd00::/8"])), None);
        assert_eq!(shown(v6, &[], &config(p, &["[fd00::5]"])), None);
        assert!(shown(v6, &[], &config(p, &["10.0.0.0/8"])).is_some());
        assert!(shown(REPO, &[], &config(p, &["0.0.0.0/0"])).is_some());
    }

    #[test]
    fn credentials_are_sent_but_never_shown() {
        let c = config(Some("http://alice:s3cret@proxy.corp:3128"), &[]);
        let r = route(REPO, &[], &c).unwrap();
        assert_eq!(format!("{r:?}"), "Route(http://proxy.corp:3128)");
        assert_eq!(r.via(), " (via proxy http://proxy.corp:3128)");
        let err = configure_proxy(config(Some("socks5://alice:s3cret@p:1080"), &[])).unwrap_err();
        assert!(!err.to_string().contains("s3cret"), "{err}");
        assert!(err.to_string().contains("<credentials>@p:1080"), "{err}");
    }

    #[test]
    fn credentials_need_an_https_repository() {
        let c = config(Some("http://alice:s3cret@proxy.corp:3128"), &[]);
        let http = "http://ur-build.lan/Base";
        let err = route(http, &[], &c).unwrap_err();
        let msg = err.to_string();
        assert!(matches!(err, Error::ProxyAuthNeedsHttps { .. }), "{msg}");
        assert!(msg.contains("http://proxy.corp:3128 ([network] proxy)"), "{msg}");
        assert!(!msg.contains("s3cret"), "{msg}");
        assert!(route(REPO, &[], &c).is_ok());
        let bypassed = config(Some("http://alice:s3cret@proxy.corp:3128"), &["ur-build.lan"]);
        assert_eq!(shown(http, &[], &bypassed), None);
        assert!(shown(http, &[], &config(Some("http://proxy.corp:3128"), &[])).is_some());
        let env = [("http_proxy", "http://a:b@p:1")];
        assert!(matches!(
            route(http, &env, &ProxyConfig::default()),
            Err(Error::ProxyAuthNeedsHttps { origin, .. }) if origin == "http_proxy"
        ));
    }

    #[test]
    fn a_bare_host_and_port_is_an_http_proxy() {
        let env = [("https_proxy", "proxy.corp:3128/")];
        assert_eq!(shown(REPO, &env, &ProxyConfig::default()).as_deref(), Some("http://proxy.corp:3128"));
        let env = [("https_proxy", "proxy.corp")];
        assert_eq!(shown(REPO, &env, &ProxyConfig::default()).as_deref(), Some("http://proxy.corp:80"));
    }

    #[test]
    fn what_ureq_would_misread_is_refused() {
        for (bad, why) in [
            ("socks5://p:1080", "only http://"),
            ("https://p:3128", "only http://"),
            ("http://p:3128/path", "no path"),
            ("http://p:31x8", "bad port"),
            ("http://p:99999", "bad port"),
            ("http://[::1]:3128", "IPv6"),
            ("http://:3128", "no host"),
        ] {
            let err = route(REPO, &[("https_proxy", bad)], &ProxyConfig::default()).unwrap_err();
            let msg = err.to_string();
            assert!(msg.contains(why) && msg.contains("https_proxy"), "{bad}: {msg}");
        }
    }

    #[test]
    fn a_bad_range_is_refused_wherever_it_comes_from() {
        let c = config(Some("http://cfg:3128"), &[]);
        let err = route(REPO, &[("no_proxy", "10.0.0.0/33")], &c).unwrap_err();
        assert!(err.to_string().contains("no_proxy"), "{err}");
        let err = configure_proxy(config(None, &["10.0.0.0/x"])).unwrap_err();
        assert!(err.to_string().contains("[network] no_proxy"), "{err}");
    }

    #[test]
    fn a_bad_variable_fails_even_when_bypassed() {
        let env = [("https_proxy", "socks5://p:1"), ("no_proxy", "*")];
        assert!(route(REPO, &env, &ProxyConfig::default()).is_err());
    }
}
