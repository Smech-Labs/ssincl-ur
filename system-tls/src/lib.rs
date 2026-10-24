//! `system-tls` -- the TLS backend every ureq client in the workspace uses.
//!
//! Trust comes from the bundle ca-trust generates and nothing else: there is
//! no compiled-in root set to fall back to, so a distrust or an upstream
//! removal reaches every client when the store is regenerated.

#![forbid(unsafe_code)]

use std::ffi::OsString;
use std::fmt;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName};
use ureq::ReadWrite;

const DEFAULT_BUNDLE: &str = "/etc/ssl/cert.pem";

static SHARED: LazyLock<Arc<SystemTls>> = LazyLock::new(|| Arc::new(SystemTls::new(None)));

/// `builder` with the system-store TLS connector installed.
pub fn apply(builder: ureq::AgentBuilder) -> ureq::AgentBuilder {
    builder.tls_connector(SHARED.clone())
}

fn resolve_bundle(env: Option<OsString>) -> PathBuf {
    match env {
        Some(p) if !p.is_empty() => PathBuf::from(p),
        _ => PathBuf::from(DEFAULT_BUNDLE),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    dev: u64,
    ino: u64,
    len: u64,
    mtime: i64,
    mtime_nsec: i64,
}

impl Stamp {
    fn of(meta: &std::fs::Metadata) -> Self {
        Stamp {
            dev: meta.dev(),
            ino: meta.ino(),
            len: meta.len(),
            mtime: meta.mtime(),
            mtime_nsec: meta.mtime_nsec(),
        }
    }
}

struct Loaded {
    path: PathBuf,
    stamp: Stamp,
    config: Arc<rustls::ClientConfig>,
}

struct SystemTls {
    bundle: Option<PathBuf>,
    loaded: Mutex<Option<Loaded>>,
}

impl SystemTls {
    fn new(bundle: Option<PathBuf>) -> Self {
        SystemTls {
            bundle,
            loaded: Mutex::new(None),
        }
    }

    fn config(&self) -> Result<Arc<rustls::ClientConfig>, String> {
        let path = match &self.bundle {
            Some(p) => p.clone(),
            None => resolve_bundle(std::env::var_os("SSL_CERT_FILE")),
        };
        let shown = |e: io::Error| format!("TLS trust store {}: {e}", path.display());
        // Stamp the open file, not the path, so the bytes read match the stamp.
        let mut file = File::open(&path).map_err(shown)?;
        let stamp = Stamp::of(&file.metadata().map_err(shown)?);
        let mut loaded = self.loaded.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(l) = loaded
            .as_ref()
            .filter(|l| l.path == path && l.stamp == stamp)
        {
            return Ok(l.config.clone());
        }
        let mut pem = Vec::new();
        file.read_to_end(&mut pem).map_err(shown)?;
        let config = client_config(&path, &pem)?;
        *loaded = Some(Loaded {
            path,
            stamp,
            config: config.clone(),
        });
        Ok(config)
    }
}

fn client_config(path: &Path, pem: &[u8]) -> Result<Arc<rustls::ClientConfig>, String> {
    let certs = CertificateDer::pem_slice_iter(pem)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("TLS trust store {}: {e}", path.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    let (added, _) = roots.add_parsable_certificates(certs);
    if added == 0 {
        return Err(format!(
            "no trust anchors in TLS trust store {}",
            path.display()
        ));
    }
    log::debug!("{added} trust anchors from {}", path.display());
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
    .map_err(|e| format!("TLS configuration: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    Ok(Arc::new(config))
}

fn server_name(dns_name: &str) -> io::Result<ServerName<'static>> {
    let host = dns_name
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(dns_name);
    ServerName::try_from(host)
        .map(|n| n.to_owned())
        .map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TLS server name `{host}`: {e}"),
            )
        })
}

impl ureq::TlsConnector for SystemTls {
    fn connect(
        &self,
        dns_name: &str,
        mut io: Box<dyn ReadWrite>,
    ) -> Result<Box<dyn ReadWrite>, ureq::Error> {
        let config = self.config().map_err(io::Error::other)?;
        let mut conn = rustls::ClientConnection::new(config, server_name(dns_name)?)
            .map_err(io::Error::other)?;
        conn.complete_io(&mut io)?;
        Ok(Box::new(Stream(rustls::StreamOwned::new(conn, io))))
    }
}

struct Stream(rustls::StreamOwned<rustls::ClientConnection, Box<dyn ReadWrite>>);

impl ReadWrite for Stream {
    fn socket(&self) -> Option<&TcpStream> {
        self.0.get_ref().socket()
    }
}

impl Read for Stream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl Write for Stream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.0.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

impl fmt::Debug for Stream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("system_tls::Stream")
    }
}

#[cfg(test)]
mod tests;
