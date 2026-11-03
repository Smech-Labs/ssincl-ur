//! A loopback TCP server for other crates' tests.
//!
//! It drives `uds-http`'s request parser rather than carrying one of
//! its own, so the tree has a single HTTP request parser: these tests
//! exercise the same head parsing and framing the `*-api` daemons
//! serve. It is a separate crate, not a feature of `uds-http`, because
//! a feature requested from `[dev-dependencies]` is unioned into the
//! library a shipped build links.
//!
//! Unlike the real harness this one keeps a connection alive, because
//! tests assert that a pooling client reuses one. Each connection is
//! read on its own thread and requests reach the test over a channel,
//! so a request the test holds unanswered cannot stall another
//! connection -- the starvation tiny_http 0.12.0 had.
//!
//! A client that sends `Connection: close` gets the connection closed
//! after its response, so a raw-socket test can still read to EOF.

use std::io::{BufReader, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender, channel};
use std::time::Duration;

use uds_http::Request;

pub struct TestServer {
    addr: SocketAddr,
    requests: Receiver<TestRequest>,
}

impl TestServer {
    /// Binds an ephemeral loopback port and starts accepting.
    pub fn bind() -> std::io::Result<TestServer> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        let (tx, requests) = channel();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(stream) = stream else { break };
                let tx = tx.clone();
                // Per connection, so a held request blocks only its own.
                std::thread::spawn(move || serve_connection(stream, tx));
            }
        });
        Ok(TestServer { addr, requests })
    }

    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// One request, or `None` once `timeout` has passed, for a test
    /// whose serving thread has to stop on its own.
    pub fn next_request_timeout(
        &self,
        timeout: Duration,
    ) -> Result<Option<TestRequest>, RecvTimeoutError> {
        match self.requests.recv_timeout(timeout) {
            Ok(request) => Ok(Some(request)),
            Err(RecvTimeoutError::Timeout) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Yields each request as it arrives, across every connection.
    pub fn incoming(&self) -> impl Iterator<Item = TestRequest> + '_ {
        std::iter::from_fn(move || self.requests.recv().ok())
    }
}

/// Reads requests off one connection until the peer stops or breaks the
/// framing, answering each with what the test hands back.
fn serve_connection(stream: TcpStream, tx: Sender<TestRequest>) {
    let Ok(peer) = stream.try_clone() else { return };
    let mut reader = BufReader::new(peer);
    let mut writer = stream;
    loop {
        let (method, url, headers, body) = {
            let mut parsed = match Request::read_from(&mut reader) {
                Ok(Some(parsed)) => parsed,
                // A clean close, or a peer that broke framing: either
                // way this connection is done.
                Ok(None) | Err(_) => return,
            };
            let method = parsed.method().to_string();
            let url = parsed.url().to_string();
            let headers = parsed.headers().to_vec();
            let mut body = Vec::new();
            if std::io::Read::read_to_end(parsed.as_reader(), &mut body).is_err() {
                return;
            }
            (method, url, headers, body)
        };
        let wants_close = headers
            .iter()
            .any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.eq_ignore_ascii_case("close"));
        let (reply, answer) = channel();
        let request = TestRequest {
            method: method.clone(),
            url,
            headers,
            body,
            reply,
        };
        if tx.send(request).is_err() {
            return;
        }
        // The test may answer from another thread, or never.
        let Ok(response) = answer.recv() else { return };
        if write_response(&mut writer, &method, &response, wants_close).is_err() {
            return;
        }
        if wants_close {
            return;
        }
    }
}

fn write_response(
    writer: &mut TcpStream,
    method: &str,
    response: &TestResponse,
    closing: bool,
) -> std::io::Result<()> {
    let mut head = format!("HTTP/1.1 {} {}\r\n", response.status, response.reason());
    for (name, value) in &response.headers {
        head.push_str(&format!("{name}: {value}\r\n"));
    }
    if closing {
        head.push_str("Connection: close\r\n");
    }
    head.push_str(&format!("Content-Length: {}\r\n\r\n", response.body.len()));
    writer.write_all(head.as_bytes())?;
    if !method.eq_ignore_ascii_case("HEAD") {
        writer.write_all(&response.body)?;
    }
    writer.flush()
}

pub struct TestRequest {
    method: String,
    url: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
    reply: Sender<TestResponse>,
}

impl TestRequest {
    pub fn method(&self) -> &str {
        &self.method
    }

    pub fn url(&self) -> &str {
        &self.url
    }

    /// First match, case-insensitive on the name.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }

    pub fn body(&self) -> &[u8] {
        &self.body
    }

    pub fn body_string(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Hands the response back to the connection. Dropping a request
    /// instead leaves it unanswered, which is what a hold wants.
    pub fn respond(self, response: TestResponse) -> std::io::Result<()> {
        self.reply
            .send(response)
            .map_err(|_| std::io::Error::other("the connection is gone"))
    }
}

pub struct TestResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl TestResponse {
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> TestResponse {
        TestResponse {
            status,
            headers: Vec::new(),
            body: body.into(),
        }
    }

    pub fn ok(body: impl Into<Vec<u8>>) -> TestResponse {
        TestResponse::new(200, body)
    }

    pub fn empty(status: u16) -> TestResponse {
        TestResponse::new(status, Vec::new())
    }

    pub fn with_header(mut self, name: &str, value: &str) -> TestResponse {
        self.headers.push((name.to_string(), value.to_string()));
        self
    }

    pub fn with_status(mut self, status: u16) -> TestResponse {
        self.status = status;
        self
    }

    fn reason(&self) -> &'static str {
        match self.status {
            200 => "OK",
            204 => "No Content",
            301 => "Moved Permanently",
            302 => "Found",
            304 => "Not Modified",
            400 => "Bad Request",
            401 => "Unauthorized",
            403 => "Forbidden",
            404 => "Not Found",
            405 => "Method Not Allowed",
            416 => "Range Not Satisfiable",
            500 => "Internal Server Error",
            503 => "Service Unavailable",
            _ if self.status < 400 => "OK",
            _ => "Error",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Read};

    /// Keep-alive, for a client that reads exactly one response.
    fn request_bytes(path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: t\r\n\r\n")
    }

    /// Asks for the close, so the client may read to EOF.
    fn closing_request(method: &str, path: &str) -> String {
        format!("{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
    }

    /// Reads one response, leaving the connection open.
    fn read_one(reader: &mut BufReader<TcpStream>) -> (String, String) {
        let mut head = String::new();
        loop {
            let mut line = String::new();
            reader.read_line(&mut line).unwrap();
            if line == "\r\n" || line.is_empty() {
                break;
            }
            head.push_str(&line);
        }
        let len: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0);
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).unwrap();
        (head, String::from_utf8(body).unwrap())
    }

    #[test]
    fn it_reports_the_url_method_headers_and_body() {
        let server = TestServer::bind().unwrap();
        let addr = server.addr();
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(
                b"POST /p HTTP/1.1\r\nHost: t\r\nX-Tag: v\r\nConnection: close\r\n\
                  Content-Length: 2\r\n\r\nhi",
            )
            .unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            out
        });
        let request = server.incoming().next().unwrap();
        assert_eq!(request.method(), "POST");
        assert_eq!(request.url(), "/p");
        assert_eq!(request.header("x-tag"), Some("v"));
        assert_eq!(request.body_string(), "hi");
        assert!(request.headers().iter().any(|(k, _)| k == "Host"));
        request
            .respond(TestResponse::ok("pong").with_header("X-Reply", "1"))
            .unwrap();
        let out = client.join().unwrap();
        assert!(out.starts_with("HTTP/1.1 200 OK\r\n"), "{out:?}");
        assert!(out.contains("X-Reply: 1\r\n"), "{out:?}");
        assert!(out.ends_with("pong"), "{out:?}");
    }

    #[test]
    fn one_connection_serves_several_requests_so_a_pooling_client_reuses_it() {
        let server = TestServer::bind().unwrap();
        let addr = server.addr();
        let client = std::thread::spawn(move || {
            let stream = TcpStream::connect(addr).unwrap();
            let mut writer = stream.try_clone().unwrap();
            let mut reader = BufReader::new(stream);
            let mut bodies = Vec::new();
            for path in ["/a", "/b", "/c"] {
                writer.write_all(request_bytes(path).as_bytes()).unwrap();
                bodies.push(read_one(&mut reader).1);
            }
            bodies
        });
        let mut seen = Vec::new();
        for request in server.incoming().take(3) {
            seen.push(request.url().to_string());
            let echo = request.url().to_string();
            request.respond(TestResponse::ok(echo)).unwrap();
        }
        assert_eq!(seen, ["/a", "/b", "/c"]);
        assert_eq!(client.join().unwrap(), ["/a", "/b", "/c"]);
    }

    #[test]
    fn a_held_request_does_not_stall_another_connection() {
        let server = TestServer::bind().unwrap();
        let addr = server.addr();
        let held = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(closing_request("GET", "/slow").as_bytes()).unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            out
        });
        let first = server.incoming().next().unwrap();
        assert_eq!(first.url(), "/slow");

        // Answer a second connection while the first is still in hand.
        let quick = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(closing_request("GET", "/fast").as_bytes()).unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            out
        });
        let second = server.incoming().next().unwrap();
        assert_eq!(second.url(), "/fast");
        second.respond(TestResponse::ok("fast")).unwrap();
        assert!(quick.join().unwrap().ends_with("fast"));

        first.respond(TestResponse::ok("slow")).unwrap();
        assert!(held.join().unwrap().ends_with("slow"));
    }

    #[test]
    fn a_timeout_returns_none_and_a_head_withholds_the_body() {
        let server = TestServer::bind().unwrap();
        let addr = server.addr();
        assert!(
            server
                .next_request_timeout(Duration::from_millis(30))
                .unwrap()
                .is_none()
        );
        let client = std::thread::spawn(move || {
            let mut c = TcpStream::connect(addr).unwrap();
            c.write_all(closing_request("HEAD", "/h").as_bytes()).unwrap();
            let mut out = String::new();
            c.read_to_string(&mut out).unwrap();
            out
        });
        let request = server
            .next_request_timeout(Duration::from_secs(5))
            .unwrap()
            .expect("a request arrived");
        request.respond(TestResponse::ok("1234")).unwrap();
        let out = client.join().unwrap();
        assert!(out.contains("Content-Length: 4\r\n"), "{out:?}");
        assert!(out.ends_with("\r\n\r\n"), "{out:?}");
    }

    #[test]
    fn a_connection_that_sends_nothing_yields_no_request() {
        let server = TestServer::bind().unwrap();
        let addr = server.addr();
        drop(TcpStream::connect(addr).unwrap());
        assert!(
            server
                .next_request_timeout(Duration::from_millis(50))
                .unwrap()
                .is_none()
        );
    }
}
