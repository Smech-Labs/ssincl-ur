// The TUF tests' server is tiny_http, and the client pools keep-alive
// connections. Stock 0.12.0 queues a connection accepted beside another with
// no worker left to run it, so a request sits unread until the client's
// 30-minute deadline. Upstream is dead and we do not vendor, so this stays
// ignored until uds-http serves its own requests.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const ROUNDS: usize = 50;
const CONNECTIONS: usize = 6;

#[test]
#[ignore = "fails against stock tiny_http 0.12.0; see the header"]
fn the_test_server_answers_every_concurrent_keep_alive_connection() {
    for round in 0..ROUNDS {
        let server = tiny_http::Server::http("127.0.0.1:0").unwrap();
        let addr = server.server_addr().to_ip().unwrap();
        std::thread::spawn(move || {
            while let Ok(req) = server.recv() {
                let _ = req.respond(tiny_http::Response::from_string("ok"));
            }
        });
        let conns: Vec<TcpStream> = (0..CONNECTIONS)
            .map(|_| TcpStream::connect(addr).unwrap())
            .collect();
        for mut c in &conns {
            c.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            c.write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n").unwrap();
        }
        for (i, mut c) in conns.iter().enumerate() {
            let mut buf = [0u8; 64];
            let n = c
                .read(&mut buf)
                .unwrap_or_else(|e| panic!("round {round}: connection {i} never answered: {e}"));
            assert!(buf[..n].starts_with(b"HTTP/1.1 200"), "round {round}: connection {i}");
        }
    }
}
