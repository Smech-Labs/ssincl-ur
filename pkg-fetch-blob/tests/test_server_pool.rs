// The TUF tests' server answers one request per connection, so a
// connection accepted beside another cannot sit unread. tiny_http 0.12.0
// could, and a request then waited out the client's 30-minute deadline.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

const ROUNDS: usize = 50;
const CONNECTIONS: usize = 6;

#[test]
fn the_test_server_answers_every_concurrent_keep_alive_connection() {
    for round in 0..ROUNDS {
        let server = uds_http_testserver::TestServer::bind().unwrap();
        let addr = server.addr();
        std::thread::spawn(move || {
            for req in server.incoming() {
                let _ = req.respond(uds_http_testserver::TestResponse::ok("ok"));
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
