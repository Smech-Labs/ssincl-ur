// Test helper for the escape suite. Exercises the loopback interface from
// inside the sandbox: binds 127.0.0.1, connects to itself, and echoes a
// caller-supplied token back over the connection. The escape tests run this
// under NetMode::Loopback and assert the token survives the round trip, and
// run two instances concurrently on the same port to assert each sandbox has
// its own private lo. Built into target/<profile>/sandbox-lo-probe from the
// [[bin]] entry in Cargo.toml; tests find it via
// env!("CARGO_BIN_EXE_smech-sandbox-lo-probe").
//
// Deliberately single-threaded: connect(2) to a listening loopback socket
// completes into the backlog without accept(2) running first, so the round
// trip needs no clone(2) and stays inside SyscallProfile::Build.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn main() -> std::process::ExitCode {
    let args: Vec<String> = std::env::args().collect();
    let usage = "usage: sandbox-lo-probe roundtrip <port> <token> | hold <port> <secs>";

    match args.get(1).map(String::as_str) {
        Some("roundtrip") => {
            let (Some(port), Some(token)) = (args.get(2), args.get(3)) else {
                eprintln!("{usage}");
                return std::process::ExitCode::from(2);
            };
            roundtrip(port, token)
        }
        Some("hold") => {
            let (Some(port), Some(secs)) = (args.get(2), args.get(3)) else {
                eprintln!("{usage}");
                return std::process::ExitCode::from(2);
            };
            hold(port, secs)
        }
        _ => {
            eprintln!("{usage}");
            std::process::ExitCode::from(2)
        }
    }
}

fn roundtrip(port: &str, token: &str) -> std::process::ExitCode {
    let listener = match TcpListener::bind(("127.0.0.1", parse_port(port))) {
        Ok(l) => l,
        Err(e) => {
            println!("bind_failed kind={:?} err={e}", e.kind());
            return std::process::ExitCode::FAILURE;
        }
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(e) => {
            println!("local_addr_failed err={e}");
            return std::process::ExitCode::FAILURE;
        }
    };
    println!("bound={}", addr.port());

    let mut client = match TcpStream::connect(addr) {
        Ok(c) => c,
        Err(e) => {
            println!("connect_failed kind={:?} err={e}", e.kind());
            return std::process::ExitCode::FAILURE;
        }
    };
    let mut server = match listener.accept() {
        Ok((s, _)) => s,
        Err(e) => {
            println!("accept_failed kind={:?} err={e}", e.kind());
            return std::process::ExitCode::FAILURE;
        }
    };

    if let Err(e) = server.write_all(token.as_bytes()) {
        println!("write_failed err={e}");
        return std::process::ExitCode::FAILURE;
    }
    drop(server);

    let mut got = String::new();
    if let Err(e) = client.read_to_string(&mut got) {
        println!("read_failed err={e}");
        return std::process::ExitCode::FAILURE;
    }
    println!("roundtrip={got}");
    std::process::ExitCode::SUCCESS
}

// Bind and sit on the port so a concurrently-running sandbox can try (and
// must fail) to reach it.
fn hold(port: &str, secs: &str) -> std::process::ExitCode {
    let listener = match TcpListener::bind(("127.0.0.1", parse_port(port))) {
        Ok(l) => l,
        Err(e) => {
            println!("bind_failed kind={:?} err={e}", e.kind());
            return std::process::ExitCode::FAILURE;
        }
    };
    println!("holding={port}");
    let _ = std::io::stdout().flush();
    std::thread::sleep(std::time::Duration::from_secs(
        secs.parse::<u64>().unwrap_or(1),
    ));
    drop(listener);
    println!("released");
    std::process::ExitCode::SUCCESS
}

fn parse_port(s: &str) -> u16 {
    s.parse().unwrap_or(0)
}
