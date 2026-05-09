use std::io::Write;

fn main() {
    let path = std::env::args().nth(1).expect("usage: dump_canonical <path>");
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    let manifest = pkg_format::parse(&bytes).unwrap_or_else(|e| panic!("parse {path}: {e}"));
    let canon = pkg_format::canonical_bytes(&manifest);
    std::io::stdout().write_all(&canon).expect("write stdout");
}
