//! rust_plan's caller side unpacks an upstream release tarball before it
//! runs cargo on it. Whatever the headers say -- `..`, absolute names,
//! links out -- nothing may land outside the destination.

#[test]
fn untar() {
    let base = std::env::temp_dir().join(format!("designer-fuzz-untar-{}", std::process::id()));
    let mut n = 0u64;
    bolero::check!().for_each(|input: &[u8]| {
        n += 1;
        let _ = designer::fuzz::untar(input, &base.join(n.to_string()));
    });
    let _ = std::fs::remove_dir_all(&base);
}
