//! A `.pkgtar` is an offline bundle carried in by hand from outside the
//! repo's trust chain: zstd, then tar, then pkg-meta TOML and TUF JSON,
//! all parsed before any signature is checked. `read_bundle_with`
//! returns `Result`, so a panic, a hang or an allocation past the caps
//! is the failure being hunted.

use pkg_tar::{ReadOptions, read_bundle_with};

// The production caps (8 GiB per entry) are a sizing decision, not a
// bug; a fuzzer that inflates a bomb up to them would only report OOM.
const OPTIONS: ReadOptions = ReadOptions {
    max_entry_bytes: 16 * 1024 * 1024,
    max_total_bytes: 64 * 1024 * 1024,
    max_entries: 4096,
    zstd_window_log_max: 23,
};

#[test]
fn read_bundle() {
    bolero::check!().for_each(|input: &[u8]| {
        if let Ok(reader) = read_bundle_with(std::io::Cursor::new(input), &OPTIONS) {
            let _ = reader.closure();
            let _ = reader.tuf_snapshot();
        }
    });
}
