//! `parse_config` reads the coverage floors every gate run trusts. Whatever
//! it accepts must be a config that cannot pass vacuously or out of range.

use std::path::Path;

#[test]
fn parse_config() {
    bolero::check!().for_each(|input: &[u8]| {
        let Ok(text) = std::str::from_utf8(input) else {
            return;
        };
        if let Ok(cfg) = test_coverage_gate::parse_config(text, Path::new("fuzz.toml")) {
            assert!(!cfg.crates.is_empty());
            assert!(!cfg.defaults.metrics.is_empty());
            assert!((0.0..=100.0).contains(&cfg.defaults.fail_under));
            for t in cfg.crates.values() {
                assert!((0.0..=100.0).contains(&t.floor));
            }
        }
    });
}
