//! Byte counts as an operator reads them.
//!
//! One number, two audiences. Someone deciding whether to say yes to a plan
//! wants a magnitude -- "152.4 MiB" answers "will this fit, and how long am I
//! waiting"; `159771259` answers neither without counting digits. The exact
//! figure only matters when it is being reconciled against something else, so
//! it rides along from `-vv` up rather than being the default nobody can read.

/// Magnitude only: `152.4 MiB`.
pub fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = bytes as f64;
    let mut i = 0;
    while v >= 1024.0 && i < UNITS.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{bytes} B")
    } else {
        format!("{v:.1} {}", UNITS[i])
    }
}

/// Magnitude, plus the exact count once the operator asked for detail.
pub fn bytes(bytes: u64) -> String {
    render(bytes, crate::common::verbose::enabled(2))
}

fn render(bytes: u64, exact: bool) -> String {
    if exact {
        format!("{} ({bytes} bytes)", human_bytes(bytes))
    } else {
        human_bytes(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_sizes_read_naturally() {
        assert_eq!(human_bytes(0), "0 B");
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(1023), "1023 B");
        assert_eq!(human_bytes(2048), "2.0 KiB");
        assert_eq!(human_bytes(5 * 1024 * 1024), "5.0 MiB");
        assert_eq!(human_bytes(159_771_259), "152.4 MiB");
        assert_eq!(human_bytes(3 * 1024 * 1024 * 1024), "3.0 GiB");
        // Past the last unit it keeps scaling rather than wrapping around.
        assert_eq!(human_bytes(2048 * 1024 * 1024 * 1024 * 1024), "2048.0 TiB");
    }

    // The raw figure is what -vv is for; the default line must not carry it.
    #[test]
    fn the_exact_count_rides_along_only_when_detail_was_asked_for() {
        assert_eq!(render(159_771_259, false), "152.4 MiB");
        assert_eq!(render(159_771_259, true), "152.4 MiB (159771259 bytes)");
        assert_eq!(render(0, true), "0 B (0 bytes)");
    }
}
