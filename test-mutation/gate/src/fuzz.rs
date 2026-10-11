//! The two parsers the gate runs, over a byte slice, for the test-fuzz
//! harnesses. A panic here is the bug.

use std::collections::BTreeSet;
use std::path::Path;

use crate::config::schedule_from_str;
use crate::outcomes::outcomes_from_str;

/// Every counted mutant is one outcomes entry, and a rate is a percentage.
pub fn parse_outcomes(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(outcomes) = outcomes_from_str(Path::new("outcomes.json"), text) else {
        return false;
    };
    // IgnoredAny, not Value: Value rejects numbers the gate's parse skips (6E111479478).
    #[derive(serde::Deserialize)]
    struct Entries {
        outcomes: Vec<serde::de::IgnoredAny>,
    }
    let entries = serde_json::from_str::<Entries>(text)
        .expect("accepted outcomes reparse")
        .outcomes
        .len() as u64;
    let mut counted = 0u64;
    for counts in outcomes.by_package.values() {
        counted += u64::from(counts.caught)
            + u64::from(counts.missed)
            + u64::from(counts.unviable)
            + u64::from(counts.timeout);
        if let Some(rate) = counts.kill_rate() {
            assert!((0.0..=100.0).contains(&rate), "kill rate {rate} out of range");
        }
    }
    assert!(counted <= entries, "{counted} mutants counted from {entries} outcomes");
    true
}

/// An accepted schedule gates at least one crate, each once, at a valid target.
pub fn parse_schedule(bytes: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(bytes) else {
        return false;
    };
    let Ok(schedule) = schedule_from_str(Path::new("schedule.toml"), text) else {
        return false;
    };
    assert!(!schedule.crates.is_empty(), "accepted an empty schedule");
    let mut ids = BTreeSet::new();
    for c in &schedule.crates {
        assert!(c.kill_rate_target <= 100, "accepted target {}", c.kill_rate_target);
        assert!(ids.insert(c.id.as_str()), "accepted duplicate id {:?}", c.id);
        assert!(std::ptr::eq(schedule.find(&c.id).unwrap(), c));
    }
    true
}
