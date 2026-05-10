//! Freshness checks. The parser is strict about RFC 3339 / ISO 8601 in the
//! `YYYY-MM-DDTHH:MM:SSZ` shape; the comparison treats `now == expires` as
//! expired so we never ship a metadata file at the exact instant it loses
//! validity.

mod common;

use std::time::Duration;

use common::{at, at_offset, future_expires, sample_targets, signer_from_seed};
use pkg_tuf::{Error, Targets, Timestamp, check_not_expired, parse_expires};

#[test]
fn parse_known_instant() {
    // 1970-01-01T00:00:00Z is the epoch.
    let t = parse_expires("1970-01-01T00:00:00Z").unwrap();
    assert_eq!(t, std::time::SystemTime::UNIX_EPOCH);
}

#[test]
fn parse_round_trips_through_seconds() {
    // 2026-05-10T12:34:56Z -- a reasonable mid-decade timestamp.
    let t = parse_expires("2026-05-10T12:34:56Z").unwrap();
    let secs = t.duration_since(std::time::SystemTime::UNIX_EPOCH).unwrap();
    // Independently computed: days(2026-05-10) * 86400 + 12*3600 + 34*60 + 56.
    // Computed offline once, locked here as a regression vector.
    assert_eq!(secs, Duration::from_secs(1778416496));
}

#[test]
fn parse_handles_leap_day() {
    // 2024 is a leap year; Feb 29 must parse.
    parse_expires("2024-02-29T00:00:00Z").unwrap();
}

#[test]
fn parse_rejects_feb_29_in_non_leap_year() {
    let err = parse_expires("2023-02-29T00:00:00Z").unwrap_err();
    matches!(err, Error::InvalidExpires(_))
        .then_some(())
        .expect("Feb 29 must be rejected in a non-leap year");
}

#[test]
fn parse_rejects_century_non_leap() {
    // 1900 is divisible by 100 but not 400, so not a leap year.
    let err = parse_expires("1900-02-29T00:00:00Z").unwrap_err();
    matches!(err, Error::InvalidExpires(_))
        .then_some(())
        .expect("1900-02-29 must be rejected");
}

#[test]
fn parse_accepts_quadricentennial_leap() {
    // 2000 is divisible by 400, so a leap year.
    parse_expires("2000-02-29T00:00:00Z").unwrap();
}

#[test]
fn parse_rejects_offsets_and_fractions() {
    for bad in [
        "2026-05-10T12:34:56+00:00",
        "2026-05-10T12:34:56.789Z",
        "2026-05-10 12:34:56Z",
        "2026/05/10T12:34:56Z",
        "2026-05-10T12:34:56",
        "abcd-ef-ghTij:kl:mnZ",
        "",
    ] {
        let err = parse_expires(bad).unwrap_err();
        matches!(err, Error::InvalidExpires(_))
            .then_some(())
            .unwrap_or_else(|| panic!("expected InvalidExpires for {bad:?}, got {err:?}"));
    }
}

#[test]
fn parse_rejects_out_of_range_components() {
    for bad in [
        "2026-13-01T00:00:00Z", // month 13
        "2026-00-01T00:00:00Z", // month 0
        "2026-05-32T00:00:00Z", // day 32
        "2026-05-00T00:00:00Z", // day 0
        "2026-04-31T00:00:00Z", // April has 30 days
        "2026-05-10T24:00:00Z", // hour 24
        "2026-05-10T12:60:00Z", // minute 60
        "2026-05-10T12:34:61Z", // second 61
    ] {
        let err = parse_expires(bad).unwrap_err();
        matches!(err, Error::InvalidExpires(_))
            .then_some(())
            .unwrap_or_else(|| panic!("expected InvalidExpires for {bad:?}, got {err:?}"));
    }
}

#[test]
fn parse_accepts_leap_second() {
    // RFC 3339 permits :60 in the seconds slot to represent a leap second.
    parse_expires("2016-12-31T23:59:60Z").unwrap();
}

#[test]
fn check_not_expired_accepts_fresh_role() {
    let signer = signer_from_seed(1);
    let mut t = sample_targets();
    t.expires = future_expires();
    let env = signer.sign_role(t).unwrap();
    let now = at("2026-05-10T00:00:00Z");
    check_not_expired::<Targets>(&env.signed, now).unwrap();
}

#[test]
fn check_not_expired_rejects_past_role() {
    let signer = signer_from_seed(2);
    let mut t = sample_targets();
    t.expires = "2020-01-01T00:00:00Z".to_string();
    let env = signer.sign_role(t).unwrap();
    let now = at("2026-05-10T00:00:00Z");
    let err = check_not_expired::<Targets>(&env.signed, now).unwrap_err();
    match err {
        Error::Expired { role: "targets", .. } => {}
        other => panic!("expected Expired/targets, got {other:?}"),
    }
}

#[test]
fn check_not_expired_treats_exact_instant_as_expired() {
    // Boundary: now == expires -> expired.
    let signer = signer_from_seed(3);
    let mut t = sample_targets();
    t.expires = "2030-06-15T12:00:00Z".to_string();
    let env = signer.sign_role(t).unwrap();
    let exactly_at = at("2030-06-15T12:00:00Z");
    let err = check_not_expired::<Targets>(&env.signed, exactly_at).unwrap_err();
    matches!(err, Error::Expired { role: "targets", .. })
        .then_some(())
        .expect("now == expires must be treated as expired");

    // One second earlier still passes.
    let one_sec_before = at_offset("2030-06-15T12:00:00Z", -1);
    check_not_expired::<Targets>(&env.signed, one_sec_before).unwrap();
}

#[test]
fn check_not_expired_carries_role_name_in_error() {
    // Same instant, different role types: error::role must reflect T::NAME.
    let signer = signer_from_seed(4);
    let mut ts = pkg_tuf::Timestamp::new(1, "2020-01-01T00:00:00Z".to_string());
    ts.meta.insert(
        "snapshot.json".to_string(),
        pkg_tuf::MetaFile {
            version: 1,
            length: None,
            hashes: None,
        },
    );
    let env = signer.sign_role(ts).unwrap();
    let err = check_not_expired::<Timestamp>(&env.signed, at("2026-05-10T00:00:00Z")).unwrap_err();
    match err {
        Error::Expired { role: "timestamp", .. } => {}
        other => panic!("expected Expired/timestamp, got {other:?}"),
    }
}

#[test]
fn check_not_expired_propagates_invalid_expires_format() {
    let signer = signer_from_seed(5);
    let mut t = sample_targets();
    t.expires = "garbage".to_string();
    let env = signer.sign_role(t).unwrap();
    let err = check_not_expired::<Targets>(&env.signed, at("2026-05-10T00:00:00Z")).unwrap_err();
    matches!(err, Error::InvalidExpires(_))
        .then_some(())
        .expect("malformed expires string must surface as InvalidExpires");
}
