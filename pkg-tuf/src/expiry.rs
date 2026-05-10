//! Freshness checks for TUF roles.
//!
//! TUF spec mandates `expires` in the strict RFC 3339 / ISO 8601 form
//! `YYYY-MM-DDTHH:MM:SSZ` (UTC, no fractional seconds, no offset). We parse
//! that exact shape into a `SystemTime` so the comparison against the caller's
//! "now" instant is just an integer compare.
//!
//! The wall-clock is intentionally an explicit input: this module never reads
//! `SystemTime::now()` itself. Callers pass `SystemTime::now()` in production
//! and a fixed instant in tests. That keeps freshness checks reproducible and
//! lets us test the boundary cases ("exactly at expiry", "one second past")
//! without sleeping.

use std::time::{Duration, SystemTime};

use crate::Error;
use crate::role::Role;

/// Parse the TUF `expires` field. Strict format: `YYYY-MM-DDTHH:MM:SSZ`.
/// Anything else is rejected -- including an offset like `+00:00`, fractional
/// seconds, or a missing trailing `Z`.
pub fn parse_expires(s: &str) -> Result<SystemTime, Error> {
    let bytes = s.as_bytes();
    if bytes.len() != 20 {
        return Err(Error::InvalidExpires(s.to_string()));
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
        || bytes[19] != b'Z'
    {
        return Err(Error::InvalidExpires(s.to_string()));
    }

    let year = parse_int(&bytes[0..4], s)?;
    let month = parse_int(&bytes[5..7], s)?;
    let day = parse_int(&bytes[8..10], s)?;
    let hour = parse_int(&bytes[11..13], s)?;
    let minute = parse_int(&bytes[14..16], s)?;
    let second = parse_int(&bytes[17..19], s)?;

    // TUF metadata describes future expiry, never historical events. Bound
    // the year to the four-digit civil-date range that the rest of the math
    // (days_since_epoch and the post-epoch sanity check below) depends on.
    if !(1970..=9999).contains(&year) {
        return Err(Error::InvalidExpires(s.to_string()));
    }
    if !(1..=12).contains(&month) {
        return Err(Error::InvalidExpires(s.to_string()));
    }
    let dim = days_in_month(year, month);
    if !(1..=dim).contains(&day) {
        return Err(Error::InvalidExpires(s.to_string()));
    }
    // Reject 24:00:00 -- valid in some date dialects but not RFC 3339. Accept
    // 60 in the seconds field since RFC 3339 permits it for leap-second
    // representation, and clamp it to 59 for the integer arithmetic so we do
    // not invent a 61-second minute that the rest of the system has no opinion
    // on.
    if hour > 23 || minute > 59 || second > 60 {
        return Err(Error::InvalidExpires(s.to_string()));
    }
    let normalized_second = if second == 60 { 59 } else { second };

    // Year is bounded to >= 1970 above, so days_since_epoch is non-negative.
    let days = days_since_epoch(year, month, day);
    let secs = days as u64 * 86400
        + u64::from(hour) * 3600
        + u64::from(minute) * 60
        + u64::from(normalized_second);
    Ok(SystemTime::UNIX_EPOCH + Duration::from_secs(secs))
}

/// Return Ok if the role is still valid at `now`; Err(Expired) otherwise.
/// Boundary: `now == expires` is treated as expired (the canonical TUF
/// reading is "the metadata expires AT the listed instant", so it is no
/// longer fresh once the instant arrives).
pub fn check_not_expired<T: Role>(role: &T, now: SystemTime) -> Result<(), Error> {
    let expires = parse_expires(role.expires())?;
    if now >= expires {
        return Err(Error::Expired {
            role: T::NAME.as_str(),
            expires: role.expires().to_string(),
        });
    }
    Ok(())
}

fn parse_int(slice: &[u8], orig: &str) -> Result<u32, Error> {
    let mut v: u32 = 0;
    for &b in slice {
        if !b.is_ascii_digit() {
            return Err(Error::InvalidExpires(orig.to_string()));
        }
        v = v * 10 + u32::from(b - b'0');
    }
    Ok(v)
}

fn is_leap(year: u32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

fn days_in_month(year: u32, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Days from 1970-01-01 to the given civil date. Howard Hinnant's algorithm.
/// Caller guarantees year in 1970..=9999 (parse_expires enforces this), so
/// the y-shifted value is always >= 1969 and the negative-year branch of the
/// canonical formulation is unreachable here.
fn days_since_epoch(year: u32, month: u32, day: u32) -> i64 {
    let y = year as i64 - if month <= 2 { 1 } else { 0 };
    let era = y / 400;
    let yoe = (y - era * 400) as u64;
    let m = month as u64;
    let d = day as u64;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe as i64 - 719468
}
