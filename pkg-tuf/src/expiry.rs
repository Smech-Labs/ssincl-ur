//! Parses the strict `YYYY-MM-DDTHH:MM:SSZ` form TUF mandates. The caller
//! passes `now`, so expiry boundaries are testable without sleeping.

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

/// The `expires` string for `t`, truncated to the second; the inverse of
/// [`parse_expires`], clamped to the range it accepts.
pub fn format_expires(t: SystemTime) -> String {
    const MAX: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    let secs = t
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
        .min(MAX);
    let (y, m, d) = civil_from_days((secs / 86_400) as i64);
    let rem = secs % 86_400;
    format!(
        "{y:04}-{m:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )
}

/// Inverse of [`days_since_epoch`]. Howard Hinnant's algorithm.
fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (yoe + era * 400 + i64::from(m <= 2), m, d)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_expires_writes_what_parse_expires_reads() {
        let at = |s: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(s);
        assert_eq!(format_expires(at(0)), "1970-01-01T00:00:00Z");
        assert_eq!(format_expires(at(951_782_400)), "2000-02-29T00:00:00Z");
        assert_eq!(format_expires(at(1_790_000_000)), "2026-09-21T14:13:20Z");
        assert_eq!(format_expires(at(4_070_908_800)), "2099-01-01T00:00:00Z");
        assert_eq!(format_expires(at(u64::MAX / 2)), "9999-12-31T23:59:59Z");
        assert_eq!(format_expires(SystemTime::UNIX_EPOCH - Duration::from_secs(5)), "1970-01-01T00:00:00Z");
        let mut s = 0u64;
        while s < 253_402_300_799 {
            assert_eq!(parse_expires(&format_expires(at(s))).unwrap(), at(s), "{s}");
            s += 7_777_777;
        }
        let sub = SystemTime::UNIX_EPOCH + Duration::from_millis(1_500);
        assert_eq!(format_expires(sub), "1970-01-01T00:00:01Z");
    }
}
