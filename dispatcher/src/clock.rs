//! Wall-clock helpers shared across the crate.

/// Current wall-clock time, formatted as an RFC3339 UTC string. If
/// the clock somehow refuses to format (extremely unlikely; would
/// indicate a bug in `time`), fall back to the Unix epoch so callers
/// always get a valid timestamp string.
pub(crate) fn now_rfc3339() -> String {
    use time::OffsetDateTime;
    use time::format_description::well_known::Rfc3339;
    OffsetDateTime::now_utc()
        .format(&Rfc3339)
        .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string())
}

pub(crate) fn now_epoch() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}
