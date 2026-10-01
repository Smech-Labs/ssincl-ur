use serde::{Deserialize, Serialize};

/// Machine-readable error codes returned on the wire. Strings (not
/// enums) so consumers in non-Rust languages can match without needing
/// a generated client.
pub const ERR_NOT_FOUND: &str = "not-found";
pub const ERR_UNAUTHORIZED: &str = "unauthorized";
pub const ERR_FORBIDDEN: &str = "forbidden";
pub const ERR_BAD_REQUEST: &str = "bad-request";
pub const ERR_CONFLICT: &str = "conflict";
pub const ERR_INTERNAL: &str = "internal";
pub const ERR_NOT_IMPLEMENTED: &str = "not-implemented";
/// A source tarball named in a `/source-diff` request is absent from
/// the dispatcher's content-addressed cache. Distinct from
/// `ERR_NOT_FOUND` so a consumer can tell "re-fetch via rebuild" from
/// "no such diff": the cache is not GC'd today, so a miss is a real,
/// expected case rather than an empty diff.
pub const ERR_SOURCE_NOT_CACHED: &str = "source-not-cached";

#[derive(Debug, Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    /// HTTP status code echoed in the body for clients that strip headers.
    pub status: u16,
    /// Machine-readable code from the `ERR_*` set above (or a future
    /// extension; consumers MUST tolerate unknown codes).
    pub code: String,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}
