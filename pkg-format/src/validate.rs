use crate::Error;

pub fn check_name(field: &'static str, s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::InvalidPackageField {
            field,
            message: "must be non-empty".into(),
        });
    }
    if s.starts_with('.') {
        return Err(Error::InvalidPackageField {
            field,
            message: format!("{s:?} must not begin with '.'"),
        });
    }
    for c in s.chars() {
        let ok = c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | '+');
        if !ok {
            return Err(Error::InvalidPackageField {
                field,
                message: format!("disallowed character {c:?}; allowed: [A-Za-z0-9._+-]"),
            });
        }
    }
    Ok(())
}

/// Validate the *logical* subpkg name. Path-safety (e.g. escaping
/// chars that would break on-disk layout) is `repo-layout`'s job
/// via `encode_subpkg_path`; here we only police the name's logical
/// shape so the manifest field is sane.
///
/// Constraints:
/// - non-empty,
/// - no NUL byte and no control bytes (would break tooling that
///   prints / logs / stores names),
/// - `/` is the namespace separator -- no leading/trailing/double
///   `/`, and no component that begins with `.` (so no `.` / `..`),
/// - max 256 bytes (a sanity cap so a runaway name can't blow paths).
pub fn check_subpkg(s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::InvalidPackageField {
            field: "subpkg",
            message: "must be non-empty; use \"main\" for the default subpackage".into(),
        });
    }
    if s.len() > 256 {
        return Err(Error::InvalidPackageField {
            field: "subpkg",
            message: format!("must be <= 256 bytes; got {}", s.len()),
        });
    }
    for c in s.chars() {
        if c.is_control() {
            return Err(Error::InvalidPackageField {
                field: "subpkg",
                message: format!("disallowed control character {:?}", c as u32),
            });
        }
    }
    if s.starts_with('/') || s.ends_with('/') || s.contains("//") {
        return Err(Error::InvalidPackageField {
            field: "subpkg",
            message: "must not begin or end with '/' nor contain '//'".into(),
        });
    }
    for component in s.split('/') {
        if component.starts_with('.') {
            return Err(Error::InvalidPackageField {
                field: "subpkg",
                message: format!("path component {component:?} must not begin with '.'"),
            });
        }
    }
    Ok(())
}

pub(crate) fn check_version(s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::InvalidPackageField {
            field: "version",
            message: "must be non-empty".into(),
        });
    }
    if s.starts_with('.') {
        return Err(Error::InvalidPackageField {
            field: "version",
            message: format!("{s:?} must not begin with '.'"),
        });
    }
    for c in s.chars() {
        if c.is_ascii_whitespace() || c.is_control() || c == '/' {
            return Err(Error::InvalidPackageField {
                field: "version",
                message: format!("disallowed character {c:?}"),
            });
        }
    }
    Ok(())
}

pub(crate) fn check_arch(s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::InvalidPackageField {
            field: "arch",
            message: "must be non-empty".into(),
        });
    }
    if !crate::SUPPORTED_ARCHES.contains(&s) {
        return Err(Error::InvalidPackageField {
            field: "arch",
            message: format!(
                "unknown arch {s:?}; supported: {:?}",
                crate::SUPPORTED_ARCHES
            ),
        });
    }
    Ok(())
}

pub(crate) fn parse_mode(context: &str, value: &str) -> Result<u32, Error> {
    if value.len() != 4 {
        return Err(Error::InvalidMode {
            context: context.into(),
            value: value.into(),
        });
    }
    let mut acc: u32 = 0;
    for ch in value.chars() {
        let digit = match ch {
            '0'..='7' => ch as u32 - '0' as u32,
            _ => {
                return Err(Error::InvalidMode {
                    context: context.into(),
                    value: value.into(),
                });
            }
        };
        acc = acc * 8 + digit;
    }
    Ok(acc)
}

pub(crate) fn check_sha256(context: &str, value: &str) -> Result<(), Error> {
    if value.len() != 64 {
        return Err(Error::InvalidSha256 {
            context: context.into(),
            value: value.into(),
        });
    }
    if !is_lower_hex(value) {
        return Err(Error::InvalidSha256 {
            context: context.into(),
            value: value.into(),
        });
    }
    Ok(())
}

// The only form pkg-payload will install: rejecting the rest here fails at
// parse what would otherwise fail at install, or be compared unnormalised.
pub(crate) fn check_absolute_path(context: &str, value: &str) -> Result<(), Error> {
    let canonical = value
        .strip_prefix('/')
        .is_some_and(|rest| rest.split('/').all(|c| !matches!(c, "" | "." | "..")));
    if !canonical || value.chars().any(char::is_control) {
        return Err(Error::InvalidPath {
            context: context.into(),
            value: value.into(),
        });
    }
    Ok(())
}

fn is_lower_hex(s: &str) -> bool {
    s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn check_signature_hex(
    algorithm: &str,
    field: &'static str,
    value: &str,
    expected_len: usize,
) -> Result<(), Error> {
    if value.len() != expected_len {
        return Err(Error::InvalidSignatureHexLength {
            algorithm: algorithm.to_string(),
            field,
            value: value.to_string(),
            expected_len,
            actual_len: value.len(),
        });
    }
    if !is_lower_hex(value) {
        return Err(Error::InvalidSignatureHexChars {
            algorithm: algorithm.to_string(),
            field,
            value: value.to_string(),
        });
    }
    Ok(())
}

pub(crate) fn check_build_id(context: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.len() % 2 != 0 {
        return Err(Error::InvalidBuildId {
            context: context.into(),
            value: value.into(),
        });
    }
    if !is_lower_hex(value) {
        return Err(Error::InvalidBuildId {
            context: context.into(),
            value: value.into(),
        });
    }
    Ok(())
}

/// A capability namespace: non-empty, first char `[a-z]`, rest
/// `[a-z0-9_]`. Shape-only -- the set of namespaces is open, so any
/// well-formed identifier is accepted and only malformed ones are
/// rejected (see [`crate::Namespace`]).
pub(crate) fn check_namespace(s: &str) -> Result<(), Error> {
    let mut chars = s.chars();
    if !matches!(chars.next(), Some(c) if c.is_ascii_lowercase()) {
        return Err(Error::InvalidNamespace(s.to_string()));
    }
    for c in chars {
        if !(c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_') {
            return Err(Error::InvalidNamespace(s.to_string()));
        }
    }
    Ok(())
}

pub(crate) fn check_capability_name(
    context: &str,
    namespace: &str,
    name: &str,
) -> Result<(), Error> {
    if name.is_empty() {
        return Err(Error::EmptyCapabilityName {
            context: context.into(),
            namespace: namespace.into(),
        });
    }
    Ok(())
}

/// `[meta].description`: when nonempty, single-line printable ASCII.
pub(crate) fn check_meta_description(s: &str) -> Result<(), Error> {
    for c in s.chars() {
        if !c.is_ascii() || c.is_ascii_control() {
            return Err(Error::InvalidMetaField {
                field: "description",
                message: format!("must be single-line printable ASCII; got {c:?}"),
            });
        }
    }
    Ok(())
}

/// `[meta].homepage`: when nonempty, an absolute http(s) URL in
/// printable ASCII with no whitespace.
pub(crate) fn check_meta_homepage(s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Ok(());
    }
    for c in s.chars() {
        if !c.is_ascii() || c.is_ascii_control() || c == ' ' {
            return Err(Error::InvalidMetaField {
                field: "homepage",
                message: format!("must be printable ASCII with no whitespace; got {c:?}"),
            });
        }
    }
    let rest = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"));
    match rest {
        Some(host) if !host.is_empty() => Ok(()),
        _ => Err(Error::InvalidMetaField {
            field: "homepage",
            message: "must be an absolute http:// or https:// URL".into(),
        }),
    }
}

/// `[meta].summary`: when nonempty, ASCII prose; newline is the only
/// control character allowed (multi-line value).
pub(crate) fn check_meta_summary(s: &str) -> Result<(), Error> {
    for c in s.chars() {
        if !c.is_ascii() || (c.is_ascii_control() && c != '\n') {
            return Err(Error::InvalidMetaField {
                field: "summary",
                message: format!("must be ASCII; only newline control characters; got {c:?}"),
            });
        }
    }
    Ok(())
}

pub(crate) fn check_symlink_target(context: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.chars().any(char::is_control) {
        return Err(Error::InvalidPath {
            context: context.into(),
            value: value.into(),
        });
    }
    Ok(())
}
