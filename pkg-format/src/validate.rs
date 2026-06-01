use crate::Error;

pub(crate) fn check_name(field: &'static str, s: &str) -> Result<(), Error> {
    if s.is_empty() {
        return Err(Error::InvalidPackageField {
            field,
            message: "must be non-empty".into(),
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
///   `/`, and no `.` / `..` as a component,
/// - max 256 bytes (a sanity cap so a runaway name can't blow paths).
pub(crate) fn check_subpkg(s: &str) -> Result<(), Error> {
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
        if c == '\0' || c.is_control() {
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
        if component == "." || component == ".." {
            return Err(Error::InvalidPackageField {
                field: "subpkg",
                message: format!("path component {component:?} is not allowed"),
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
    for ch in value.chars() {
        if !matches!(ch, '0'..='9' | 'a'..='f') {
            return Err(Error::InvalidSha256 {
                context: context.into(),
                value: value.into(),
            });
        }
    }
    Ok(())
}

pub(crate) fn check_absolute_path(context: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || !value.starts_with('/') || value.contains("//") {
        return Err(Error::InvalidPath {
            context: context.into(),
            value: value.into(),
        });
    }
    if value.contains('\0') {
        return Err(Error::InvalidPath {
            context: context.into(),
            value: value.into(),
        });
    }
    Ok(())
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
    for ch in value.chars() {
        if !matches!(ch, '0'..='9' | 'a'..='f') {
            return Err(Error::InvalidSignatureHexChars {
                algorithm: algorithm.to_string(),
                field,
                value: value.to_string(),
            });
        }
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
    for ch in value.chars() {
        if !matches!(ch, '0'..='9' | 'a'..='f') {
            return Err(Error::InvalidBuildId {
                context: context.into(),
                value: value.into(),
            });
        }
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

pub(crate) fn check_symlink_target(context: &str, value: &str) -> Result<(), Error> {
    if value.is_empty() || value.contains('\0') {
        return Err(Error::InvalidPath {
            context: context.into(),
            value: value.into(),
        });
    }
    Ok(())
}
