//! Tier 1: the license a package manifest declares.
//!
//! Cargo's `package.license`, npm's `license`, and PEP 639's
//! `project.license` string are SPDX expressions by each ecosystem's
//! own spec -- the same kind of statement as an
//! `SPDX-License-Identifier:` tag, and trusted the same way. A crate
//! tarball whose only license statement is `license = "MIT OR
//! Apache-2.0"` in Cargo.toml used to scan as NOASSERTION.
//!
//! Only the exact manifest basenames are read, and only a value that
//! parses as an SPDX expression counts: `SEE LICENSE IN ...`,
//! `UNLICENSED`, `license.workspace = true` and the pre-PEP 639
//! `license = { text = ... }` table all fall through.

/// The declared SPDX expression of a manifest file, or None.
pub fn detect_manifest_license(label: &str, bytes: &[u8]) -> Option<String> {
    let base = label.rsplit('/').next().unwrap_or(label);
    let text = std::str::from_utf8(bytes).ok()?;
    let declared = match base {
        // Cargo still accepts the legacy `/` separator for OR.
        "Cargo.toml" | "Cargo.toml.orig" => toml_str(text, "package")?.replace('/', " OR "),
        "pyproject.toml" => toml_str(text, "project")?,
        "package.json" => {
            let v: serde_json::Value = serde_json::from_str(text).ok()?;
            v.get("license")?.as_str()?.to_string()
        }
        _ => return None,
    };
    let declared = declared.split_whitespace().collect::<Vec<_>>().join(" ");
    spdx::Expression::parse_mode(&declared, DECLARED).ok()?;
    Some(declared)
}

/// Strict ids -- the value is stored verbatim, so an imprecise name
/// ("Apache 2") that LAX would quietly map must not pass -- but the
/// deprecated ids (`GPL-2.0`) older manifests still carry do.
pub(crate) const DECLARED: spdx::ParseMode = spdx::ParseMode {
    allow_deprecated: true,
    ..spdx::ParseMode::STRICT
};

/// `[<table>].license` when it is a plain string.
fn toml_str(text: &str, table: &str) -> Option<String> {
    let doc: toml::Table = text.parse().ok()?;
    Some(doc.get(table)?.get("license")?.as_str()?.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cargo_declares_the_crate_license() {
        let t = b"[package]\nname = \"tonic-prost\"\nlicense = \"MIT\"\n";
        assert_eq!(detect_manifest_license("tonic-prost-0.14.2/Cargo.toml", t).as_deref(), Some("MIT"));
        let dual = b"[package]\nlicense = \"MIT/Apache-2.0\"\n";
        assert_eq!(detect_manifest_license("x/Cargo.toml.orig", dual).as_deref(), Some("MIT OR Apache-2.0"));
    }

    #[test]
    fn npm_and_pep639() {
        assert_eq!(
            detect_manifest_license("p/package.json", br#"{"name":"x","license":"(MIT OR CC0-1.0)"}"#).as_deref(),
            Some("(MIT OR CC0-1.0)")
        );
        assert_eq!(
            detect_manifest_license("p/pyproject.toml", b"[project]\nlicense = \"BSD-3-Clause\"\n").as_deref(),
            Some("BSD-3-Clause")
        );
    }

    #[test]
    fn non_spdx_and_indirect_declarations_fall_through() {
        for (label, t) in [
            ("p/package.json", &br#"{"license":"SEE LICENSE IN LICENSE.txt"}"#[..]),
            ("p/package.json", &br#"{"license":"UNLICENSED"}"#[..]),
            ("p/Cargo.toml", &b"[package]\nlicense.workspace = true\n"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense-file = \"COPYING\"\n"[..]),
            ("p/pyproject.toml", &b"[project]\nlicense = { text = \"MIT\" }\n"[..]),
            ("p/Cargo.toml", &b"not toml at all ["[..]),
            ("p/Cargo.lock", &b"[package]\nlicense = \"MIT\"\n"[..]),
        ] {
            assert_eq!(detect_manifest_license(label, t), None, "{label}: {:?}", String::from_utf8_lossy(t));
        }
    }

    #[test]
    fn malformed_and_hostile_manifests_fall_through() {
        let mut big = b"[package]\nlicense = \"".to_vec();
        big.extend(std::iter::repeat_n(b"MIT OR ".as_slice(), 200_000).flatten());
        big.extend_from_slice(b"\"\n");
        for (label, t) in [
            ("p/package.json", &br#"{"license":["MIT"]}"#[..]),
            ("p/package.json", &br#"{"license":{"type":"MIT"}}"#[..]),
            ("p/package.json", &br#"{"license":7}"#[..]),
            ("p/package.json", &br#"{"license":""}"#[..]),
            ("p/package.json", &br#"{"license":"MIT""#[..]),
            ("p/package.json", &b"{\"license\":\"MIT\xff\"}"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense = [\"MIT\"]\n"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense = 1\n"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense = \"\"\n"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense = \"MIT OR\"\n"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense = \"MIT trailing garbage\"\n"[..]),
            ("p/Cargo.toml", &b"[package]\nlicense = \"MIT\"\n\xff"[..]),
            ("p/pyproject.toml", &b"[project\nlicense = \"MIT\"\n"[..]),
            ("p/setup.cfg", &b"[metadata]\nlicense = MIT\n"[..]),
            ("p/Cargo.toml", &big[..]),
        ] {
            assert_eq!(detect_manifest_license(label, t), None, "{label}: {:?}", String::from_utf8_lossy(&t[..t.len().min(80)]));
        }
        let ok = b"[package]\nlicense = \"MIT OR Apache-2.0\"\n";
        assert_eq!(detect_manifest_license("p/Cargo.toml", ok).as_deref(), Some("MIT OR Apache-2.0"));
    }
}
