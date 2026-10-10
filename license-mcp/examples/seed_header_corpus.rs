//! Extract SPDX `standardLicenseHeader` texts into a reference-headers
//! directory, the shape `Store::extend_from_reference_dir` already reads.
//!
//! The whole-license texts `make license-corpus` seeds are the wrong
//! shape for the residue: a source file carrying a five-line Apache
//! notice scores near nothing against the full Apache-2.0 body, because
//! the file is mostly code. The standard header IS that five-line
//! notice. 79 of the 701 non-deprecated ids publish one, and they are
//! the copyleft families that dominate the queue (Apache-2.0, GPL,
//! LGPL, AGPL, MPL, GFDL).
//!
//! Headers ship only in the JSON details, not as plain text, so the
//! extraction is here rather than in the Makefile -- keeps JSON parsing
//! in Rust and out of shell.
//!
//!     cargo run -p license-mcp --example seed_header_corpus -- \
//!         <license-list-data dir> <out dir>

use std::path::Path;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let (Some(src), Some(out), None) = (args.next(), args.next(), args.next()) else {
        eprintln!("usage: seed_header_corpus <license-list-data dir> <out dir>");
        std::process::exit(2);
    };
    run(Path::new(&src), Path::new(&out))
}

fn run(src: &Path, out: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let details = src.join("json/details");
    std::fs::create_dir_all(out)?;

    let mut names: Vec<_> = std::fs::read_dir(&details)?
        .flatten()
        .map(|e| e.file_name())
        .filter_map(|n| n.into_string().ok())
        .filter(|n| n.ends_with(".json"))
        .collect();
    names.sort();

    let (mut written, mut no_header, mut skipped) = (0usize, 0usize, 0usize);
    for name in names {
        let raw = std::fs::read_to_string(details.join(&name))?;
        let v: serde_json::Value = serde_json::from_str(&raw)?;
        if v["isDeprecatedLicenseId"].as_bool().unwrap_or(false) {
            skipped += 1;
            continue;
        }
        let Some(id) = v["licenseId"].as_str() else {
            skipped += 1;
            continue;
        };
        // An exception is not a standalone license; a bare exception id
        // is not a valid SPDX expression and would abort a build
        // downstream. Same filter extend_from_reference_dir applies.
        if spdx::exception_id(id).is_some() {
            skipped += 1;
            continue;
        }
        let header = v["standardLicenseHeader"].as_str().unwrap_or("").trim();
        if header.is_empty() {
            no_header += 1;
            continue;
        }
        std::fs::write(out.join(format!("{id}.txt")), format!("{header}\n"))?;
        written += 1;
    }

    println!("wrote {written} header texts to {}", out.display());
    println!(
        "{no_header} ids publish no standard header, {skipped} deprecated/exception ids skipped"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_only_live_license_headers() {
        let tmp = tempfile::tempdir().unwrap();
        let details = tmp.path().join("lld/json/details");
        std::fs::create_dir_all(&details).unwrap();
        for (file, json) in [
            ("Apache-2.0.json", r#"{"licenseId":"Apache-2.0","standardLicenseHeader":"  Licensed under Apache  "}"#),
            ("MIT.json", r#"{"licenseId":"MIT"}"#),
            ("GPL-2.0.json", r#"{"licenseId":"GPL-2.0","isDeprecatedLicenseId":true,"standardLicenseHeader":"old"}"#),
            ("Classpath-exception-2.0.json", r#"{"licenseId":"Classpath-exception-2.0","standardLicenseHeader":"x"}"#),
        ] {
            std::fs::write(details.join(file), json).unwrap();
        }
        std::fs::write(details.join("README.md"), "not json").unwrap();
        let out = tmp.path().join("out");
        run(&tmp.path().join("lld"), &out).unwrap();
        let names: Vec<_> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["Apache-2.0.txt"]);
        assert_eq!(std::fs::read_to_string(out.join("Apache-2.0.txt")).unwrap(), "Licensed under Apache\n");
    }
}
