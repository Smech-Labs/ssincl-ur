// Fuzz target: instance-setup's cloud-config parse, then map for both the
// live and the offline target. The seed is unauthenticated and this runs as
// root in early boot.
//
// Input: the seed document, lossily decoded. Parsing may refuse it; nothing
// may panic. Whatever maps must stay inside what the seed names: every
// tmpfiles line is one line (no NUL or CR inside) of literal fields with an absolute path, every
// write_files content decodes back to itself through tmpfiles' argument
// rules, offline files land at plain absolute paths, credential names are
// flat, userdb records are JSON naming their own account, and the only
// command is hostnamectl. visudo is stubbed to Valid so every sudo body
// reaches the output, not just the ones visudo would accept.

use std::path::Path;

use instance_setup::interpret::cloud_config::{self, CloudConfig};
use instance_setup::map::{self, Output, SudoersCheck, Target};

const MAX: usize = 8192;

/// systemd splits fields on ASCII whitespace only, so a non-ASCII path is one
/// literal field; controls, quotes, backslash and `%` are not.
fn literal_field(s: &str) -> bool {
    !s.is_empty()
        && s.chars().all(|c| {
            !c.is_ascii_whitespace() && !c.is_control() && !"%\\\"'".contains(c)
        })
}

fn plain_absolute(path: &str) -> bool {
    path.starts_with('/') && !path.split('/').any(|c| c == "..") && literal_field(path)
}

/// systemd-tmpfiles on the argument field: trim its WHITESPACE (" \t\n\r",
/// not form feed), `-` is none, C-unescape, then `%%` is `%`.
fn tmpfiles_decode(arg: &str) -> String {
    let arg = arg.trim_matches([' ', '\t', '\n', '\r']);
    if arg == "-" {
        return String::new();
    }
    let mut out = String::new();
    let mut chars = arg.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some('x') => {
                let hex: String = chars.by_ref().take(2).collect();
                out.push(u8::from_str_radix(&hex, 16).expect("hex") as char);
            }
            other => panic!("unexpected escape {other:?} in {arg:?}"),
        }
    }
    out.replace("%%", "%")
}

fn check(cfg: &CloudConfig, target: Target) {
    let m = map::map_with(cfg, Path::new("/nonexistent"), target, |_| SudoersCheck::Valid);
    for out in &m.outputs {
        match out {
            Output::Tmpfiles(line) => {
                assert!(line.ends_with('\n'), "{line:?}");
                assert_eq!(line.matches('\n').count(), 1, "{line:?}");
                // systemd also ends a line at NUL, and a raw CR is no part of
                // one line either.
                assert!(!line.contains(['\0', '\r']), "{line:?}");
                let f: Vec<&str> = line.trim_end_matches('\n').splitn(7, ' ').collect();
                assert_eq!(f[0], "f+", "{line:?}");
                assert_eq!(f.len(), 7, "{line:?}");
                assert!(plain_absolute(f[1]), "{line:?}");
                assert!(cloud_config::is_octal_mode(f[2]), "{line:?}");
                assert!(literal_field(f[3]) && literal_field(f[4]), "{line:?}");
                assert_eq!(f[5], "-", "{line:?}");
                let decoded = tmpfiles_decode(f[6]);
                let mut named = cfg.write_files.iter().filter(|w| w.path == f[1]);
                if let (Some(w), None) = (named.next(), named.next()) {
                    assert_eq!(decoded, w.content, "{line:?}");
                }
            }
            Output::File { path, mode, .. } => {
                assert!(plain_absolute(path), "{path:?}");
                assert!(*mode <= 0o7777, "{path:?} {mode:o}");
            }
            Output::Command(argv) => {
                assert_eq!(argv[0], "/usr/bin/hostnamectl");
                assert_eq!(argv.len(), 3, "{argv:?}");
            }
            Output::Credential { name, value } => {
                assert!(
                    !name.contains('/') && name.chars().all(|c| c.is_ascii_graphic()),
                    "{name:?}"
                );
                for (prefix, key) in [("userdb.user.", "userName"), ("userdb.group.", "groupName")] {
                    if let Some(own) = name.strip_prefix(prefix) {
                        let v: serde_json::Value = serde_json::from_str(value).expect("json");
                        assert_eq!(v[key], own, "{name}: {value}");
                    }
                }
            }
        }
    }
}

#[test]
fn parse_map() {
    bolero::check!().for_each(|input: &[u8]| {
        if input.len() > MAX {
            return;
        }
        let text = String::from_utf8_lossy(input);
        let Ok(cfg) = CloudConfig::parse(&text) else {
            return;
        };
        check(&cfg, Target::Live);
        check(&cfg, Target::Offline);
    });
}
