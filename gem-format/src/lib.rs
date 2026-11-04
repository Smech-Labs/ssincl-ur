#![forbid(unsafe_code)]

//! Spec: [`docs/components/gem-format.md`](../../docs/components/gem-format.md).

pub const SPEC: &str = "metadata.gz";
pub const DATA: &str = "data.tar.gz";

/// `members` is every entry of a plain tar as `(path, is a regular file)`, pax records left out.
pub fn is_member_set<'a>(members: impl IntoIterator<Item = (&'a str, bool)>) -> bool {
    let (mut spec, mut data) = (false, false);
    for (name, regular) in members {
        if !regular {
            return false;
        }
        match name {
            SPEC => spec = true,
            DATA => data = true,
            "checksums.yaml.gz" => {}
            n if n.ends_with(".sig") && !n.contains('/') => {}
            _ => return false,
        }
    }
    spec && data
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(m: &[(&str, bool)]) -> bool {
        is_member_set(m.iter().copied())
    }

    #[test]
    fn the_released_shapes_are_gems() {
        assert!(set(&[("metadata.gz", true), ("data.tar.gz", true)]));
        assert!(set(&[("metadata.gz", true), ("data.tar.gz", true), ("checksums.yaml.gz", true)]));
        assert!(set(&[
            ("metadata.gz", true),
            ("metadata.gz.sig", true),
            ("data.tar.gz", true),
            ("data.tar.gz.sig", true),
            ("checksums.yaml.gz", true),
            ("checksums.yaml.gz.sig", true),
        ]));
    }

    #[test]
    fn near_misses_are_not() {
        assert!(!set(&[]));
        assert!(!set(&[("metadata.gz", true)]));
        assert!(!set(&[("data.tar.gz", true)]));
        assert!(!set(&[("checksums.yaml.gz", true), ("data.tar.gz", true)]));
        assert!(!set(&[("metadata.gz", true), ("data.tar.gz", false)]));
        assert!(!set(&[("metadata.gz", false), ("data.tar.gz", true)]));
        assert!(!set(&[("metadata.gz", true), ("data.tar.gz", true), ("checksums.yaml.gz", false)]));
        assert!(!set(&[("metadata.gz", true), ("data.tar.gz", true), ("README", true)]));
        assert!(!set(&[("metadata.gz", true), ("data.tar.gz", true), ("x/a.sig", true)]));
        assert!(!set(&[("./metadata.gz", true), ("./data.tar.gz", true)]));
    }

    // Pinned as accepted: designer's scan sees members one at a time and cannot count repeats.
    #[test]
    fn repeats_and_a_bare_sig_are_still_gems() {
        assert!(set(&[("metadata.gz", true), ("metadata.gz", true), ("data.tar.gz", true)]));
        assert!(set(&[("metadata.gz", true), ("data.tar.gz", true), ("data.tar.gz", true)]));
        assert!(set(&[("metadata.gz", true), ("data.tar.gz", true), (".sig", true)]));
    }
}
