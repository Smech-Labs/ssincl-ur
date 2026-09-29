// Fuzz target: pkg_resolve::VersionConstraint::parse on manifest constraint
// strings, which pkg-format stores unvalidated. Line 1 is the constraint,
// the next three are versions. An accepted constraint must match the same
// versions after a Display round trip, and vercmp must stay a total order:
// it is a sort_by comparator across the workspace.

use std::cmp::Ordering;

use pkg_resolve::{VersionConstraint, vercmp};

#[test]
fn constraint_parse() {
    bolero::check!().for_each(|input: &[u8]| {
        let text = String::from_utf8_lossy(input);
        let mut lines = text.splitn(4, '\n');
        let constraint = lines.next().unwrap_or("");
        let v: Vec<&str> = (0..3).map(|_| lines.next().unwrap_or("")).collect();

        if let Ok(c) = VersionConstraint::parse(constraint) {
            let again = VersionConstraint::parse(&c.to_string()).expect("Display re-parses");
            for version in &v {
                assert_eq!(c.matches(version), again.matches(version), "{constraint:?} on {version:?}");
            }
        }

        for a in &v {
            assert_eq!(vercmp(a, a), Ordering::Equal, "{a:?}");
            for b in &v {
                assert_eq!(vercmp(a, b), vercmp(b, a).reverse(), "{a:?} {b:?}");
            }
        }
        let mut sorted = v.clone();
        sorted.sort_by(|a, b| vercmp(a, b));
        assert_ne!(vercmp(sorted[0], sorted[2]), Ordering::Greater, "{sorted:?}");
    });
}
