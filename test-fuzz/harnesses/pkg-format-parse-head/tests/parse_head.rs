//! Differential oracle for `pkg_format::parse_head` / `index::facet`
//! against the strict full `parse`. The head parse splits the raw bytes on
//! canonical framing, so a divergence (an entry the full parse does not
//! have, a manifest it rejects) is a framing bug that only bytes nobody
//! wrote by hand will find.
//!
//! Elided entries are documented as unvalidated, so a manifest the full
//! parse rejects may still pass a facet; the reverse may not happen.

use pkg_format::{FileEntry, Manifest, index};

fn without_files(m: &Manifest) -> Manifest {
    Manifest { files: Vec::new(), ..m.clone() }
}

#[test]
fn parse_head() {
    bolero::check!().for_each(|input: &[u8]| {
        let full = pkg_format::parse(input);
        // Acceptance and the accepted manifest must agree; the error itself
        // need not: the head parse can report a different first error.
        let all = pkg_format::parse_head(input, &|_| true);
        assert_eq!(all.as_ref().ok(), full.as_ref().ok(), "keep-all head parse differs from the full parse");

        let facet = index::facet(input);
        match (&full, &facet) {
            (Ok(f), Ok(h)) => {
                assert_eq!(without_files(h), without_files(f), "facet head differs");
                assert!(h.files.iter().all(|e| f.files.contains(e)), "facet invented a file entry");
                let kept: Vec<&FileEntry> =
                    f.files.iter().filter(|e| index::retains_file(e.path())).collect();
                assert!(kept.iter().all(|e| h.files.contains(e)), "facet dropped a retained entry");
            }
            (Ok(_), Err(e)) => panic!("facet rejected what the full parse accepts: {e:?}"),
            (Err(_), _) => {}
        }
    });
}
