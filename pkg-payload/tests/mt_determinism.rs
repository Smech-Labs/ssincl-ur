mod common;

use common::{finalize_outer, make_manifest, populate_staging, regular};
use pkg_payload::{PayloadOpts, open, write_payload, write_payload_with};
use tempfile::tempdir;

// ~24 MiB spans several 8 MiB zstd jobs, so the multithreaded
// partitioning is genuinely exercised. The content is compressible
// (short runs) but varied, so each job does real work rather than
// collapsing to a trivial frame.
fn spanning_content() -> Vec<u8> {
    let target = 24usize << 20;
    let mut v = Vec::with_capacity(target);
    let mut x: u32 = 0x9e37_79b9;
    while v.len() < target {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        let b = (x >> 24) as u8;
        for _ in 0..(4 + (b & 0x7)) {
            v.push(b);
        }
    }
    v.truncate(target);
    v
}

// The payload bytes must depend only on the content, never on the
// worker count -- otherwise two machines with different core budgets
// would produce non-byte-identical artifacts and break the
// reproducibility invariant. NbWorkers schedules; it must not reframe.
#[test]
fn payload_bytes_independent_of_worker_count() {
    let content = spanning_content();
    let staging = tempdir().unwrap();
    populate_staging(staging.path(), &[("/usr/lib/big.bin", &content)]);
    let mut manifest = make_manifest(vec![regular("/usr/lib/big.bin", 0o644, &content)]);

    let mut baseline: Option<Vec<u8>> = None;
    for workers in [1u32, 2, 4, 8] {
        let mut buf = Vec::new();
        write_payload_with(staging.path(), &manifest, &mut buf, PayloadOpts { workers }).unwrap();
        match &baseline {
            None => baseline = Some(buf),
            Some(b) => assert_eq!(b, &buf, "payload bytes differ at workers={workers}"),
        }
    }

    // The default wrapper must emit the same canonical encoding.
    let mut def = Vec::new();
    write_payload(staging.path(), &manifest, &mut def).unwrap();
    let baseline = baseline.unwrap();
    assert_eq!(def, baseline, "write_payload default diverges from worker-count path");

    // And the canonical bytes round-trip through verification.
    finalize_outer(&mut manifest, &baseline);
    open(&baseline[..], &manifest).verify_only().unwrap();
}
