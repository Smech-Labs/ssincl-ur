//! `parse_llvm_cov_report` scores a CI-produced llvm-cov export. Whatever it
//! accepts must yield a derived percent in 0..=100 or N/A for an empty metric.

#[test]
fn parse_report() {
    bolero::check!().for_each(|input: &[u8]| {
        let Ok(text) = std::str::from_utf8(input) else {
            return;
        };
        if let Ok(r) = test_coverage_gate::parse_llvm_cov_report(text) {
            for m in [r.regions, r.lines, r.functions, r.branches] {
                assert!(m.covered <= m.count);
                match m.percent() {
                    Some(p) => assert!(m.count > 0 && (0.0..=100.0).contains(&p)),
                    None => assert_eq!(m.count, 0),
                }
            }
        }
    });
}
