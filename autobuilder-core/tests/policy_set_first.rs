use autobuilder_core::ProbePolicy;

const OTHER: &str = r#"
schema_version = 1
order = ["demo"]
[tuning]
jobs = 2
[probe.demo]
phases = ["build"]
[probe.demo.build]
command = "/usr/bin/make"
"#;

// One test per binary: ACTIVE is process-global.
#[test]
fn set_active_before_any_read_is_accepted_and_wins() {
    let other = ProbePolicy::parse(OTHER).unwrap();
    let fingerprint = other.fingerprint().to_string();
    assert!(ProbePolicy::set_active(other));
    assert_eq!(ProbePolicy::active().fingerprint(), fingerprint);
    assert_eq!(ProbePolicy::active().jobs(), 2);
    assert!(!ProbePolicy::set_active(ProbePolicy::parse(OTHER).unwrap()));
}
