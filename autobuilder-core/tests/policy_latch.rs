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
fn set_active_after_active_is_refused_and_the_default_stays() {
    let first = ProbePolicy::active().fingerprint().to_string();
    assert_eq!(first, ProbePolicy::builtin().fingerprint());
    assert!(!ProbePolicy::set_active(ProbePolicy::parse(OTHER).unwrap()));
    assert_eq!(ProbePolicy::active().fingerprint(), first);
    assert_eq!(ProbePolicy::active().jobs(), ProbePolicy::builtin().jobs());
}
