use std::path::PathBuf;

use autobuilder_core::fixtures::build_env as env;
use autobuilder_core::{Probe, ProbePolicy};
use autobuilder_probe_go::probe;
use pkg_build::Phase;

const POLICY: &str = r#"
schema_version = 1
order = ["go"]

[tuning]
jobs = 1

[probe.go]
phases = ["install"]
[[probe.go.env]]
key = "CGO_ENABLED"
value = "1"

[probe.go.install]
command = "/opt/go/bin/go"
args = ["install", "./cmd/..."]
"#;

#[test]
fn plan_renders_from_the_active_policy() {
    assert!(ProbePolicy::set_active(ProbePolicy::parse(POLICY).unwrap()));
    let p = probe().build_plan(&PathBuf::from("/src/foo"), &env());
    assert!(p.env.iter().any(|(k, v)| k == "CGO_ENABLED" && v == "1"));
    assert!(!p.env.iter().any(|(k, _)| k == "GOFLAGS"));
    let cmd = match &p.phases[..] {
        [Phase::Install(c)] => c,
        _ => unreachable!(),
    };
    assert_eq!(cmd.program, PathBuf::from("/opt/go/bin/go"));
    assert_eq!(cmd.args, ["install", "./cmd/..."]);
}
