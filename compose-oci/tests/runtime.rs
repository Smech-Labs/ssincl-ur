//! The runtime gate: does a composed image actually run?
//!
//! Gated on two env vars and skips cleanly without them, the same
//! fixture-less-CI philosophy compose-slice uses for `mkfs.erofs`:
//!
//!   COMPOSE_OCI_IMAGE  an image-layout directory `finalize` produced
//!   COMPOSE_OCI_CRUN   path to a crun binary (default: `crun` on PATH)
//!
//! Both are needed because neither can be built here: the image wants a
//! real repo chain, and crun is a package this distribution only recently
//! grew. What this proves that no structural check can is that the layer
//! extracts to a working userspace and the generated config.json is one
//! an OCI runtime accepts.

use std::path::PathBuf;
use std::process::Command;

use compose_oci::bundle::{BundleSpec, unpack};

fn gate() -> Option<(PathBuf, String)> {
    let image = std::env::var_os("COMPOSE_OCI_IMAGE")?;
    let crun = std::env::var("COMPOSE_OCI_CRUN").unwrap_or_else(|_| "crun".to_string());
    Some((PathBuf::from(image), crun))
}

/// Run `args` inside the image and return (status code, stdout, stderr).
fn run_in_image(name: &str, args: &[&str]) -> Option<(i32, String, String)> {
    let (image, crun) = gate()?;
    let digest = compose_oci::read_layer_digest(&image).expect("read layer digest");

    let tmp = tempfile::tempdir().unwrap();
    let bundle_dir = tmp.path().join("bundle");
    let spec = BundleSpec {
        args: args.iter().map(|a| (*a).to_string()).collect(),
        // No pty is attached under `cargo test`, and a runtime asked for a
        // terminal with nowhere to put it fails before it ever execs.
        terminal: false,
        ..BundleSpec::default()
    };
    unpack(&image, &digest, &bundle_dir, &spec).expect("unpack bundle");

    let out = Command::new(&crun)
        // Rootless with no cgroup delegation: the test cares whether the
        // process runs, not how it is accounted.
        .arg("--cgroup-manager=disabled")
        .arg("run")
        .arg("--bundle")
        .arg(&bundle_dir)
        .arg(name)
        .output()
        .expect("spawn crun");
    Some((
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    ))
}

#[test]
fn a_shell_runs_inside_the_composed_image() {
    let Some((code, stdout, stderr)) = run_in_image(
        "compose-oci-shell",
        &["/bin/bash", "-c", "echo it-lives; echo $0"],
    ) else {
        eprintln!("skip: set COMPOSE_OCI_IMAGE (and COMPOSE_OCI_CRUN) to run the runtime gate");
        return;
    };
    eprintln!("[container] {}", stdout.trim());
    assert_eq!(code, 0, "crun run failed: {stderr}");
    assert!(stdout.contains("it-lives"), "stdout was {stdout:?}");
}

#[test]
fn pkg_runs_inside_the_composed_image() {
    let Some((code, stdout, stderr)) =
        run_in_image("compose-oci-pkg", &["/usr/bin/pkg", "--version"])
    else {
        eprintln!("skip: set COMPOSE_OCI_IMAGE (and COMPOSE_OCI_CRUN) to run the runtime gate");
        return;
    };
    eprintln!("[container] {}", stdout.trim());
    assert_eq!(code, 0, "pkg --version failed: {stderr}");
    assert!(stdout.contains("pkg "), "stdout was {stdout:?}");
}
