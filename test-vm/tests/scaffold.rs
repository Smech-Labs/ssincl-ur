use std::path::PathBuf;

use test_vm::{Error, ExecResult, boot};

#[test]
fn boot_rejects_missing_base_image() {
    let result = boot(&PathBuf::from("/definitely/does/not/exist.qcow2"));
    assert!(matches!(result, Err(Error::BaseImageMissing(_))));
}

#[test]
fn exec_result_shape_is_byte_oriented() {
    let r = ExecResult {
        exit_code: 0,
        stdout: b"ok\n".to_vec(),
        stderr: Vec::new(),
    };
    assert_eq!(r.exit_code, 0);
    assert_eq!(r.stdout, b"ok\n");
    assert!(r.stderr.is_empty());
}
