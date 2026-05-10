use std::path::PathBuf;

use test_vm::{Error, ExecResult, Vm, boot};

#[test]
fn boot_is_not_yet_implemented() {
    let err = boot(&PathBuf::from("/nonexistent.qcow2")).unwrap_err();
    assert!(matches!(err, Error::NotImplemented("boot")));
}

#[test]
fn vm_methods_are_not_yet_implemented() {
    let mut vm = Vm {
        base_image: PathBuf::from("/nonexistent.qcow2"),
        snapshot_name: String::new(),
    };

    assert!(matches!(
        vm.snapshot("s1"),
        Err(Error::NotImplemented("snapshot"))
    ));
    assert!(matches!(
        vm.restore("s1"),
        Err(Error::NotImplemented("restore"))
    ));
    assert!(matches!(vm.exec("true"), Err(Error::NotImplemented("exec"))));
    assert!(matches!(
        vm.copy_to(&PathBuf::from("/a"), &PathBuf::from("/b")),
        Err(Error::NotImplemented("copy_to"))
    ));
    assert!(matches!(
        vm.copy_from(&PathBuf::from("/a"), &PathBuf::from("/b")),
        Err(Error::NotImplemented("copy_from"))
    ));
    assert!(matches!(
        vm.shutdown(),
        Err(Error::NotImplemented("shutdown"))
    ));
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
