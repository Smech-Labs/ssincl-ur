mod common;

use common::{
    fresh_root_single_signer, sample_snapshot, sample_targets, sample_timestamp, signer_from_seed,
};
use pkg_tuf::{Role, RoleName, Root, Signed, Snapshot, Targets, Timestamp, verify_role};

#[test]
fn root_sign_then_self_verify() {
    let signer = signer_from_seed(1);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(root).unwrap();
    pkg_tuf::verify_root_self(&env).unwrap();
}

#[test]
fn root_json_round_trip_preserves_body() {
    let signer = signer_from_seed(2);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(root).unwrap();
    let bytes = env.to_json_bytes().unwrap();
    let parsed: Signed<Root> = Signed::parse(&bytes).unwrap();
    assert_eq!(env.signed, parsed.signed);
    assert_eq!(env.signatures, parsed.signatures);
    pkg_tuf::verify_root_self(&parsed).unwrap();
}

#[test]
fn targets_sign_verify_via_root() {
    let signer = signer_from_seed(3);
    let root = fresh_root_single_signer(&signer);
    let targets = sample_targets();
    let env = signer.sign_role(targets).unwrap();
    let count = verify_role::<Targets>(&root, &env).unwrap();
    assert_eq!(count, 1);
}

#[test]
fn snapshot_sign_verify_via_root() {
    let signer = signer_from_seed(4);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(sample_snapshot()).unwrap();
    let count = verify_role::<Snapshot>(&root, &env).unwrap();
    assert_eq!(count, 1);
}

#[test]
fn timestamp_sign_verify_via_root() {
    let signer = signer_from_seed(5);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(sample_timestamp()).unwrap();
    let count = verify_role::<Timestamp>(&root, &env).unwrap();
    assert_eq!(count, 1);
}

#[test]
fn verify_root_public_api_accepts_self_signed_bytes() {
    let signer = signer_from_seed(6);
    let root = fresh_root_single_signer(&signer);
    let env = signer.sign_role(root).unwrap();
    let bytes = env.to_json_bytes().unwrap();
    let parsed_root = pkg_tuf::verify_root(&bytes, None).unwrap();
    assert_eq!(parsed_root.version, 1);
}

#[test]
fn each_role_carries_correct_type_tag() {
    let signer = signer_from_seed(7);
    let root = fresh_root_single_signer(&signer);
    let r_env = signer.sign_role(root).unwrap();
    assert_eq!(r_env.signed._type, "root");
    assert_eq!(Root::NAME, RoleName::Root);

    let t_env = signer.sign_role(sample_targets()).unwrap();
    assert_eq!(t_env.signed._type, "targets");

    let s_env = signer.sign_role(sample_snapshot()).unwrap();
    assert_eq!(s_env.signed._type, "snapshot");

    let ts_env = signer.sign_role(sample_timestamp()).unwrap();
    assert_eq!(ts_env.signed._type, "timestamp");
}
