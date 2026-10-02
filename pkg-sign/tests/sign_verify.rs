mod common;

use common::{count, variant};
use pkg_sign::{
    Error, PrivateKey, Signature, decode_pubkey, encode_pubkey, generate, sign, verify,
};

#[test]
fn round_trip_all_variants() {
    let (pk, sk) = generate();
    assert!(count() >= 10, "spec requires >=10 fixtures");
    for i in 0..count() {
        let mut m = variant(i);
        m.signature.public_key = encode_pubkey(&pk);
        let sig = sign(&sk, &m);
        m.signature.value = sig.to_hex();
        verify(&pk, &m, &sig).unwrap_or_else(|e| panic!("variant {i} failed: {e:?}"));
    }
}

#[test]
fn pubkey_encode_round_trip() {
    let (pk, _sk) = generate();
    let s = encode_pubkey(&pk);
    let pk2 = decode_pubkey(&s).unwrap();
    assert_eq!(pk, pk2);
}

#[test]
fn signature_hex_round_trip() {
    let (_pk, sk) = generate();
    let m = variant(0);
    let sig = sign(&sk, &m);
    let s = sig.to_hex();
    let sig2 = Signature::from_hex(&s).unwrap();
    assert_eq!(sig, sig2);
}

#[test]
fn private_key_to_from_bytes_round_trip() {
    let (pk, sk) = generate();
    // to_bytes returns Zeroizing<[u8; 32]>; dereferencing copies the
    // inner array. The Zeroizing wrapper drops at end of expression
    // and zeroes its own copy; from_bytes immediately re-wraps the
    // copy in a fresh Zeroizing inside the new PrivateKey.
    let bytes = *sk.to_bytes();
    let sk2 = PrivateKey::from_bytes(bytes);
    assert_eq!(sk2.public_key(), pk);
}

#[test]
fn private_key_to_bytes_returns_zeroizing_wrapper() {
    // Regression: to_bytes used to return raw [u8; 32], silently
    // stripping the Zeroize protection at every caller. Anchor the
    // protected return type by name so downgrading it back to a
    // raw array trips this test at compile time.
    let (_pk, sk) = generate();
    let bytes: zeroize::Zeroizing<[u8; 32]> = sk.to_bytes();
    assert_eq!(bytes.len(), 32);
}

#[test]
fn generate_returns_consistent_keypair_without_unprotected_seed_copy() {
    // Regression: pre-fix, generate() built the seed in an
    // unprotected `let mut secret = [0u8; 32]` local and passed it
    // by value to PrivateKey::from_bytes. The Zeroize wrapper inside
    // PrivateKey ran on drop, but the stack copy that became the
    // function argument was dropped without zeroing. The fix wraps
    // the seed in Zeroizing from the start AND moves the wrapper
    // intact into PrivateKey -- never deref'd through a [u8; 32]
    // temporary -- so the protection survives the whole generate
    // call. We cannot inspect stack contents from safe Rust to
    // verify zeroization directly, but we can pin the functional
    // contract: generate() returns a (pub, priv) pair where
    // sk.public_key() agrees with pk. A refactor that breaks the
    // seed handling (e.g. inadvertently builds an entirely fresh
    // seed for the PrivateKey return) trips this assertion.
    let (pk, sk) = generate();
    assert_eq!(sk.public_key(), pk);
    // Also ensure the secret bytes flow through: a sig produced with
    // sk verifies under pk.
    let msg = b"generate must be self-consistent";
    let sig = pkg_sign::sign_bytes(&sk, msg);
    pkg_sign::verify_bytes(&pk, msg, &sig).unwrap();
}

#[test]
fn private_key_as_bytes_borrows_without_consuming() {
    // as_bytes mirrors PublicKey::as_bytes / Signature::as_bytes:
    // a reference accessor that leaves the key owned and protected.
    let (pk, sk) = generate();
    let _peek: &[u8; 32] = sk.as_bytes();
    // Still usable.
    assert_eq!(sk.public_key(), pk);
}

#[test]
fn private_key_as_bytes_returns_the_seed_not_a_fabricated_array() {
    // as_bytes must expose the actual seed; a stub that returns a fresh
    // [0; 32] / [1; 32] would still type-check and leave the key usable,
    // so pin the exact bytes against a known seed.
    let seed = [0x3Cu8; 32];
    let sk = PrivateKey::from_bytes(seed);
    assert_eq!(*sk.as_bytes(), seed);

    // And a distinct seed yields distinct bytes -- rules out a constant.
    let other = PrivateKey::from_bytes([0xA5u8; 32]);
    assert_ne!(*other.as_bytes(), *sk.as_bytes());
}

#[test]
fn private_key_from_seed_hex_signs_and_verifies() {
    let seed_hex = "0123456789abcdef".repeat(4);
    let sk = PrivateKey::from_seed_hex(&seed_hex).unwrap();
    let pk = sk.public_key();
    let mut m = variant(0);
    m.signature.public_key = encode_pubkey(&pk);
    let sig = sign(&sk, &m);
    m.signature.value = sig.to_hex();
    verify(&pk, &m, &sig).unwrap();
}

#[test]
fn private_key_from_seed_hex_deterministic() {
    let seed_hex = "ab".repeat(32);
    let sk1 = PrivateKey::from_seed_hex(&seed_hex).unwrap();
    let sk2 = PrivateKey::from_seed_hex(&seed_hex).unwrap();
    assert_eq!(sk1.public_key(), sk2.public_key());
    // Agrees with the byte-level constructor over the same seed.
    let sk3 = PrivateKey::from_bytes([0xAB; 32]);
    assert_eq!(sk1.public_key(), sk3.public_key());
}

#[test]
fn private_key_from_seed_slice_matches_from_bytes() {
    let seed: Vec<u8> = (0u8..32).collect();
    let sk = PrivateKey::from_seed_slice(&seed).unwrap();
    assert_eq!(sk.as_bytes().as_slice(), seed.as_slice());
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&seed);
    assert_eq!(sk.public_key(), PrivateKey::from_bytes(arr).public_key());
}

#[test]
fn neg_seed_slice_wrong_length() {
    for len in [0usize, 31, 33, 64] {
        assert!(
            matches!(PrivateKey::from_seed_slice(&vec![0xAB; len]), Err(Error::InvalidSeedLength)),
            "len {len}"
        );
    }
}

#[test]
fn neg_seed_hex_invalid_chars() {
    let err = PrivateKey::from_seed_hex(&"zz".repeat(32)).unwrap_err();
    assert!(matches!(err, Error::InvalidSeedEncoding));
    // Error never echoes input.
    let msg = format!("{err} {err:?}");
    assert!(!msg.contains("zz"), "input leaked: {msg}");
}

#[test]
fn neg_seed_hex_31_bytes() {
    assert!(matches!(
        PrivateKey::from_seed_hex(&"ab".repeat(31)),
        Err(Error::InvalidSeedLength)
    ));
}

#[test]
fn neg_seed_hex_33_bytes() {
    assert!(matches!(
        PrivateKey::from_seed_hex(&"ab".repeat(33)),
        Err(Error::InvalidSeedLength)
    ));
}

#[test]
fn neg_seed_hex_odd_length() {
    // 63 hex chars: hex::decode rejects before any length check.
    let s = "a".repeat(63);
    assert!(matches!(
        PrivateKey::from_seed_hex(&s),
        Err(Error::InvalidSeedEncoding)
    ));
}

#[test]
fn deterministic_signature_for_same_key_and_message() {
    let sk = PrivateKey::from_bytes([7u8; 32]);
    let m = variant(0);
    let s1 = sign(&sk, &m);
    let s2 = sign(&sk, &m);
    assert_eq!(s1, s2, "ed25519 must be deterministic over identical inputs");
}

#[test]
fn rfc8032_seeds_derive_and_sign_byte_exact() {
    // Seeds are RFC 8032 section 7.1; expected signatures come from the corpus.
    let valid = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../test-corpus/signatures/valid");
    let vectors = [
        (
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            "01-rfc8032-test1",
        ),
        (
            "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            "02-rfc8032-test2",
        ),
    ];
    for (seed, pubkey, stem) in vectors {
        let sk = PrivateKey::from_seed_hex(seed).unwrap();
        assert_eq!(encode_pubkey(&sk.public_key()), pubkey, "{stem}");
        let msg = std::fs::read(valid.join(format!("{stem}.msg"))).unwrap();
        let want = std::fs::read(valid.join(format!("{stem}.sig"))).unwrap();
        assert_eq!(pkg_sign::sign_bytes(&sk, &msg).as_bytes()[..], want[..], "{stem}");
    }
}

// ---- negative cases: signature corruption ----

#[test]
fn neg_bitflip_sig_byte_0() {
    let (pk, sk) = generate();
    let m = variant(0);
    let sig = sign(&sk, &m);
    let mut bytes = *sig.as_bytes();
    bytes[0] ^= 0x01;
    let bad = Signature::from_bytes(bytes);
    assert!(matches!(verify(&pk, &m, &bad), Err(Error::VerificationFailed)));
}

#[test]
fn neg_bitflip_sig_byte_31() {
    let (pk, sk) = generate();
    let m = variant(0);
    let sig = sign(&sk, &m);
    let mut bytes = *sig.as_bytes();
    bytes[31] ^= 0x80;
    let bad = Signature::from_bytes(bytes);
    assert!(matches!(verify(&pk, &m, &bad), Err(Error::VerificationFailed)));
}

#[test]
fn neg_bitflip_sig_byte_63() {
    let (pk, sk) = generate();
    let m = variant(0);
    let sig = sign(&sk, &m);
    let mut bytes = *sig.as_bytes();
    bytes[63] ^= 0x10;
    let bad = Signature::from_bytes(bytes);
    assert!(matches!(verify(&pk, &m, &bad), Err(Error::VerificationFailed)));
}

#[test]
fn neg_zero_signature() {
    let (pk, _sk) = generate();
    let m = variant(0);
    let bad = Signature::from_bytes([0u8; 64]);
    assert!(matches!(verify(&pk, &m, &bad), Err(Error::VerificationFailed)));
}

#[test]
fn neg_all_ones_signature() {
    let (pk, _sk) = generate();
    let m = variant(0);
    let bad = Signature::from_bytes([0xFFu8; 64]);
    assert!(matches!(verify(&pk, &m, &bad), Err(Error::VerificationFailed)));
}

#[test]
fn neg_truncated_signature_hex() {
    let (_pk, sk) = generate();
    let m = variant(0);
    let sig = sign(&sk, &m);
    let s = sig.to_hex();
    let truncated = &s[..s.len() - 2];
    assert!(matches!(
        Signature::from_hex(truncated),
        Err(Error::InvalidSignatureLength)
    ));
}

#[test]
fn neg_invalid_signature_hex_chars() {
    assert!(matches!(
        Signature::from_hex("zz"),
        Err(Error::InvalidSignatureEncoding)
    ));
}

// ---- negative cases: wrong key ----

#[test]
fn neg_wrong_pubkey() {
    let (_pk_a, sk_a) = generate();
    let (pk_b, _sk_b) = generate();
    let m = variant(0);
    let sig = sign(&sk_a, &m);
    assert!(matches!(verify(&pk_b, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_invalid_pubkey_encoding() {
    assert!(matches!(
        decode_pubkey("not-hex-!!"),
        Err(Error::InvalidPublicKeyEncoding)
    ));
}

#[test]
fn neg_pubkey_wrong_length() {
    assert!(matches!(
        decode_pubkey("aabb"),
        Err(Error::InvalidPublicKeyLength)
    ));
}

#[test]
fn neg_pubkey_not_on_curve() {
    // y = 2 has no x on the curve, so it fails to decompress.
    let mut b = [0u8; 32];
    b[0] = 2;
    assert!(matches!(
        pkg_sign::PublicKey::from_bytes(b),
        Err(Error::InvalidPublicKey)
    ));
    assert!(matches!(
        decode_pubkey(&format!("02{}", "00".repeat(31))),
        Err(Error::InvalidPublicKey)
    ));
}

// ---- negative cases: manifest tampering ----

fn signed(m: &mut pkg_format::Manifest) -> (pkg_sign::PublicKey, Signature) {
    let (pk, sk) = generate();
    m.signature.public_key = encode_pubkey(&pk);
    let sig = sign(&sk, m);
    m.signature.value = sig.to_hex();
    (pk, sig)
}

#[test]
fn neg_tamper_package_name() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.package.name = "evil".into();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_package_version() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.package.version = "0.0.0".into();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_package_release() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.package.release = 999;
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_package_arch() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.package.arch = "i686".into();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_package_subpkg() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.package.subpkg = "evil".into();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_payload_sha256() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.payload.sha256 = "1".repeat(64);
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_payload_size() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.payload.size = m.payload.size.wrapping_add(1);
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_payload_algorithm() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.payload.algorithm = "tar.gz".into();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_add_file() {
    let mut m = variant(7);
    let (pk, sig) = signed(&mut m);
    m.files.push(pkg_format::FileEntry::Regular(pkg_format::RegularFile {
        path: "/usr/bin/backdoor".into(),
        mode: 0o755,
        sha256: "0".repeat(64),
        size: 0,
        uid: 0,
        gid: 0,
        build_id: None,
    }));
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_remove_file() {
    let mut m = variant(7);
    let (pk, sig) = signed(&mut m);
    m.files.pop();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_file_path() {
    let mut m = variant(7);
    let (pk, sig) = signed(&mut m);
    if let pkg_format::FileEntry::Regular(r) = &mut m.files[0] {
        r.path = "/usr/lib64/EVIL".into();
    }
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_file_mode() {
    let mut m = variant(7);
    let (pk, sig) = signed(&mut m);
    if let pkg_format::FileEntry::Regular(r) = &mut m.files[0] {
        r.mode = 0o4755;
    }
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_file_sha256() {
    let mut m = variant(7);
    let (pk, sig) = signed(&mut m);
    if let pkg_format::FileEntry::Regular(r) = &mut m.files[0] {
        r.sha256 = "f".repeat(64);
    }
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_symlink_target() {
    let mut m = variant(7);
    let (pk, sig) = signed(&mut m);
    if let pkg_format::FileEntry::Symlink(s) = &mut m.files[1] {
        s.target = "evil-target".into();
    }
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_deps_requires() {
    let mut m = variant(3);
    let (pk, sig) = signed(&mut m);
    m.deps.requires.insert(pkg_format::Capability::package("glibc/bin"), ">=99".into());
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_deps_provides_added() {
    let mut m = variant(3);
    let (pk, sig) = signed(&mut m);
    m.deps
        .provides
        .insert(pkg_format::Capability::soname("evil.so.1"), pkg_format::ProvideAttrs::default());
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_multi_installable() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.multi_installable.enabled = !m.multi_installable.enabled;
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_drops_added() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.drops
        .sysusers
        .insert("evil.conf".into(), "u evil - -".into());
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_license_spdx() {
    let mut m = variant(6);
    let (pk, sig) = signed(&mut m);
    m.license.spdx = "WTFPL".into();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_tamper_signature_algorithm_field() {
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.signature.algorithm = "rsa".into();
    assert!(matches!(
        verify(&pk, &m, &sig),
        Err(Error::UnsupportedAlgorithm)
    ));
}

#[test]
fn neg_tamper_signature_pubkey_field() {
    // Changing the embedded pubkey field changes signed bytes -> verify fails.
    let mut m = variant(0);
    let (pk, sig) = signed(&mut m);
    m.signature.public_key = "00".repeat(32);
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_signed_by_one_key_naming_another() {
    let (pk_a, sk_a) = generate();
    let (pk_b, _sk_b) = generate();
    let mut m = variant(0);
    m.signature.public_key = encode_pubkey(&pk_b);
    let sig = sign(&sk_a, &m);
    m.signature.value = sig.to_hex();
    assert!(matches!(verify(&pk_a, &m, &sig), Err(Error::SignerKeyMismatch)));
    assert!(matches!(verify(&pk_b, &m, &sig), Err(Error::VerificationFailed)));
}

#[test]
fn neg_signed_with_undecodable_signer_field() {
    let (pk, sk) = generate();
    let mut m = variant(0);
    m.signature.public_key = "not-hex".into();
    let sig = sign(&sk, &m);
    m.signature.value = sig.to_hex();
    assert!(matches!(verify(&pk, &m, &sig), Err(Error::SignerKeyMismatch)));
}

#[test]
fn uppercase_signer_field_still_binds() {
    let (pk, sk) = generate();
    let mut m = variant(0);
    m.signature.public_key = encode_pubkey(&pk).to_uppercase();
    let sig = sign(&sk, &m);
    m.signature.value = sig.to_hex();
    verify(&pk, &m, &sig).unwrap();
}

// ---- no-leak assertions ----

#[test]
fn private_key_debug_redacted() {
    let sk = PrivateKey::from_bytes([0xAB; 32]);
    let s = format!("{sk:?}");
    assert!(s.contains("redacted"), "got: {s}");
    assert!(!s.contains("ab"), "raw bytes leaked: {s}");
    assert!(!s.contains("AB"), "raw bytes leaked: {s}");
    assert!(!s.contains("171"), "decimal byte leaked: {s}");
}

#[test]
fn errors_never_contain_private_key_bytes() {
    let sk = PrivateKey::from_bytes([0xCD; 32]);
    let pk = sk.public_key();
    let m = variant(0);
    let bad = Signature::from_bytes([0u8; 64]);
    let err = verify(&pk, &m, &bad).unwrap_err();
    let msg = format!("{err}");
    let dbg = format!("{err:?}");
    for needle in ["cd", "CD", "205"] {
        assert!(!msg.contains(needle), "leak in Display: {msg}");
        assert!(!dbg.contains(needle), "leak in Debug: {dbg}");
    }
}

#[test]
fn pubkey_debug_safe_to_display() {
    let (pk, _sk) = generate();
    let s = format!("{pk:?}");
    assert!(s.contains("PublicKey"));
}

#[test]
fn pubkey_as_bytes_matches_encode() {
    let (pk, _sk) = generate();
    let bytes: [u8; 32] = *pk.as_bytes();
    assert_eq!(hex::encode(bytes), encode_pubkey(&pk));
}

#[test]
fn signature_as_bytes_round_trip() {
    let known: [u8; 64] = core::array::from_fn(|i| i as u8 ^ 0x5A);
    let sig = Signature::from_bytes(known);
    assert_eq!(*sig.as_bytes(), known);
    let again = Signature::from_bytes(*sig.as_bytes());
    assert_eq!(sig, again);
}

#[test]
fn signature_debug_renders_hex() {
    let (_pk, sk) = generate();
    let m = variant(0);
    let sig = sign(&sk, &m);
    let s = format!("{sig:?}");
    assert!(s.contains("Signature"));
    assert!(s.contains(&sig.to_hex()));
}

#[test]
fn a_small_order_key_does_not_verify_a_forged_signature() {
    // Identity key, R = identity, s = 0: a cofactorless verify accepts
    // this over any message with no private key involved.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    let pk = pkg_sign::PublicKey::from_bytes(identity).unwrap();
    let mut forged = [0u8; 64];
    forged[0] = 1;
    let sig = pkg_sign::Signature::from_bytes(forged);
    assert!(pkg_sign::verify_bytes(&pk, b"any message at all", &sig).is_err());
}

#[test]
fn neg_non_canonical_s_is_refused() {
    // S + L is the same signature to a lax verifier, a second valid encoding.
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x10,
    ];
    let sk = PrivateKey::from_bytes([7u8; 32]);
    let pk = sk.public_key();
    let sig = pkg_sign::sign_bytes(&sk, b"msg");
    pkg_sign::verify_bytes(&pk, b"msg", &sig).unwrap();
    let mut bytes = *sig.as_bytes();
    let mut carry = 0u16;
    for (b, l) in bytes[32..].iter_mut().zip(L) {
        let sum = *b as u16 + l as u16 + carry;
        *b = sum as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    assert!(matches!(
        pkg_sign::verify_bytes(&pk, b"msg", &Signature::from_bytes(bytes)),
        Err(Error::VerificationFailed)
    ));
}

#[test]
fn an_order_two_key_does_not_verify_a_forged_signature() {
    let mut point = [0xffu8; 32];
    point[0] = 0xec;
    point[31] = 0x7f;
    let pk = pkg_sign::PublicKey::from_bytes(point).unwrap();
    let mut forged = [0u8; 64];
    forged[..32].copy_from_slice(&point);
    let sig = Signature::from_bytes(forged);
    for msg in [&b"msg"[..], b"", b"another message"] {
        assert!(matches!(
            pkg_sign::verify_bytes(&pk, msg, &sig),
            Err(Error::VerificationFailed)
        ));
    }
}
