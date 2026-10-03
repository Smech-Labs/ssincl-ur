//! Known answers: the primitives as linked into this build, and a key file
//! written by this format, which every later build must still open.

use argon2::{Algorithm, Argon2, AssociatedData, ParamsBuilder, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use root_ceremony::keyfile::KeyFile;

/// RFC 9106 section 5.3.
#[test]
fn argon2id_rfc9106() {
    let params = ParamsBuilder::new()
        .m_cost(32)
        .t_cost(3)
        .p_cost(4)
        .data(AssociatedData::new(&[0x04; 12]).unwrap())
        .build()
        .unwrap();
    let ctx = Argon2::new_with_secret(&[0x03; 8], Algorithm::Argon2id, Version::V0x13, params).unwrap();
    let mut out = [0u8; 32];
    ctx.hash_password_into(&[0x01; 32], &[0x02; 16], &mut out).unwrap();
    assert_eq!(
        hex::encode(out),
        "0d640df58d78766c08c037a34a8b53c9d01ef0452d75b65eb52520e96b01e659"
    );
}

/// draft-arciszewski-xchacha-03, appendix A.3.1.
#[test]
fn xchacha20poly1305_draft_vector() {
    let key: Vec<u8> = (0x80..=0x9f).collect();
    let nonce: Vec<u8> = (0x40..=0x57).collect();
    let aad = hex::decode("50515253c0c1c2c3c4c5c6c7").unwrap();
    let plaintext = b"Ladies and Gentlemen of the class of '99: \
        If I could offer you only one tip for the future, sunscreen would be it.";
    let expected = concat!(
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb",
        "731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b452",
        "2f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff9",
        "21f9664c97637da9768812f615c68b13b52e",
        "c0875924c1c7987947deafd8780acf49",
    );
    let cipher = XChaCha20Poly1305::new(key.as_slice().into());
    let ct = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad: &aad })
        .unwrap();
    assert_eq!(hex::encode(&ct), expected);
}

const FIXED: &str = r#"# root-ceremony key file: the TUF root seed under a passphrase.
format = 1
keyid = "a8007901c02a96e7414dcb1e7694c7462913ff6e2526c12f9875dc3f6a508075"
kdf = "argon2id"
m_kib = 64
t = 1
p = 1
salt = "11111111111111111111111111111111"
nonce = "222222222222222222222222222222222222222222222222"
ciphertext = "6dac9c196352227a32fe21b401b31996e5a713630309838c8f2e88327690877c144ba4899f7d0e70dea9dcc05a81a6c8"
"#;

#[test]
fn a_format_1_key_file_still_opens() {
    let key = KeyFile::parse(FIXED).unwrap().open(b"correct horse battery").unwrap();
    assert_eq!(key.as_bytes(), &[0x42; 32]);
}
