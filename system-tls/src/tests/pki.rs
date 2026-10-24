//! Test certificates minted per run, so no key material is committed: two
//! P-256 roots and a leaf for localhost/127.0.0.1 issued by the first.

use ring::rand::SystemRandom;
use ring::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

const ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];
const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 0x13];
const KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const SUBJECT_ALT_NAME: &[u8] = &[0x55, 0x1d, 0x11];
const EXT_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x25];
const SERVER_AUTH: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01];

pub struct Pki {
    pub ca_pem: Vec<u8>,
    pub other_ca_pem: Vec<u8>,
    pub leaf_der: Vec<u8>,
    pub leaf_key_pkcs8: Vec<u8>,
    pub leaf_key_pem: Vec<u8>,
}

fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    let len = body.len();
    if len < 0x80 {
        out.push(len as u8);
    } else {
        let bytes: Vec<u8> = len
            .to_be_bytes()
            .into_iter()
            .skip_while(|b| *b == 0)
            .collect();
        out.push(0x80 | bytes.len() as u8);
        out.extend(bytes);
    }
    out.extend_from_slice(body);
    out
}

fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
    tlv(0x30, &parts.concat())
}

fn oid(id: &[u8]) -> Vec<u8> {
    tlv(0x06, id)
}

fn bits(body: &[u8]) -> Vec<u8> {
    tlv(0x03, &[&[0x00], body].concat())
}

fn name(cn: &str) -> Vec<u8> {
    seq(&[tlv(
        0x31,
        &seq(&[oid(COMMON_NAME), tlv(0x0c, cn.as_bytes())]),
    )])
}

fn extension(id: &[u8], value: Vec<u8>) -> Vec<u8> {
    seq(&[oid(id), tlv(0x01, &[0xff]), tlv(0x04, &value)])
}

struct Key {
    pkcs8: Vec<u8>,
    pair: EcdsaKeyPair,
}

fn key(rng: &SystemRandom) -> Key {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, rng)
        .unwrap()
        .as_ref()
        .to_vec();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8, rng).unwrap();
    Key { pkcs8, pair }
}

fn certificate(
    rng: &SystemRandom,
    serial: u8,
    subject: &str,
    key: &Key,
    issuer: (&str, &Key),
    extensions: Vec<Vec<u8>>,
) -> Vec<u8> {
    let tbs = seq(&[
        tlv(0xa0, &tlv(0x02, &[2])),
        tlv(0x02, &[serial]),
        seq(&[oid(ECDSA_SHA256)]),
        name(issuer.0),
        seq(&[tlv(0x18, b"20200101000000Z"), tlv(0x18, b"21000101000000Z")]),
        name(subject),
        seq(&[
            seq(&[oid(EC_PUBLIC_KEY), oid(P256)]),
            bits(key.pair.public_key().as_ref()),
        ]),
        tlv(0xa3, &seq(&extensions)),
    ]);
    let signature = issuer.1.pair.sign(rng, &tbs).unwrap();
    seq(&[tbs, seq(&[oid(ECDSA_SHA256)]), bits(signature.as_ref())])
}

fn ca(rng: &SystemRandom, serial: u8, cn: &str) -> (Vec<u8>, Key) {
    let k = key(rng);
    let der = certificate(
        rng,
        serial,
        cn,
        &k,
        (cn, &k),
        vec![
            extension(BASIC_CONSTRAINTS, seq(&[tlv(0x01, &[0xff])])),
            // keyCertSign and cRLSign.
            extension(KEY_USAGE, tlv(0x03, &[0x01, 0x06])),
        ],
    );
    (der, k)
}

pub fn pem(label: &str, der: &[u8]) -> Vec<u8> {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = Vec::new();
    for chunk in der.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |n, (i, b)| n | (*b as u32) << (16 - 8 * i));
        for i in 0..4 {
            b64.push(if i <= chunk.len() {
                ALPHABET[(n >> (18 - 6 * i)) as usize & 0x3f]
            } else {
                b'='
            });
        }
    }
    let mut out = format!("-----BEGIN {label}-----\n").into_bytes();
    for line in b64.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend(format!("-----END {label}-----\n").into_bytes());
    out
}

pub fn mint() -> Pki {
    let rng = SystemRandom::new();
    let (ca_der, ca_key) = ca(&rng, 1, "system-tls test ca");
    let (other_der, _) = ca(&rng, 2, "system-tls test other-ca");
    let leaf_key = key(&rng);
    let leaf_der = certificate(
        &rng,
        3,
        "localhost",
        &leaf_key,
        ("system-tls test ca", &ca_key),
        vec![
            extension(BASIC_CONSTRAINTS, seq(&[])),
            // digitalSignature.
            extension(KEY_USAGE, tlv(0x03, &[0x07, 0x80])),
            extension(
                SUBJECT_ALT_NAME,
                seq(&[tlv(0x82, b"localhost"), tlv(0x87, &[127, 0, 0, 1])]),
            ),
            extension(EXT_KEY_USAGE, seq(&[oid(SERVER_AUTH)])),
        ],
    );
    Pki {
        ca_pem: pem("CERTIFICATE", &ca_der),
        other_ca_pem: pem("CERTIFICATE", &other_der),
        leaf_key_pem: pem("PRIVATE KEY", &leaf_key.pkcs8),
        leaf_der,
        leaf_key_pkcs8: leaf_key.pkcs8,
    }
}

#[test]
fn pem_matches_rfc_4648_vectors() {
    let body = |der: &[u8]| {
        let pem = String::from_utf8(pem("X", der)).unwrap();
        pem.lines().nth(1).unwrap_or("").to_string()
    };
    assert_eq!(body(b"f"), "Zg==");
    assert_eq!(body(b"fo"), "Zm8=");
    assert_eq!(body(b"foo"), "Zm9v");
    assert_eq!(body(b"foobar"), "Zm9vYmFy");
}

#[test]
fn long_lengths_use_the_long_form() {
    assert_eq!(tlv(0x04, &[0; 0x7f])[..2], [0x04, 0x7f]);
    assert_eq!(tlv(0x04, &[0; 0x80])[..3], [0x04, 0x81, 0x80]);
    assert_eq!(tlv(0x04, &[0; 0x100])[..4], [0x04, 0x82, 0x01, 0x00]);
}
