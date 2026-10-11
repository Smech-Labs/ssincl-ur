//! The root seed on a USB stick: Argon2id over a passphrase, then
//! XChaCha20-Poly1305. See docs/components/root-ceremony.md, "Formats".

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use pkg_sign::PrivateKey;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::Error;

pub const FILE_NAME: &str = "root-key.enc";
const FORMAT: u32 = 1;
const KDF: &str = "argon2id";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const SEED_LEN: usize = 32;
const TAG_LEN: usize = 16;

/// Upper bounds on what a file may ask for, so a damaged or hostile file
/// cannot make the offline machine try to allocate terabytes.
const MAX_M_KIB: u32 = 4 << 20;
const MAX_T: u32 = 64;
const MAX_P: u32 = 16;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

/// 1 GiB, 3 passes, 4 lanes: a few seconds once a year on an old laptop.
pub const DEFAULT_KDF: KdfParams = KdfParams {
    m_kib: 1 << 20,
    t: 3,
    p: 4,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyFile {
    pub format: u32,
    pub keyid: String,
    pub kdf: String,
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
    pub salt: String,
    pub nonce: String,
    pub ciphertext: String,
}

pub fn keyid_of(key: &PrivateKey) -> Result<String, Error> {
    let public = pkg_sign::encode_pubkey(&key.public_key());
    Ok(pkg_tuf::keyid_for(&pkg_tuf::Key::ed25519(public))?)
}

pub fn seal(key: &PrivateKey, passphrase: &[u8], kdf: KdfParams) -> Result<KeyFile, Error> {
    let mut salt = [0u8; SALT_LEN];
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);
    seal_with(key, passphrase, kdf, salt, nonce)
}

pub(crate) fn seal_with(
    key: &PrivateKey,
    passphrase: &[u8],
    kdf: KdfParams,
    salt: [u8; SALT_LEN],
    nonce: [u8; NONCE_LEN],
) -> Result<KeyFile, Error> {
    let mut file = KeyFile {
        format: FORMAT,
        keyid: keyid_of(key)?,
        kdf: KDF.to_string(),
        m_kib: kdf.m_kib,
        t: kdf.t,
        p: kdf.p,
        salt: hex::encode(salt),
        nonce: hex::encode(nonce),
        ciphertext: String::new(),
    };
    let wrapping = derive(passphrase, &salt, kdf)?;
    let cipher = XChaCha20Poly1305::new(wrapping.as_slice().into());
    let aad = file.aad();
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: key.as_bytes(),
                aad: aad.as_bytes(),
            },
        )
        .map_err(|_| Error::KeyFile("encryption failed".into()))?;
    file.ciphertext = hex::encode(ct);
    Ok(file)
}

impl KeyFile {
    pub fn parse(text: &str) -> Result<KeyFile, Error> {
        let file: KeyFile = toml::from_str(text).map_err(|e| Error::KeyFile(e.to_string()))?;
        file.check_shape()?;
        Ok(file)
    }

    pub fn to_text(&self) -> String {
        let body = toml::to_string(self).expect("a flat struct of strings and integers serializes");
        format!("# root-ceremony key file: the TUF root seed under a passphrase.\n{body}")
    }

    pub fn open(&self, passphrase: &[u8]) -> Result<PrivateKey, Error> {
        self.check_shape()?;
        let salt = hex::decode(&self.salt).expect("checked by check_shape");
        let nonce = hex::decode(&self.nonce).expect("checked by check_shape");
        let ct = hex::decode(&self.ciphertext).expect("checked by check_shape");
        let wrapping = derive(passphrase, &salt, self.params())?;
        let cipher = XChaCha20Poly1305::new(wrapping.as_slice().into());
        let aad = self.aad();
        let seed = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(&nonce),
                    Payload {
                        msg: &ct,
                        aad: aad.as_bytes(),
                    },
                )
                .map_err(|_| Error::Decrypt)?,
        );
        let key = PrivateKey::from_seed_slice(&seed)?;
        let keyid = keyid_of(&key)?;
        if keyid != self.keyid {
            return Err(Error::KeyFile(format!(
                "decrypted seed is key {keyid}, but the file says {}",
                self.keyid
            )));
        }
        Ok(key)
    }

    pub fn params(&self) -> KdfParams {
        KdfParams {
            m_kib: self.m_kib,
            t: self.t,
            p: self.p,
        }
    }

    /// Every header field, so an edited keyid or cost fails decryption.
    fn aad(&self) -> String {
        format!(
            "root-ceremony key file\nformat={}\nkeyid={}\nkdf={}\nm_kib={}\nt={}\np={}\nsalt={}\nnonce={}\n",
            self.format, self.keyid, self.kdf, self.m_kib, self.t, self.p, self.salt, self.nonce
        )
    }

    fn check_shape(&self) -> Result<(), Error> {
        if self.format != FORMAT {
            return Err(Error::KeyFile(format!("unknown format {}", self.format)));
        }
        if self.kdf != KDF {
            return Err(Error::KeyFile(format!("unknown kdf {:?}", self.kdf)));
        }
        if self.m_kib > MAX_M_KIB || self.t > MAX_T || self.p > MAX_P {
            return Err(Error::KeyFile(format!(
                "kdf cost m_kib={} t={} p={} is beyond what this tool runs",
                self.m_kib, self.t, self.p
            )));
        }
        for (name, value, len) in [
            ("keyid", &self.keyid, 32),
            ("salt", &self.salt, SALT_LEN),
            ("nonce", &self.nonce, NONCE_LEN),
            ("ciphertext", &self.ciphertext, SEED_LEN + TAG_LEN),
        ] {
            let ok = value.len() == len * 2
                && value.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
            if !ok {
                return Err(Error::KeyFile(format!(
                    "{name} must be {} lowercase hex characters",
                    len * 2
                )));
            }
        }
        Ok(())
    }
}

fn derive(passphrase: &[u8], salt: &[u8], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>, Error> {
    let params = Params::new(kdf.m_kib, kdf.t, kdf.p, Some(32))
        .map_err(|e| Error::KeyFile(format!("kdf parameters: {e}")))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase, salt, out.as_mut_slice())
        .map_err(|e| Error::KeyFile(format!("kdf: {e}")))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const CHEAP: KdfParams = KdfParams { m_kib: 64, t: 1, p: 1 };

    fn key() -> PrivateKey {
        PrivateKey::from_bytes([7u8; 32])
    }

    #[test]
    fn a_sealed_key_opens_with_its_passphrase_and_says_who_it_is() {
        let f = seal(&key(), b"correct horse", CHEAP).unwrap();
        let back = KeyFile::parse(&f.to_text()).unwrap();
        assert_eq!(back, f);
        assert_eq!(back.open(b"correct horse").unwrap().as_bytes(), key().as_bytes());
        assert_eq!(back.keyid, keyid_of(&key()).unwrap());
    }

    #[test]
    fn a_wrong_passphrase_is_refused() {
        let f = seal(&key(), b"correct horse", CHEAP).unwrap();
        assert!(matches!(f.open(b"correct horsf"), Err(Error::Decrypt)));
    }

    #[test]
    fn every_header_field_is_bound() {
        let f = seal(&key(), b"pw", CHEAP).unwrap();
        let flip = |s: &str| {
            let mut b = s.as_bytes().to_vec();
            b[0] = if b[0] == b'0' { b'1' } else { b'0' };
            String::from_utf8(b).unwrap()
        };
        let mut edits: Vec<KeyFile> = Vec::new();
        edits.push(KeyFile { keyid: flip(&f.keyid), ..f.clone() });
        edits.push(KeyFile { salt: flip(&f.salt), ..f.clone() });
        edits.push(KeyFile { nonce: flip(&f.nonce), ..f.clone() });
        edits.push(KeyFile { ciphertext: flip(&f.ciphertext), ..f.clone() });
        edits.push(KeyFile { t: f.t + 1, ..f.clone() });
        edits.push(KeyFile { m_kib: f.m_kib + 8, ..f.clone() });
        edits.push(KeyFile { p: f.p + 1, ..f.clone() });
        for e in edits {
            assert!(matches!(e.open(b"pw"), Err(Error::Decrypt)), "{e:?}");
        }
    }

    #[test]
    fn a_seed_that_is_not_the_named_key_is_refused() {
        let mut f = seal_with(&key(), b"pw", CHEAP, [1; 16], [2; 24]).unwrap();
        let other = seal_with(&PrivateKey::from_bytes([8; 32]), b"pw", CHEAP, [1; 16], [2; 24])
            .unwrap();
        // Re-seal under the other key's header so the AEAD passes but the seed differs.
        f.keyid = other.keyid.clone();
        let wrapping = derive(b"pw", &[1; 16], CHEAP).unwrap();
        let cipher = XChaCha20Poly1305::new(wrapping.as_slice().into());
        let aad = f.aad();
        let ct = cipher
            .encrypt(XNonce::from_slice(&[2; 24]), Payload { msg: key().as_bytes(), aad: aad.as_bytes() })
            .unwrap();
        f.ciphertext = hex::encode(ct);
        let e = f.open(b"pw").unwrap_err().to_string();
        assert!(e.contains("but the file says"), "{e}");
    }

    #[test]
    fn malformed_files_are_refused_before_any_kdf_runs() {
        let f = seal(&key(), b"pw", CHEAP).unwrap();
        for bad in [
            KeyFile { format: 2, ..f.clone() },
            KeyFile { kdf: "scrypt".into(), ..f.clone() },
            KeyFile { m_kib: MAX_M_KIB + 1, ..f.clone() },
            KeyFile { t: MAX_T + 1, ..f.clone() },
            KeyFile { p: MAX_P + 1, ..f.clone() },
            KeyFile { salt: "00".into(), ..f.clone() },
            KeyFile { nonce: f.nonce.to_uppercase(), ..f.clone() },
            KeyFile { ciphertext: f.ciphertext[2..].into(), ..f.clone() },
            KeyFile { keyid: "zz".repeat(32), ..f.clone() },
        ] {
            assert!(matches!(KeyFile::parse(&bad.to_text()), Err(Error::KeyFile(_))), "{bad:?}");
            assert!(matches!(bad.open(b"pw"), Err(Error::KeyFile(_))), "{bad:?}");
        }
        assert!(KeyFile::parse(&format!("{}extra = 1\n", f.to_text())).is_err());
        assert!(KeyFile::parse("not toml [").is_err());
    }

    #[test]
    fn the_cost_caps_themselves_are_accepted() {
        let f = seal(&key(), b"pw", CHEAP).unwrap();
        let at_cap = KeyFile { m_kib: MAX_M_KIB, t: MAX_T, p: MAX_P, ..f };
        assert_eq!(KeyFile::parse(&at_cap.to_text()).unwrap(), at_cap);
    }

    #[test]
    fn kdf_parameters_argon2_refuses_are_a_key_file_error() {
        let f = seal(&key(), b"pw", CHEAP).unwrap();
        let bad = KeyFile { m_kib: 1, ..f };
        assert!(matches!(bad.open(b"pw"), Err(Error::KeyFile(_))));
    }

    #[test]
    fn the_default_cost_is_what_the_spec_says() {
        assert_eq!(DEFAULT_KDF, KdfParams { m_kib: 1048576, t: 3, p: 4 });
    }
}
