//! The NoCloud documents the installed system provisions itself from.
//!
//! The installer does not create an account. It writes a seed, and
//! `instance-setup` creates the account from it on the first boot -- the same
//! mechanism the live stick uses, rather than a second one that would run
//! only on real people's machines.

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int, c_ulong};
use std::sync::Mutex;

use crate::Error;

// libxcrypt. crypt_gensalt with a NULL rbytes reads the system RNG itself,
// which is why there is no salt generation here to get wrong.
#[link(name = "crypt")]
unsafe extern "C" {
    fn crypt_gensalt(
        prefix: *const c_char,
        count: c_ulong,
        rbytes: *const c_char,
        nrbytes: c_int,
    ) -> *mut c_char;
    fn crypt(phrase: *const c_char, setting: *const c_char) -> *mut c_char;
}

/// yescrypt, libxcrypt's default and the strongest prefix it offers.
const PREFIX: &[u8] = b"$y$\0";

/// `crypt(3)` returns a pointer into static storage, so two threads calling
/// it at once race on one buffer -- which segfaults rather than returning a
/// wrong answer. The reentrant `crypt_r` needs a `struct crypt_data` whose
/// size this crate would have to assume from a header, so serialising the
/// non-reentrant call is both simpler and free: an installer hashes one
/// password, once.
static CRYPT: Mutex<()> = Mutex::new(());

/// Hash a password for the seed's `passwd` field.
///
/// instance-setup documents that field as "a password *hash*, never a
/// plaintext password", and the seed partition outlives the install on the
/// disk it lands on, so the plaintext must not reach it.
pub fn hash_password(password: &str) -> Result<String, Error> {
    if password.is_empty() {
        return Err(Error::Seed("password is empty".into()));
    }
    let phrase = CString::new(password).map_err(|_| Error::Seed("password contains NUL".into()))?;
    // A poisoned lock has nothing to protect: the guard holds no state, only
    // the right to call into libcrypt.
    let _serialised = CRYPT.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: both pointers are valid NUL-terminated C strings for the
    // duration of each call; each returned pointer is either NULL or a
    // NUL-terminated string in libcrypt's static storage, which we copy
    // before releasing the lock that keeps another thread out of it.
    unsafe {
        let setting = crypt_gensalt(PREFIX.as_ptr() as *const c_char, 0, std::ptr::null(), 0);
        if setting.is_null() {
            return Err(Error::Seed("crypt_gensalt failed".into()));
        }
        let out = crypt(phrase.as_ptr(), setting);
        if out.is_null() {
            return Err(Error::Seed("crypt failed".into()));
        }
        let s = CStr::from_ptr(out).to_string_lossy().into_owned();
        // libcrypt signals failure with a string that cannot be a valid hash
        // rather than only with NULL.
        if s.starts_with('*') || !s.starts_with("$y$") {
            return Err(Error::Seed(format!("crypt returned {s:?}")));
        }
        Ok(s)
    }
}

/// instance-setup's own rule, not one invented here: a name it would refuse
/// is warned about and skipped, which surfaces as a machine with no account
/// at a login screen rather than as an error in the installer.
///
/// Mirrors `interpret/cloud_config.rs::valid_account_name`.
pub fn valid_account_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 32
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// RFC 1123, one label or several. instance-setup passes the hostname
/// through without checking it, so this is the only place a bad one is
/// caught before `/etc/hostname` has it.
pub fn valid_hostname(name: &str) -> bool {
    if name.is_empty() || name.len() > 253 {
        return false;
    }
    name.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
    })
}

/// The `user-data` document, with one administrative account.
pub fn user_data(hostname: &str, user: &str, hash: &str) -> Result<String, Error> {
    if !valid_hostname(hostname) {
        return Err(Error::Seed(format!("not a valid hostname: {hostname:?}")));
    }
    if !valid_account_name(user) {
        return Err(Error::Seed(format!("not a valid account name: {user:?}")));
    }
    if !hash.starts_with('$') || hash.contains('\n') || hash.contains('\'') {
        return Err(Error::Seed("password hash is not a crypt(3) string".into()));
    }
    Ok(format!(
        "#cloud-config\n\
         #\n\
         # Written by the installer. Editable: this is a FAT partition, so any\n\
         # machine can read it, and instance-setup re-reads it on every boot.\n\
         \n\
         hostname: {hostname}\n\
         \n\
         users:\n\
         \x20 - name: {user}\n\
         \x20   shell: /bin/bash\n\
         \x20   passwd: '{hash}'\n\
         \x20   lock_passwd: false\n\
         \x20   sudo: ALL=(ALL) ALL\n\
         \x20   groups:\n\
         \x20     - wheel\n\
         \x20     - video\n\
         \x20     - audio\n\
         \x20     - input\n"
    ))
}

/// The `meta-data` document. The instance id is derived from the hostname so
/// that two machines installed from the same medium are not the same
/// instance.
pub fn meta_data(hostname: &str) -> Result<String, Error> {
    if !valid_hostname(hostname) {
        return Err(Error::Seed(format!("not a valid hostname: {hostname:?}")));
    }
    Ok(format!(
        "instance-id: iid-{hostname}\nlocal-hostname: {hostname}\n"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hash_is_yescrypt_and_not_the_plaintext() {
        let h = hash_password("correct horse battery staple").unwrap();
        assert!(h.starts_with("$y$"), "{h}");
        assert!(!h.contains("horse"));
    }

    /// The bug this is named for: crypt(3) hands back a pointer into static
    /// storage, and the test harness alone was enough to segfault it.
    #[test]
    fn hashing_from_many_threads_at_once_does_not_race() {
        let handles: Vec<_> = (0..16)
            .map(|i| std::thread::spawn(move || hash_password(&format!("pw{i}")).unwrap()))
            .collect();
        let hashes: Vec<String> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for h in &hashes {
            assert!(h.starts_with("$y$"), "{h}");
        }
        let mut sorted = hashes.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(
            sorted.len(),
            hashes.len(),
            "a hash was handed to two threads"
        );
    }

    #[test]
    fn two_hashes_of_one_password_differ() {
        let a = hash_password("hunter2").unwrap();
        let b = hash_password("hunter2").unwrap();
        assert_ne!(a, b, "salt is not random");
    }

    #[test]
    fn an_empty_password_is_refused_rather_than_hashed() {
        assert!(hash_password("").is_err());
    }

    #[test]
    fn account_names_follow_instance_setups_rule() {
        for good in ["sofar", "a", "user_1", "a-b.c", &"x".repeat(32)] {
            assert!(valid_account_name(good), "{good:?} refused");
        }
        for bad in [
            "",
            "-lead",
            ".lead",
            "has space",
            "UPPER OK but space",
            &"x".repeat(33),
        ] {
            assert!(!valid_account_name(bad), "{bad:?} accepted");
        }
    }

    #[test]
    fn hostnames_follow_rfc_1123() {
        for good in ["ur", "web-01", "a.b.c", "x1"] {
            assert!(valid_hostname(good), "{good:?} refused");
        }
        for bad in [
            "",
            "-lead",
            "trail-",
            "a..b",
            "under_score",
            &"x".repeat(64),
        ] {
            assert!(!valid_hostname(bad), "{bad:?} accepted");
        }
    }

    #[test]
    fn user_data_carries_the_hash_and_never_a_plaintext() {
        let h = hash_password("hunter2").unwrap();
        let doc = user_data("ur-box", "sofar", &h).unwrap();
        assert!(doc.starts_with("#cloud-config\n"));
        assert!(doc.contains("hostname: ur-box\n"));
        assert!(doc.contains("- name: sofar\n"));
        assert!(doc.contains(&format!("passwd: '{h}'")));
        assert!(!doc.contains("hunter2"));
        assert!(doc.contains("lock_passwd: false"));
    }

    /// A name instance-setup would skip must fail here, where there is still
    /// someone to tell.
    #[test]
    fn a_name_the_seed_reader_would_skip_is_refused_first() {
        let h = hash_password("hunter2").unwrap();
        assert!(user_data("ur-box", "bad name", &h).is_err());
        assert!(user_data("bad host", "sofar", &h).is_err());
    }

    #[test]
    fn a_hash_that_would_break_out_of_the_yaml_scalar_is_refused() {
        assert!(user_data("ur", "sofar", "$y$x'\ninjected: true").is_err());
        assert!(user_data("ur", "sofar", "plaintext").is_err());
    }

    #[test]
    fn meta_data_derives_a_per_machine_instance_id() {
        assert_eq!(
            meta_data("ur-box").unwrap(),
            "instance-id: iid-ur-box\nlocal-hostname: ur-box\n"
        );
        assert_ne!(meta_data("a").unwrap(), meta_data("b").unwrap());
    }
}
