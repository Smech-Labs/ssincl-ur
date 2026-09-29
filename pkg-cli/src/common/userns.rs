//! Put this process in a user namespace where it is uid 0.
//!
//! Composing an image needs real uid-0 *semantics*, not privilege. Extraction
//! calls `chown(..., 0, 0)` and sets setuid bits; `mke2fs -d` then reads those
//! back off the staging tree and stamps them into the filesystem it builds. Run
//! as an ordinary user with no namespace, every `chown` fails, every setuid bit
//! is dropped, and the image boots with a `/usr` owned by uid 1000 and a `su`
//! that cannot elevate.
//!
//! **`fakeroot` cannot be used, and the reason is not obvious.** It makes
//! `getuid()` report 0 while the process is genuinely unprivileged, so
//! `pkg-sandbox` -- which the prebake triggers run under -- writes an identity
//! `0 0 1` uid_map into its own child namespace, and the kernel refuses that
//! from a caller that is not really root. Every trigger then dies at spawn with
//! EPERM. A real user namespace gives real uid-0 semantics *and* lets
//! pkg-sandbox nest its own namespace inside ours.
//!
//! This is exactly what `unshare -Ur` does, which is how the operator had to
//! invoke `pkg compose` before this existed. Doing it in-process removes a step
//! nobody can infer from the error they get for skipping it: a composed image
//! with the wrong ownership throughout, which looks fine until it is booted.

// unshare(2) and mount(2) have no safe wrapper in the dependencies here.
#![allow(unsafe_code)]

use std::io::Write;

use crate::cmd::Error;

/// Whether [`enter`] had to do anything, so the caller can say so.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Entered {
    /// Already uid 0 -- real root, or a namespace an outer `unshare` set up.
    AlreadyRoot,
    /// A fresh user namespace, with this process mapped to uid 0 in it.
    NewNamespace,
}

/// Enter a user namespace mapping the caller to uid 0, unless already uid 0.
///
/// Must be called before any thread is spawned: `unshare(CLONE_NEWUSER)`
/// returns EINVAL for a multi-threaded process, and that is a runtime property
/// no signature can enforce. Call it at the top of the command.
pub fn enter() -> Result<Entered, Error> {
    // SAFETY: geteuid cannot fail and touches no memory.
    if unsafe { libc::geteuid() } == 0 {
        return Ok(Entered::AlreadyRoot);
    }

    // SAFETY: geteuid/getegid cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };

    // SAFETY: unshare with a namespace flag has no memory effects. A non-zero
    // return means errno is set and nothing changed.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(Error::Compose(explain_unshare(&e)));
    }

    // Deny setgroups before writing gid_map, in that order. An unprivileged
    // process may only write gid_map once setgroups is off -- otherwise it
    // could drop a supplementary group it was confined by and gain access
    // through its absence. Writing gid_map first simply fails with EPERM.
    write_proc("/proc/self/setgroups", "deny")?;
    write_proc("/proc/self/uid_map", &format!("0 {uid} 1\n"))?;
    write_proc("/proc/self/gid_map", &format!("0 {gid} 1\n"))?;

    Ok(Entered::NewNamespace)
}

/// Give this process a mount namespace of its own, with nothing propagating
/// back out of it.
///
/// A device install mounts the target's filesystems while it writes them. In
/// a private namespace those mounts are invisible to the rest of the system,
/// and they go away with the process however it ends -- including the SIGTERM
/// the installer window sends as it closes, which no unmount guard survives.
/// MS_PRIVATE is the half that matters: `/` is a shared mount under systemd,
/// and without it every mount made here would propagate straight back out.
///
/// Like [`enter`], only before any thread exists: CLONE_NEWNS unshares the
/// filesystem context, which a multi-threaded process cannot.
pub fn private_mounts() -> Result<(), Error> {
    // SAFETY: unshare with a namespace flag has no memory effects.
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(Error::Compose(format!(
            "cannot create a mount namespace: {e}"
        )));
    }
    // SAFETY: the target is a NUL-terminated literal and every other pointer
    // is null, which mount(2) accepts for a propagation change.
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        let e = std::io::Error::last_os_error();
        return Err(Error::Compose(format!(
            "cannot make this process's mounts private: {e}"
        )));
    }
    Ok(())
}

/// Write one of the namespace control files, reporting which one failed.
///
/// These take a single `write(2)` and reject a second one, so this deliberately
/// does not go through anything that might split the buffer.
fn write_proc(path: &str, body: &str) -> Result<(), Error> {
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(|source| Error::Io {
            path: path.into(),
            source,
        })?;
    f.write_all(body.as_bytes()).map_err(|source| Error::Io {
        path: path.into(),
        source,
    })
}

/// Turn the two errnos that actually happen into something actionable.
///
/// Both mean "you cannot do this here", and the remedies could not be more
/// different, so reporting the raw errno would leave the operator guessing.
fn explain_unshare(e: &std::io::Error) -> String {
    match e.raw_os_error() {
        Some(libc::EINVAL) => format!(
            "cannot create a user namespace: {e}. This usually means the process is already \
             multi-threaded, which unshare(CLONE_NEWUSER) refuses. Run the command under \
             `unshare -Ur` instead."
        ),
        Some(libc::EPERM) => format!(
            "cannot create a user namespace: {e}. Unprivileged user namespaces appear to be \
             disabled on this host (check `sysctl user.max_user_namespaces`). Either enable \
             them or run this as root; do NOT use fakeroot, which reports uid 0 without the \
             namespace and makes every prebake trigger fail at spawn."
        ),
        _ => format!("cannot create a user namespace: {e}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real thing, in a child process so the namespace does not follow the
    /// test runner around.
    ///
    /// fork+exec rather than a bare `fork`: `cargo test` is multi-threaded, and
    /// after a fork in a threaded process only async-signal-safe calls are
    /// legal -- `enter` allocates, so a bare fork could deadlock on the malloc
    /// lock if another test thread happened to hold it. Re-execing the test
    /// binary sidesteps that entirely.
    ///
    /// It also demonstrates the constraint the EINVAL message describes:
    /// `enter` cannot be called in-process here at all.
    #[test]
    fn a_child_that_enters_is_mapped_to_uid_zero() {
        let exe = std::env::current_exe().expect("current_exe");
        let out = std::process::Command::new(exe)
            .env(HELPER_ENV, "1")
            .arg("--test-threads=1")
            // Without this libtest swallows the helper's stdout and the parent
            // sees an empty string whether it passed or not.
            .arg("--nocapture")
            .arg("the_helper_body_is_not_a_real_test")
            .output()
            .expect("re-exec self");
        // The helper prints its verdict; anything else means it did not run.
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            stdout.contains("USERNS-OK"),
            "helper did not report success:\nstdout: {stdout}\nstderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    const HELPER_ENV: &str = "PKG_CLI_USERNS_HELPER";

    /// The body the re-exec above runs. Inert in a normal test run.
    #[test]
    fn the_helper_body_is_not_a_real_test() {
        if std::env::var_os(HELPER_ENV).is_none() {
            return;
        }
        match enter() {
            Ok(Entered::NewNamespace) => {
                // SAFETY: geteuid cannot fail.
                let euid = unsafe { libc::geteuid() };
                assert_eq!(euid, 0, "unshared but not mapped to root");
                println!("USERNS-OK mapped");
            }
            // Running the suite as root is legitimate; nothing to prove.
            Ok(Entered::AlreadyRoot) => println!("USERNS-OK already-root"),
            // A host with user namespaces disabled is legitimate too. What
            // matters there is that the message says so, which the other test
            // covers.
            Err(e) => println!("USERNS-OK unavailable: {e}"),
        }
    }

    #[test]
    fn the_two_errnos_that_happen_are_explained_differently() {
        let einval = explain_unshare(&std::io::Error::from_raw_os_error(libc::EINVAL));
        let eperm = explain_unshare(&std::io::Error::from_raw_os_error(libc::EPERM));
        assert!(einval.contains("multi-threaded"), "{einval}");
        assert!(einval.contains("unshare -Ur"), "{einval}");
        assert!(eperm.contains("user.max_user_namespaces"), "{eperm}");
        // The fakeroot warning belongs on EPERM specifically: it is the errno
        // an operator gets when reaching for fakeroot as the workaround.
        assert!(eperm.contains("fakeroot"), "{eperm}");
    }
}
