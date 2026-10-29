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
//!
//! uid 0 alone is not enough either. util-linux ships wall and write setgid
//! tty, and extraction drops a set-id bit it cannot give its owner, so the
//! caller's `/etc/subuid` and `/etc/subgid` ranges are mapped above 0 as well,
//! through `newuidmap` and `newgidmap`, as pkg-build maps its install phase.
//! Without a range the namespace maps uid 0 only, and says what that costs.

// unshare(2) and mount(2) have no safe wrapper in the dependencies here.
#![allow(unsafe_code)]

use std::io::Write;

use crate::cmd::Error;

/// Whether [`enter`] had to do anything, so the caller can say so.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entered {
    /// Already uid 0 -- real root, or a namespace an outer `unshare` set up.
    AlreadyRoot,
    /// A fresh user namespace, with this process mapped to uid 0 in it and
    /// the caller's subordinate ids above it.
    NewNamespace,
    /// A fresh user namespace mapping uid 0 alone, and why no more.
    RootOnly(String),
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

    let ranges = match pkg_build::current_user_to_root() {
        Ok(map) if HELPERS.iter().all(|h| std::path::Path::new(h).is_file()) => Ok((
            to_argv(map.uid_ranges.iter().map(|r| (r.inside, r.outside, r.count))),
            to_argv(map.gid_ranges.iter().map(|r| (r.inside, r.outside, r.count))),
        )),
        Ok(_) => Err(format!("{} or {} is missing", HELPERS[0], HELPERS[1])),
        Err(e) => Err(e.to_string()),
    };
    enter_with(ranges)
}

/// [`enter`] past its root check, given the uid and gid map arguments for
/// the helpers, or why there are none. Public so a test can take the
/// fallback on a host that has subordinate ids.
#[doc(hidden)]
pub fn enter_with(ranges: Result<(Vec<String>, Vec<String>), String>) -> Result<Entered, Error> {
    match ranges {
        Ok((uid, gid)) => {
            enter_mapped(&uid, &gid)?;
            Ok(Entered::NewNamespace)
        }
        Err(why) => {
            enter_root_only()?;
            Ok(Entered::RootOnly(why))
        }
    }
}

const HELPERS: [&str; 2] = ["/usr/bin/newuidmap", "/usr/bin/newgidmap"];

fn to_argv(ranges: impl Iterator<Item = (u32, u32, u32)>) -> Vec<String> {
    ranges
        .flat_map(|(inside, outside, count)| [inside, outside, count])
        .map(|n| n.to_string())
        .collect()
}

fn unshare_user() -> Result<(), Error> {
    // SAFETY: unshare with a namespace flag has no memory effects. A non-zero
    // return means errno is set and nothing changed.
    if unsafe { libc::unshare(libc::CLONE_NEWUSER) } != 0 {
        let e = std::io::Error::last_os_error();
        return Err(Error::Compose(explain_unshare(&e)));
    }
    Ok(())
}

/// Map the ranges in with the setuid helpers. They write another process's
/// map, so a forked child waits for this one to unshare and then runs them
/// against it.
fn enter_mapped(uid: &[String], gid: &[String]) -> Result<(), Error> {
    let mut fds = [0; 2];
    // SAFETY: fds is a two-element array, as pipe(2) requires.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return Err(Error::Compose(format!(
            "cannot create a pipe for the id map helpers: {}",
            std::io::Error::last_os_error()
        )));
    }
    let [rd, wr] = fds;
    // SAFETY: getpid cannot fail.
    let parent = unsafe { libc::getpid() }.to_string();
    // SAFETY: the process is single-threaded (see `enter`), so the child may
    // allocate and spawn; it leaves only through _exit.
    let child = unsafe { libc::fork() };
    if child < 0 {
        return Err(Error::Compose(format!(
            "cannot fork the id map helper: {}",
            std::io::Error::last_os_error()
        )));
    }
    if child == 0 {
        // SAFETY: closing our copy of the write end, so a parent that dies
        // before writing reads as EOF here.
        unsafe { libc::close(wr) };
        let mut go = [0u8; 1];
        // SAFETY: go is one byte long.
        let ok = unsafe { libc::read(rd, go.as_mut_ptr().cast(), 1) } == 1
            && [(HELPERS[0], uid), (HELPERS[1], gid)].iter().all(|(tool, map)| {
                std::process::Command::new(tool)
                    .arg(&parent)
                    .args(*map)
                    .status()
                    .is_ok_and(|s| s.success())
            });
        // SAFETY: _exit skips the parent's atexit handlers and destructors.
        unsafe { libc::_exit(if ok { 0 } else { 1 }) };
    }
    // SAFETY: the read end is the child's.
    unsafe { libc::close(rd) };
    let entered = unshare_user();
    if entered.is_ok() {
        // SAFETY: one byte from a live buffer.
        unsafe { libc::write(wr, [1u8].as_ptr().cast(), 1) };
    }
    // SAFETY: closing the write end wakes a child still waiting on it.
    unsafe { libc::close(wr) };
    let mut status = 0;
    // SAFETY: child is our own child and status a live int.
    unsafe { libc::waitpid(child, &mut status, 0) };
    entered?;
    if !(libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0) {
        return Err(Error::Compose(format!(
            "{} or {} could not map {}'s subordinate ids (it said why above); \
             check /etc/subuid and /etc/subgid",
            HELPERS[0], HELPERS[1], parent
        )));
    }
    Ok(())
}

fn enter_root_only() -> Result<(), Error> {
    // SAFETY: geteuid/getegid cannot fail.
    let (uid, gid) = unsafe { (libc::geteuid(), libc::getegid()) };
    unshare_user()?;

    // Deny setgroups before writing gid_map, in that order. An unprivileged
    // process may only write gid_map once setgroups is off -- otherwise it
    // could drop a supplementary group it was confined by and gain access
    // through its absence. Writing gid_map first simply fails with EPERM.
    write_proc("/proc/self/setgroups", "deny")?;
    write_proc("/proc/self/uid_map", &format!("0 {uid} 1\n"))?;
    write_proc("/proc/self/gid_map", &format!("0 {gid} 1\n"))?;
    Ok(())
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
