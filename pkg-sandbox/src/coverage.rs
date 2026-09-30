//! Profile counters for code that runs between fork and exec. The pre_exec
//! child execs and the PID-namespace supervisor `_exit`s, so neither reaches
//! the profile runtime's own write at exit. Under `cfg(coverage)` each dumps
//! its counters into a file the parent opened before the fork (landlock and
//! the pivot never see it). Outside coverage builds this is all no-ops.

#![allow(unsafe_code)]

#[cfg(coverage)]
mod imp {
    use std::fs::File;
    use std::os::fd::AsRawFd;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    unsafe extern "C" {
        fn __llvm_profile_get_size_for_buffer() -> u64;
        fn __llvm_profile_write_buffer(buf: *mut libc::c_char) -> libc::c_int;
    }

    /// Parent side: owns the buffer and the two files until the child is
    /// reaped, then drops the files nobody wrote (a killed child).
    pub(crate) struct Profile {
        buf: Vec<u8>,
        files: Vec<(PathBuf, File)>,
    }

    /// Child side: plain integers, so the pre_exec closure stays Send + Sync.
    /// `buf` is the parent's buffer address, valid in the forked copy.
    pub(crate) struct Sink {
        buf: usize,
        len: usize,
        setup_fd: libc::c_int,
        supervisor_fd: libc::c_int,
    }

    impl Profile {
        pub(crate) fn open() -> Profile {
            static SEQ: AtomicU64 = AtomicU64::new(0);
            let mut p = Profile {
                buf: Vec::new(),
                files: Vec::new(),
            };
            let Some(pattern) = std::env::var_os("LLVM_PROFILE_FILE") else {
                return p;
            };
            let Some(dir) = Path::new(&pattern).parent() else {
                return p;
            };
            let n = SEQ.fetch_add(1, Ordering::Relaxed);
            for role in ["setup", "supervisor"] {
                let path = dir.join(format!(
                    "pkg-sandbox-{role}-{}-{n}.profraw",
                    std::process::id()
                ));
                match File::options().write(true).create_new(true).open(&path) {
                    Ok(f) => p.files.push((path, f)),
                    Err(_) => return p,
                }
            }
            p.buf = vec![0; unsafe { __llvm_profile_get_size_for_buffer() } as usize];
            p
        }

        pub(crate) fn sink(&self) -> Sink {
            let fd = |i: usize| self.files.get(i).map_or(-1, |(_, f)| f.as_raw_fd());
            Sink {
                buf: self.buf.as_ptr() as usize,
                len: self.buf.len(),
                setup_fd: fd(0),
                supervisor_fd: fd(1),
            }
        }
    }

    impl Drop for Profile {
        fn drop(&mut self) {
            for (path, f) in &self.files {
                if f.metadata().is_ok_and(|m| m.len() == 0) {
                    let _ = std::fs::remove_file(path);
                }
            }
        }
    }

    impl Sink {
        /// The fd the supervisor must keep open across its close_range.
        pub(crate) fn supervisor_fd(&self) -> Option<libc::c_int> {
            (self.supervisor_fd >= 0).then_some(self.supervisor_fd)
        }

        /// Async-signal-safe: the runtime copies counters into the
        /// pre-allocated buffer, then a pwrite(2) loop.
        pub(crate) unsafe fn dump_setup(&self) {
            unsafe { self.dump(self.setup_fd) }
        }

        pub(crate) unsafe fn dump_supervisor(&self) {
            unsafe { self.dump(self.supervisor_fd) }
        }

        unsafe fn dump(&self, fd: libc::c_int) {
            if fd < 0 || self.len == 0 {
                return;
            }
            unsafe {
                if __llvm_profile_write_buffer(self.buf as *mut libc::c_char) != 0 {
                    return;
                }
                // pwrite at 0: a seccomp failure after the pre-seccomp dump
                // dumps again, and the second must replace the first.
                let mut off = 0;
                while off < self.len {
                    let r = libc::pwrite(
                        fd,
                        (self.buf + off) as *const libc::c_void,
                        self.len - off,
                        off as libc::off_t,
                    );
                    if r <= 0 {
                        return;
                    }
                    off += r as usize;
                }
            }
        }
    }
}

#[cfg(not(coverage))]
mod imp {
    pub(crate) struct Profile;
    pub(crate) struct Sink;

    impl Profile {
        pub(crate) fn open() -> Profile {
            Profile
        }

        pub(crate) fn sink(&self) -> Sink {
            Sink
        }
    }

    impl Sink {
        pub(crate) fn supervisor_fd(&self) -> Option<libc::c_int> {
            None
        }

        pub(crate) unsafe fn dump_setup(&self) {}

        pub(crate) unsafe fn dump_supervisor(&self) {}
    }
}

pub(crate) use imp::{Profile, Sink};
