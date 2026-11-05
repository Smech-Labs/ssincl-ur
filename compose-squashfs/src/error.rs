use std::path::PathBuf;

use thiserror::Error;

/// Reaches the compose-core pipeline boxed as
/// `compose_core::Error::Backend` via [`Error::into_compose_core`].
#[derive(Debug, Error)]
pub enum Error {
    #[error("compose-squashfs: io on {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("compose-squashfs: mksquashfs not found on PATH (install squashfs-tools)")]
    MksquashfsMissing,

    #[error(
        "compose-squashfs: mksquashfs {found:?} is too old; squashfs-tools >= {}.{} is required",
        crate::MIN_MKSQUASHFS.0,
        crate::MIN_MKSQUASHFS.1
    )]
    MksquashfsTooOld { found: String },

    #[error("compose-squashfs: mksquashfs exited {code}: {stderr}")]
    Mksquashfs { code: i32, stderr: String },

    #[error("compose-squashfs: cannot start {tool}: {source}")]
    Spawn {
        tool: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("compose-squashfs: output {output} is inside the staging tree {staging}")]
    OutputInsideStaging { output: PathBuf, staging: PathBuf },

    #[error("compose-squashfs: {0}")]
    InvalidOption(String),
}

impl Error {
    pub(crate) fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    pub fn into_compose_core(self) -> compose_core::Error {
        compose_core::Error::Backend(Box::new(self))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_variant_names_what_failed() {
        let cases = [
            (
                Error::io("/s/x", std::io::Error::other("boom")),
                "/s/x: boom",
            ),
            (Error::MksquashfsMissing, "install squashfs-tools"),
            (
                Error::MksquashfsTooOld {
                    found: "4.5".into(),
                },
                ">= 4.6",
            ),
            (
                Error::Mksquashfs {
                    code: 1,
                    stderr: "bad".into(),
                },
                "exited 1: bad",
            ),
            (
                Error::Spawn {
                    tool: "/t/mksquashfs".into(),
                    source: std::io::Error::other("eacces"),
                },
                "/t/mksquashfs: eacces",
            ),
            (
                Error::OutputInsideStaging {
                    output: "/s/o".into(),
                    staging: "/s".into(),
                },
                "/s/o is inside the staging tree /s",
            ),
            (Error::InvalidOption("block size 3".into()), "block size 3"),
        ];
        for (e, want) in cases {
            let msg = e.to_string();
            assert!(msg.contains(want), "{msg:?} lacks {want:?}");
            assert!(msg.starts_with("compose-squashfs: "), "{msg:?}");
        }
    }

    #[test]
    fn into_compose_core_boxes_as_a_backend_error() {
        match Error::MksquashfsMissing.into_compose_core() {
            compose_core::Error::Backend(b) => assert!(b.to_string().contains("squashfs-tools")),
            other => panic!("expected Backend, got {other:?}"),
        }
    }
}
