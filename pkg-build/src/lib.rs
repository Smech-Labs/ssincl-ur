#![deny(unsafe_code)]

mod build_users;
mod canonical;
mod error;
mod output;
mod plan;
mod run;
mod staging;
mod strip;
mod uid;

pub use build_users::build_users;
pub use canonical::{
    CANONICAL_KERNEL_RELEASE, CANONICAL_KERNEL_VERSION, canonical_base_env, canonical_build_hostname,
    canonical_kernel, canonical_source_date_epoch, env_hash, is_reserved_env_key,
};
pub use error::Error;
pub use output::{BuildOutput, CheckRun, EnvHash};
pub use plan::{BuildPlan, CheckPlan, LuaScript, Phase};
pub use run::{
    PhaseBoundary, run, run_check, run_with_strip, run_with_strip_cb, run_with_timeout,
    run_with_timeout_hostname,
};
pub use staging::entry_digest_bytes;
pub use strip::{DebugsrcRequest, StripPolicy};
pub use uid::{BUILD_GID, BUILD_UID, BUILD_USER, current_user_to_root};

pub use pkg_sandbox::{Command, NetMode, SeccompDenyAction};
