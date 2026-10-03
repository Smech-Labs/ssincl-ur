//! The offline root key ceremony of docs/design/trust.md. Spec:
//! docs/components/root-ceremony.md.

pub mod cli;
mod error;
pub mod keyfile;
pub mod paper;
pub mod rootedit;
pub mod term;

pub use error::Error;
