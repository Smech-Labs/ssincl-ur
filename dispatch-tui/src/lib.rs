//! Terminal console for the dispatch deployment's privileged ceremonies.
//!
//! The scripts this replaces each hardcoded a data root, a socket path, a
//! binary location and a unit name. All four moved. Nothing here names a
//! path: `deploy_env::Layout` resolves the deployment, and the daemon's
//! layout API names the gated file it wants a key installed at.

#![deny(unsafe_code)]

pub mod cli;
pub mod client;
pub mod error;
pub mod ops;
pub mod style;
pub mod term;
pub mod ui;

pub use error::Error;
