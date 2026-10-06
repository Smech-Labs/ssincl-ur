//! Terminal console for the dispatch deployment's privileged ceremonies; every path comes from deploy_env.

#![deny(unsafe_code)]

pub mod cli;
pub mod client;
pub mod error;
pub mod ops;
pub mod style;
pub mod term;
pub mod ui;

pub use error::Error;
