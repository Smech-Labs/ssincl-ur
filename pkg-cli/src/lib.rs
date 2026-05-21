//! Library surface for `pkg-cli`.
//!
//! `pkg-cli` is primarily a binary (`src/main.rs`); the library
//! surface exists so integration tests can drive the same code the
//! binary does without spawning a subprocess. Nothing in here is a
//! stable API for outside consumers -- the binary is the contract.

pub mod cli;
pub mod cmd;
pub mod common;
pub mod output;
