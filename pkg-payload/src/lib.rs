#![forbid(unsafe_code)]

mod error;
mod outer;
mod path;
mod reader;
mod writer;

pub use error::Error;
pub use reader::{PayloadReader, open};
pub use writer::write_payload;
