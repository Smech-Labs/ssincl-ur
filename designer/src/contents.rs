//! Renderer for the review TUI's contents overlay. The
//! implementation moved into `pkg_format::contents` so dispatch-web
//! can consume the same surface without depending on this crate.
//! Designer keeps the re-export so existing call sites compile
//! unchanged.

pub use pkg_format::contents::{build_contents_view, build_contents_view_filtered};
