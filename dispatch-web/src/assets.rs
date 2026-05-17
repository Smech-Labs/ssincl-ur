//! Embedded static SPA assets.
//!
//! The SPA is hand-rolled plain JS + CSS (no toolchain); see
//! `static/bundle.js`. Files are baked into the binary via
//! `include_bytes!` so the deployed binary is self-contained.

pub const INDEX_HTML: &[u8] = include_bytes!("../static/index.html");
pub const INDEX_HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

pub const BUNDLE_JS: &[u8] = include_bytes!("../static/bundle.js");
pub const BUNDLE_JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

pub const STYLE_CSS: &[u8] = include_bytes!("../static/style.css");
pub const STYLE_CSS_CONTENT_TYPE: &str = "text/css; charset=utf-8";
