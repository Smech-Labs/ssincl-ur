//! Embedded static SPA assets.
//!
//! The SPA shell is hand-rolled plain JS + CSS (no toolchain); see
//! `static/bundle.js`. The recipe editor is the one bundled asset:
//! `static/editor.js` is built from `editor/` (CodeMirror 6 via esbuild,
//! `make editor`) and lazy-loaded only on the editor route. Files are
//! baked into the binary via `include_bytes!` so the deployed binary is
//! self-contained.

pub const INDEX_HTML: &[u8] = include_bytes!("../static/index.html");
pub const INDEX_HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";

pub const BUNDLE_JS: &[u8] = include_bytes!("../static/bundle.js");
pub const BUNDLE_JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

pub const EDITOR_JS: &[u8] = include_bytes!("../static/editor.js");
pub const EDITOR_JS_CONTENT_TYPE: &str = "application/javascript; charset=utf-8";

pub const STYLE_CSS: &[u8] = include_bytes!("../static/style.css");
pub const STYLE_CSS_CONTENT_TYPE: &str = "text/css; charset=utf-8";
