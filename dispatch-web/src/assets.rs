//! Embedded static SPA assets.
//!
//! v0 ships a stub `index.html` only. Real SPA sources live under
//! `dispatch-web/spa/`; once the build pipeline lands, the compiled
//! bundle is written into `dispatch-web/static/bundle.js` and added
//! here.

pub const INDEX_HTML: &[u8] = include_bytes!("../static/index.html");
pub const INDEX_HTML_CONTENT_TYPE: &str = "text/html; charset=utf-8";
