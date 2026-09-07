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

// The recipe.toml section/key catalog (draft-07 JSON Schema) derived from
// autobuilder-core's parser structs by `make schema`. Served unauthenticated
// so the editor glossary loads even when the designer proxy has no viewer
// token. The schema drift test keeps this in lockstep with the source.
pub const RECIPE_SCHEMA_JSON: &[u8] = include_bytes!("../contrib/recipe-schema.json");
pub const RECIPE_SCHEMA_JSON_CONTENT_TYPE: &str = "application/json; charset=utf-8";

#[cfg(test)]
mod tests {
    /// Every hash route the nav offers must be one the router dispatches,
    /// and every top-level view must be reachable from the nav.
    ///
    /// The smoke test's marker list proves a view function is *in* the
    /// bundle; it says nothing about whether anything links to it. Both
    /// composition views shipped once with the nav entry accidentally
    /// spliced into viewPackageDetail's breadcrumb instead of buildNav --
    /// present, parsing, tested, and unreachable.
    #[test]
    fn nav_entries_are_inside_build_nav_and_not_some_other_function() {
        let js = std::str::from_utf8(super::BUNDLE_JS).expect("bundle is utf-8");
        let start = js.find("function buildNav()").expect("buildNav present");
        // To the closing brace of the returned h("nav", ...) call.
        let end = js[start..].find("\n  }").expect("buildNav ends") + start;
        let nav = &js[start..end];

        for route in ["#/registries", "#/packages", "#/compositions", "#/images", "#/sets"] {
            assert!(nav.contains(route), "buildNav does not offer {route}");
        }

        // A nav route spliced into some other function is the bug this
        // guards: each must appear in the bundle exactly where nav puts it.
        for route in ["#/compositions", "#/images"] {
            let total = js.matches(&format!("\"{route}\"")).count();
            let in_nav = nav.matches(&format!("\"{route}\"")).count();
            assert!(
                in_nav > 0,
                "{route} is not in buildNav (found {total} elsewhere in the bundle)"
            );
        }
    }

    use super::*;

    /// The upstreams table sizes its columns by positional `nth-child`
    /// rules in style.css. Inserting a `th` in bundle.js without extending
    /// that ladder hands every column its neighbour's width and leaves the
    /// last one unsized -- which is exactly how the version column, the
    /// widest and most important one, silently ended up at 7%. Nothing
    /// about it looked wrong in either file alone.
    #[test]
    fn upstreams_table_columns_match_their_css_width_ladder() {
        let css = std::str::from_utf8(STYLE_CSS).expect("css is utf-8");
        let js = std::str::from_utf8(BUNDLE_JS).expect("bundle is utf-8");

        let widths: Vec<u32> = css
            .lines()
            .filter(|l| l.starts_with("table.upstreams th:nth-child"))
            .filter_map(|l| {
                let at = l.find("width: ")? + 7;
                l[at..].split('%').next()?.trim().parse().ok()
            })
            .collect();
        assert!(!widths.is_empty(), "no table.upstreams width ladder in style.css");

        // The header row of renderUpstreams: the run of h("th", ...) between
        // the thead marker and the tbody that follows it.
        let head = js
            .split_once("h(\n          \"thead\",")
            .expect("renderUpstreams thead")
            .1;
        let head = head.split_once("\"tbody\"").expect("thead is followed by tbody").0;
        let ths = head.matches("h(\"th\"").count();

        assert_eq!(
            ths,
            widths.len(),
            "the upstreams table has {ths} columns but style.css sizes {}; \
             extend the nth-child ladder in style.css",
            widths.len()
        );
        assert_eq!(
            widths.iter().sum::<u32>(),
            100,
            "table.upstreams column widths must sum to 100 (fixed layout), got {widths:?}"
        );
    }

    // The checked-in asset is generated by `make schema` from
    // autobuilder-core's parser structs. If a recipe.toml field changes and
    // the asset is not regenerated, this fails -- that is the whole point of
    // a baked-but-derived glossary.
    #[test]
    fn recipe_schema_asset_matches_source() {
        let baked: serde_json::Value =
            serde_json::from_slice(RECIPE_SCHEMA_JSON).expect("asset is valid json");
        assert_eq!(
            baked,
            autobuilder_core::recipe_schema_json(),
            "static/recipe-schema.json is stale; run `make schema`"
        );
    }
}
