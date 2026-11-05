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
    use super::*;

    /// A write to the dispatcher API must go through a helper that
    /// attaches the operator's token.
    ///
    /// dispatch-web's proxy injects its own VIEWER token whenever an
    /// inbound request carries no Authorization header. So a bare `fetch`
    /// to a privileged endpoint is not merely unauthenticated -- it is
    /// authenticated *as Viewer*, and refused with "role Viewer does not
    /// satisfy required Operator" no matter how privileged the operator is.
    /// The compose button shipped exactly that way.
    #[test]
    fn privileged_api_writes_go_through_the_token_attaching_helper() {
        let js = std::str::from_utf8(super::BUNDLE_JS).expect("bundle is utf-8");

        // Every fetch( ... ) call site, flattened, with its arguments.
        for (i, _) in js.match_indices("fetch(") {
            // Skip the definitions of the helpers themselves.
            let window = &js[i..js.len().min(i + 400)];
            let is_write = window.contains("method: \"POST\"")
                || window.contains("method: \"PATCH\"")
                || window.contains("method: \"DELETE\"");
            if !is_write {
                continue;
            }
            // A write that names an /api/v1/ path inline is the bug: the
            // helpers take the path as a parameter, so they never do.
            assert!(
                !window.contains("/api/v1/"),
                "a bare fetch() writes to /api/v1/ without attaching a token; \
                 use apiPost/apiPatch/apiDelete or the proxy answers as Viewer. \
                 Context: {}",
                &window[..window.len().min(200)]
            );
        }
    }

    /// A shared utility class must not be given a layout property by a
    /// bare selector.
    ///
    /// `.actions` is on twenty elements across the app, nearly all of them
    /// `<td>` action cells. A `.actions { display: flex }` added for one
    /// view turned every one of those table cells into a flex container and
    /// broke spacing app-wide -- and the existing `td.actions` rule did not
    /// win the conflict, because it never needed to set `display` before.
    ///
    /// The rule is not "never style these", it is "do not reach for a name
    /// the whole app already uses": scope it to a tag, or pick a name of
    /// your own (`.compose-actions`).
    #[test]
    fn shared_utility_classes_are_not_given_layout_by_a_bare_selector() {
        let css = std::str::from_utf8(super::STYLE_CSS).expect("css is utf-8");
        // Strip comments first. Without this the "selector" chunk carries
        // whatever comment precedes it, so a commented rule never matches
        // and the whole check silently passes -- which is exactly what the
        // first version of this test did.
        let css = strip_css_comments(css);
        let css = css.as_str();

        // Classes used as generic hooks in many unrelated views. Adding to
        // this list is cheap; each one is a name a new view must not claim.
        const SHARED: &[&str] = &[
            "actions", "meta", "num", "muted", "desc", "empty", "loading",
        ];
        // Properties that change how a box lays out its children or itself.
        const LAYOUT: &[&str] = &["display:", "position:", "float:", "flex:", "grid:"];

        for block in css.split('}') {
            let Some((selector, body)) = block.split_once('{') else {
                continue;
            };
            let selector = selector.trim();
            let flat: String = body.chars().filter(|c| !c.is_whitespace()).collect();

            for class in SHARED {
                // A bare single-class selector: `.actions`, not `td.actions`
                // and not `table.foo .actions`.
                let bare = selector
                    .split(',')
                    .map(str::trim)
                    .any(|s| s == format!(".{class}"));
                if !bare {
                    continue;
                }
                for prop in LAYOUT {
                    assert!(
                        !flat.contains(prop),
                        ".{class} sets `{prop}` from a bare selector, which hits every \
                         element using that shared class (most are <td>). Scope it to a \
                         tag, or give your view its own class name."
                    );
                }
            }
        }
    }

    fn strip_css_comments(css: &str) -> String {
        let mut out = String::with_capacity(css.len());
        let mut rest = css;
        while let Some(start) = rest.find("/*") {
            out.push_str(&rest[..start]);
            match rest[start + 2..].find("*/") {
                Some(end) => rest = &rest[start + 2 + end + 2..],
                None => return out,
            }
        }
        out.push_str(rest);
        out
    }

    #[test]
    fn the_comment_stripper_does_not_eat_the_rule_after_a_comment() {
        let s = strip_css_comments("/* c */ .a { display: flex; } .b { color: red; }");
        assert!(s.contains(".a { display: flex; }"), "{s}");
        assert!(s.contains(".b"), "{s}");
        assert!(!s.contains("c */"), "{s}");
    }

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
        let nav = format!("{}{}", nav_source(js, "const NAV_TYPES = ["), nav_source(js, "function buildNav()"));

        // Two lines now: the verbs (builds, designer, search, ...) in
        // buildNav, the object types in NAV_TYPES. Either is a place an
        // entry can quietly go missing -- #/runs, #/convergence and
        // #/audit sit one hop inside the builds group, where a dropped
        // item still leaves a group that renders, just shorter.
        for route in [
            "#/registries",
            "#/packages",
            "#/compositions",
            "#/images",
            "#/sets",
            "#/runs",
            "#/convergence",
            "#/audit",
        ] {
            assert!(nav.contains(route), "the nav does not offer {route}");
        }

        // A nav route spliced into some other function is the bug this
        // guards: each must appear in the bundle exactly where nav puts it.
        for route in ["#/compositions", "#/images"] {
            let total = js.matches(&format!("\"{route}\"")).count();
            let in_nav = nav.matches(&format!("\"{route}\"")).count();
            assert!(
                in_nav > 0,
                "{route} is not in the nav (found {total} elsewhere in the bundle)"
            );
        }
    }

    /// The image test views render strings a test host wrote: check ids,
    /// messages, profile values, artifact names. Those must reach the page as
    /// text nodes. Markup injection there would let a report run script on
    /// this origin, where the operator's pasted token lives.
    #[test]
    fn image_test_views_render_report_strings_as_text_only() {
        let js = std::str::from_utf8(super::BUNDLE_JS).expect("bundle is utf-8");
        let start = js
            .find("// -- Image test results")
            .expect("image test section present");
        let end = js[start..]
            .find("// -- Package sets")
            .expect("image test section is followed by package sets")
            + start;
        let section = &js[start..end];
        for needle in ["html:", "innerHTML", "outerHTML", "insertAdjacentHTML", "document.write"] {
            assert!(
                !section.contains(needle),
                "the image test views use `{needle}`; render report strings through h() text nodes"
            );
        }
        // An HTML report is framed only by its artifact URL, so the server's
        // bare sandbox CSP is what it runs under. srcdoc, an allow-* sandbox
        // token, or reaching into the frame's document would each put the
        // report's markup or scripts back within reach of this origin.
        for needle in [
            "srcdoc",
            "allow-",
            "contentDocument",
            "contentWindow",
            "h(\"embed\"",
            "h(\"object\"",
            "<iframe",
        ] {
            assert!(
                !section.contains(needle),
                "the image test views use `{needle}`; frame a report only by its artifact URL"
            );
        }
        assert_eq!(
            section.matches("h(\"iframe\"").count(),
            1,
            "the report modal is the one frame in the image test views"
        );
        assert!(
            section.contains("sandbox: \"\","),
            "the report frame carries an empty sandbox attribute"
        );
    }

    /// The test runs views frame a host's report the same way the image
    /// test modal does, and render everything else as text.
    #[test]
    fn test_run_views_frame_reports_only_sandboxed() {
        let js = std::str::from_utf8(super::BUNDLE_JS).expect("bundle is utf-8");
        let start = js.find("// -- Test runs:").expect("test runs section present");
        let end = js[start..].find("function navGroup(").expect("test runs section is followed by navGroup") + start;
        let section = &js[start..end];
        for needle in [
            "html:",
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "srcdoc",
            "allow-",
            "contentDocument",
            "contentWindow",
            "h(\"embed\"",
            "h(\"object\"",
            "<iframe",
        ] {
            assert!(!section.contains(needle), "the test runs views use `{needle}`");
        }
        assert_eq!(section.matches("h(\"iframe\"").count(), 1, "the report modal is the one frame in the test runs views");
        assert!(section.contains("sandbox: \"\","), "the report frame carries an empty sandbox attribute");
    }

    /// The bundle text of one nav-defining block, from `head` to the
    /// first line that closes it at top-of-function indentation.
    fn nav_source<'a>(js: &'a str, head: &str) -> &'a str {
        let start = js.find(head).unwrap_or_else(|| panic!("{head} present"));
        let end = js[start..]
            .find("\n  ]")
            .into_iter()
            .chain(js[start..].find("\n  }"))
            .min()
            .unwrap_or_else(|| panic!("{head} ends"))
            + start;
        &js[start..end]
    }

    /// The upstreams table sizes its columns by positional `nth-child`
    /// rules in style.css. Inserting a `th` in bundle.js without extending
    /// that ladder hands every column its neighbour's width and leaves the
    /// last one unsized -- which is exactly how the version column, the
    /// widest and most important one, silently ended up at 7%. Nothing
    /// about it looked wrong in either file alone.
    #[test]
    fn upstreams_table_columns_match_their_css_width_ladder() {
        let js = std::str::from_utf8(BUNDLE_JS).expect("bundle is utf-8");
        // The header row of renderUpstreams: the first thead in the bundle
        // at this indentation.
        let head = js
            .split_once("h(\n          \"thead\",")
            .expect("renderUpstreams thead")
            .1;
        assert_ladder_matches("table.upstreams", head);
    }

    /// The images page repeats one build table per composition; the ladder
    /// is what makes them line up with each other.
    #[test]
    fn image_builds_table_columns_match_their_css_width_ladder() {
        let js = std::str::from_utf8(BUNDLE_JS).expect("bundle is utf-8");
        let head = js
            .split_once("{ class: \"catalog-list image-builds\" }")
            .expect("viewImages build table")
            .1;
        assert_ladder_matches("table.image-builds", head);
    }

    /// `head` starts at a table's thead; its h("th") run up to the tbody must
    /// have one column per nth-child width `table` sets, summing to 100.
    fn assert_ladder_matches(table: &str, head: &str) {
        let css = std::str::from_utf8(STYLE_CSS).expect("css is utf-8");
        let widths: Vec<u32> = css
            .lines()
            .filter(|l| l.starts_with(&format!("{table} th:nth-child")))
            .filter_map(|l| {
                let at = l.find("width: ")? + 7;
                l[at..].split('%').next()?.trim().parse().ok()
            })
            .collect();
        assert!(!widths.is_empty(), "no {table} width ladder in style.css");

        let head = head.split_once("\"tbody\"").expect("thead is followed by tbody").0;
        let ths = head.matches("h(\"th\"").count();
        assert_eq!(
            ths,
            widths.len(),
            "{table} has {ths} columns but style.css sizes {}; \
             extend the nth-child ladder in style.css",
            widths.len()
        );
        assert_eq!(
            widths.iter().sum::<u32>(),
            100,
            "{table} column widths must sum to 100 (fixed layout), got {widths:?}"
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
