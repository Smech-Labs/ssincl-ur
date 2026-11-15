//! Compositions and closure images (docs/design/image-store.md, "Closure
//! images"). The rules are [`crate::closure_images`]'s; these only unpack
//! arguments and find the dispatcher.

use serde_json::Value;

use super::Context;
use crate::closure_images::{self, ComposeService, Refusal};

fn arg<'a>(a: &'a Value, key: &str) -> Result<&'a str, String> {
    a.get(key).and_then(Value::as_str).ok_or_else(|| format!("missing string argument {key:?}"))
}

fn dirs(ctx: &Context<'_>) -> Result<crate::layout::DataDirs, String> {
    ctx.data_dirs.clone().ok_or_else(|| "closure images need a data dir".to_string())
}

fn dispatcher<'c>(ctx: &'c Context<'_>) -> Result<&'c dyn ComposeService, String> {
    ctx.dispatcher
        .as_ref()
        .map(|d| &d.client as &dyn ComposeService)
        .ok_or_else(|| "designer-mcp was started without a dispatcher".to_string())
}

fn answer(r: Result<Value, Refusal>) -> Result<Value, String> {
    r.map_err(|e| e.message)
}

pub(crate) fn tool_composition_list(ctx: &Context<'_>, _a: &Value) -> Result<Value, String> {
    answer(closure_images::compositions(dispatcher(ctx)?))
}

pub(crate) fn tool_composition_inspect(ctx: &Context<'_>, a: &Value) -> Result<Value, String> {
    answer(closure_images::composition(dispatcher(ctx)?, arg(a, "name")?))
}

pub(crate) fn tool_closure_compose(ctx: &Context<'_>, a: &Value) -> Result<Value, String> {
    answer(closure_images::compose(
        &dirs(ctx)?,
        ctx.journal,
        &ctx.registry_set,
        dispatcher(ctx)?,
        arg(a, "name")?,
        arg(a, "composition")?,
        a.get("patch").and_then(Value::as_str),
    ))
}

pub(crate) fn tool_compose_log_tail(ctx: &Context<'_>, a: &Value) -> Result<Value, String> {
    let bytes = a.get("bytes").and_then(|v| v.as_u64().or_else(|| v.as_str()?.parse().ok()));
    answer(closure_images::compose_log(dispatcher(ctx)?, arg(a, "run_id")?, bytes))
}

pub(crate) fn tool_closure_images(ctx: &Context<'_>, a: &Value) -> Result<Value, String> {
    answer(closure_images::list(
        &dirs(ctx)?,
        ctx.journal,
        &ctx.registry_set,
        arg(a, "name")?,
        ctx.closure_images_url.as_deref(),
    ))
}

pub(crate) fn tool_closure_image_inspect(ctx: &Context<'_>, a: &Value) -> Result<Value, String> {
    answer(closure_images::inspect(
        &dirs(ctx)?,
        ctx.journal,
        arg(a, "name")?,
        arg(a, "composition")?,
        arg(a, "build_id")?,
        ctx.closure_images_url.as_deref(),
        &closure_images::ClosureView::new(
            a.get("full").and_then(Value::as_bool).unwrap_or(false),
            a.get("packages").and_then(Value::as_str),
        ),
    ))
}

pub(crate) fn tool_closure_images_gc(ctx: &Context<'_>, a: &Value) -> Result<Value, String> {
    let keep = match a.get("keep") {
        None | Some(Value::Null) => None,
        Some(v) => Some(
            v.as_u64()
                .and_then(|k| u32::try_from(k).ok())
                .ok_or_else(|| "keep must be a non-negative integer".to_string())?,
        ),
    };
    answer(closure_images::gc(
        &dirs(ctx)?,
        ctx.journal,
        dispatcher(ctx)?,
        arg(a, "name")?,
        a.get("composition").and_then(Value::as_str),
        a.get("build_id").and_then(Value::as_str),
        keep,
    ))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::mcp::test_support::*;

    #[test]
    fn closure_images_and_inspect_read_the_closure_store() {
        let j = fresh();
        seed_closure(&j, "gnome");
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        let b = ctx.data_dirs.as_ref().unwrap().closure_images("gnome").join("live-usb/builds/j-1");
        std::fs::create_dir_all(&b).unwrap();
        std::fs::write(b.join("image.json"), r#"{"build_id":"j-1","artifact":"live-usb.img","total_bytes":3}"#)
            .unwrap();

        let list = payload(&call_with_ctx(&ctx, "closure_images", json!({ "name": "gnome" })));
        assert_eq!(list["compositions"][0]["builds"][0]["build_id"], "j-1");
        let one = payload(&call_with_ctx(
            &ctx,
            "closure_image_inspect",
            json!({ "name": "gnome", "composition": "live-usb", "build_id": "j-1" }),
        ));
        assert_eq!(one["manifest"]["total_bytes"], 3);
    }

    #[test]
    fn dispatcher_tools_say_when_there_is_no_dispatcher() {
        let j = fresh();
        seed_closure(&j, "gnome");
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        for (tool, args) in [
            ("composition_list", json!({})),
            ("composition_inspect", json!({ "name": "live-usb" })),
            ("closure_compose", json!({ "name": "gnome", "composition": "live-usb" })),
            ("compose_log_tail", json!({ "run_id": "01RUN" })),
            ("closure_images_gc", json!({ "name": "gnome", "keep": 0 })),
        ] {
            let v = call_with_ctx(&ctx, tool, args);
            assert!(tool_text(&v).contains("without a dispatcher"), "{tool}: {v}");
        }
        let v = call_with_ctx(&ctx, "closure_images_gc", json!({ "name": "gnome", "keep": -1 }));
        assert!(tool_text(&v).contains("non-negative"), "{v}");
    }

    /// T5 (review 2026-10-27): a missing argument and a context without a
    /// data dir are named, not panicked on.
    #[test]
    fn image_tools_name_a_missing_argument_and_data_dir() {
        let j = fresh();
        seed_closure(&j, "gnome");
        let v = call(&j, "closure_images", json!({ "name": "gnome" }));
        assert!(tool_text(&v).contains("need a data dir"), "{v}");
        let tmp = tempfile::tempdir().unwrap();
        let ctx = submit_ctx(&j, tmp.path());
        for (tool, key) in [("closure_images", "name"), ("closure_image_inspect", "build_id")] {
            let args = json!({ "name": "gnome", "composition": "live-usb" });
            let args = if key == "name" { json!({}) } else { args };
            let v = call_with_ctx(&ctx, tool, args);
            assert!(tool_text(&v).contains(&format!("missing string argument {key:?}")), "{tool}: {v}");
        }
    }
}
