//! `recipe_lint`: the read-only recipe linter.

use serde_json::{Value, json};

use super::opt_arg_string;

/// A recipe `path` names either its directory or its recipe.toml; returns (recipe.toml, dir).
pub(crate) fn resolve_recipe_path(p: &std::path::Path) -> (std::path::PathBuf, std::path::PathBuf) {
    if p.is_dir() {
        (p.join("recipe.toml"), p.to_path_buf())
    } else {
        let dir = p.parent().map(std::path::Path::to_path_buf).unwrap_or_else(|| ".".into());
        (p.to_path_buf(), dir)
    }
}

/// Lint one recipe given as `text` or `path`; never writes.
pub(super) fn tool_recipe_lint(args: &Value) -> Result<Value, String> {
    // Only `path` input has a directory for the sidecar checks to read.
    let (src, source, dir) = match (opt_arg_string(args, "text"), opt_arg_string(args, "path")) {
        (Some(t), None) => (t, "text".to_string(), None),
        (None, Some(p)) => {
            let (file, dir) = resolve_recipe_path(std::path::Path::new(&p));
            let s = std::fs::read_to_string(&file)
                .map_err(|e| format!("read {}: {e}", file.display()))?;
            (s, file.display().to_string(), Some(dir))
        }
        (Some(_), Some(_)) => {
            return Err("provide exactly one of 'text' or 'path', not both".to_string());
        }
        (None, None) => return Err("provide one of 'text' or 'path'".to_string()),
    };
    let report = crate::recipe_fmt::lint_recipe(&src).map_err(|e| e.to_string())?;
    let canonical = crate::recipe_fmt::format_recipe(&src).map_err(|e| e.to_string())?;
    let mut result = json!({
        "source": source,
        "clean": report.clean,
        "diff": report.diff,
        "canonical": canonical,
    });
    if let Some(dir) = dir {
        let diags = crate::recipe_lint::lint_recipe_dir(&dir).map_err(|e| e.to_string())?;
        let lint_clean = !diags.iter().any(|d| d.is_error());
        let arr: Vec<Value> = diags
            .iter()
            .map(|d| {
                json!({
                    "severity": d.severity.as_str(),
                    "code": d.code,
                    "message": d.message,
                })
            })
            .collect();
        result["diagnostics"] = json!(arr);
        result["lint_clean"] = json!(lint_clean);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use crate::mcp::test_support::*;

    #[test]
    fn recipe_lint_text_reports_drift_and_canonical() {
        let j = fresh();
        let noncanonical = "[recipe]\ndescription = \"d\"\nname        = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n\n[build_deps]\nneeded = [\"a\", \"b\"]\n";
        let v = call(&j, "recipe_lint", json!({ "text": noncanonical }));
        assert_eq!(v["result"]["isError"], json!(false));
        let p = payload(&v);
        assert_eq!(p["source"], json!("text"));
        assert_eq!(p["clean"], json!(false));
        assert!(p["diff"].as_str().unwrap().contains("+name = \"n\""), "{p}");
        let canonical = p["canonical"].as_str().unwrap();
        assert!(canonical.starts_with("[recipe]\nname = \"n\""), "{canonical}");
        assert!(canonical.contains("needed = [\n    \"a\",\n    \"b\",\n]"), "{canonical}");
    }

    #[test]
    fn recipe_lint_text_clean_on_canonical() {
        let j = fresh();
        let canonical = crate::recipe_fmt::format_recipe(
            "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n",
        )
        .unwrap();
        let v = call(&j, "recipe_lint", json!({ "text": canonical }));
        let p = payload(&v);
        assert_eq!(p["clean"], json!(true));
        assert_eq!(p["diff"], json!(""));
    }

    #[test]
    fn recipe_lint_requires_exactly_one_input() {
        let j = fresh();
        let neither = call(&j, "recipe_lint", json!({}));
        assert_eq!(neither["result"]["isError"], json!(true));
        let both = call(&j, "recipe_lint", json!({ "text": "x", "path": "y" }));
        assert_eq!(both["result"]["isError"], json!(true));
    }

    #[test]
    fn recipe_lint_path_reads_file() {
        let j = fresh();
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("recipe.toml");
        std::fs::write(
            &p,
            "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\ndescription = \"a thing that does things\"\nhomepage = \"https://x/\"\nlicense_hint = \"MIT\"\n",
        )
        .unwrap();
        // Pass the directory; the tool resolves recipe.toml within.
        let v = call(&j, "recipe_lint", json!({ "path": dir.path().to_str().unwrap() }));
        let payload = payload(&v);
        assert_eq!(payload["clean"], json!(true));
        assert!(payload["source"].as_str().unwrap().ends_with("recipe.toml"));
        // path input also carries the semantic lint; this recipe is clean.
        assert_eq!(payload["lint_clean"], json!(true));
        assert_eq!(payload["diagnostics"], json!([]));
    }

    #[test]
    fn recipe_lint_path_surfaces_diagnostics() {
        let j = fresh();
        let dir = tempfile::tempdir().unwrap();
        // Canonical format, but names a patch blob that is absent ->
        // a patch-missing ERROR diagnostic, lint_clean = false.
        std::fs::write(
            dir.path().join("recipe.toml"),
            "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\ndescription = \"a thing that does things\"\nhomepage = \"https://x/\"\nlicense_hint = \"MIT\"\n\n[[source]]\npath = \"source\"\n\n[[patch]]\nfile = \"0001-x.patch\"\nstrip = 1\nstage = \"build\"\n",
        )
        .unwrap();
        let v = call(&j, "recipe_lint", json!({ "path": dir.path().to_str().unwrap() }));
        let p = payload(&v);
        assert_eq!(p["clean"], json!(true)); // format is canonical
        assert_eq!(p["lint_clean"], json!(false)); // but a lint error
        let diags = p["diagnostics"].as_array().unwrap();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0]["code"], json!("patch-missing"));
        assert_eq!(diags[0]["severity"], json!("error"));
    }

    #[test]
    fn recipe_lint_text_has_no_diagnostics_field() {
        let j = fresh();
        let v = call(
            &j,
            "recipe_lint",
            json!({ "text": "[recipe]\nname = \"n\"\nversion = \"1\"\nrelease = 1\nlicense_hint = \"L\"\n" }),
        );
        let p = payload(&v);
        // text input has no directory, so cross-file lint is not run.
        assert!(p.get("diagnostics").is_none(), "{p}");
        assert!(p.get("lint_clean").is_none(), "{p}");
    }

}
