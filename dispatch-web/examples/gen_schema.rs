//! Regenerate `contrib/recipe-schema.json` from autobuilder-core's
//! recipe.toml parser structs. Run via `make schema`. The checked-in
//! asset is what the SPA serves at `/recipe-schema.json`; the
//! `recipe_schema_asset_matches_source` test fails CI if it drifts.

fn main() {
    let schema = autobuilder_core::recipe_schema_json();
    let pretty = serde_json::to_string_pretty(&schema).expect("schema to json");
    let out = concat!(env!("CARGO_MANIFEST_DIR"), "/contrib/recipe-schema.json");
    std::fs::write(out, format!("{pretty}\n")).expect("write recipe-schema.json");
    println!("wrote {out}");
}
