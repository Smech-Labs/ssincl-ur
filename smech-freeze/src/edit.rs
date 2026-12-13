//! Text-level recipe edits. They go through `toml_edit`, so comments, blank lines and key order of
//! everything they do not touch survive byte for byte.

use toml_edit::{Array, DocumentMut, Item, Table, value};

/// The pin to write into one `[[source]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pin {
    /// The `name` of the `[[source]]` this belongs to.
    pub source: String,
    /// One version per step.
    pub pin: Vec<String>,
    pub sha256: String,
}

fn rolling_tables(doc: &mut DocumentMut) -> Vec<(String, &mut Table)> {
    let mut out = Vec::new();
    if let Some(aot) = doc.get_mut("source").and_then(Item::as_array_of_tables_mut) {
        for t in aot.iter_mut() {
            let name = t.get("name").and_then(Item::as_str).unwrap_or_default().to_string();
            if let Some(r) = t.get_mut("rolling").and_then(Item::as_table_mut) {
                out.push((name, r));
            }
        }
    }
    out
}

/// Set a string value, keeping the spacing the old value had.
fn set_str(table: &mut Table, key: &str, text: &str) {
    let old = table.get(key).and_then(Item::as_value).map(|v| v.decor().clone());
    table[key] = value(text);
    if let (Some(old), Some(v)) = (old, table[key].as_value_mut()) {
        *v.decor_mut() = old;
    }
}

/// Write `pin` and `sha256` into the matching `[source.rolling]` tables and set `[recipe].version`.
/// Every pin must find its source, or nothing is changed.
pub fn apply_pins(text: &str, pins: &[Pin], version: &str) -> Result<String, String> {
    let mut doc: DocumentMut = text.parse().map_err(|e| format!("toml: {e}"))?;
    for p in pins {
        let tables = rolling_tables(&mut doc);
        if !tables.iter().any(|(n, _)| *n == p.source) {
            return Err(format!("source `{}` has no [source.rolling] table", p.source));
        }
    }
    for p in pins {
        for (name, t) in rolling_tables(&mut doc) {
            if name != p.source {
                continue;
            }
            let mut arr = Array::new();
            for v in &p.pin {
                arr.push(v.as_str());
            }
            t["pin"] = value(arr);
            t["sha256"] = value(p.sha256.as_str());
        }
    }
    let recipe = doc.get_mut("recipe").and_then(Item::as_table_mut).ok_or("no [recipe] table")?;
    set_str(recipe, "version", version);
    Ok(doc.to_string())
}

/// Remove `pin` and `sha256` from every `[source.rolling]` and set `[recipe].version` back to
/// `rolling`. Returns the new text and whether anything was removed.
pub fn remove_pins(text: &str) -> Result<(String, bool), String> {
    let mut doc: DocumentMut = text.parse().map_err(|e| format!("toml: {e}"))?;
    let mut removed = false;
    for (_, t) in rolling_tables(&mut doc) {
        removed |= t.remove("pin").is_some();
        removed |= t.remove("sha256").is_some();
    }
    if removed {
        let recipe = doc.get_mut("recipe").and_then(Item::as_table_mut).ok_or("no [recipe] table")?;
        set_str(recipe, "version", "rolling");
    }
    Ok((doc.to_string(), removed))
}
