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

// ---------------------------------------------------------------- spk/sources (deb822)

/// Lines of `spk/sources` grouped into paragraphs. Blank separator lines stay with the paragraph
/// that precedes them, so joining the paragraphs again gives the original text byte for byte.
fn paragraphs(text: &str) -> Vec<Vec<String>> {
    let mut out: Vec<Vec<String>> = Vec::new();
    for line in text.split_inclusive('\n') {
        let blank = line.trim().is_empty();
        match out.last_mut() {
            Some(cur) if blank || !cur.last().is_some_and(|l| l.trim().is_empty()) => cur.push(line.to_string()),
            _ => out.push(vec![line.to_string()]),
        }
    }
    out
}

fn field_of(line: &str) -> Option<&str> {
    if line.starts_with([' ', '\t', '#']) {
        return None;
    }
    line.split_once(':').map(|(k, _)| k.trim())
}

fn para_value(p: &[String], name: &str) -> Option<String> {
    p.iter().find_map(|l| {
        let k = field_of(l)?;
        k.eq_ignore_ascii_case(name).then(|| l.split_once(':').map(|(_, v)| v.trim().to_string()))?
    })
}

fn is_rolling(p: &[String]) -> bool {
    para_value(p, "Rolling-Url").is_some()
}

fn is_pin_field(l: &str) -> bool {
    field_of(l).is_some_and(|k| k.eq_ignore_ascii_case("Pin") || k.eq_ignore_ascii_case("Sha256"))
}

/// Add `Pin:` and `Sha256:` to the matching rolling paragraphs (replacing ones that are there).
pub fn apply_pins_spk(text: &str, pins: &[Pin]) -> Result<String, String> {
    let mut paras = paragraphs(text);
    for pin in pins {
        let Some(p) = paras.iter_mut().find(|p| is_rolling(p) && para_value(p, "Name").as_deref() == Some(pin.source.as_str())) else {
            return Err(format!("source `{}` has no rolling paragraph in spk/sources", pin.source));
        };
        p.retain(|l| !is_pin_field(l));
        // new fields go after the last non-blank line of the paragraph
        let at = p.iter().rposition(|l| !l.trim().is_empty()).map(|i| i + 1).unwrap_or(p.len());
        if at > 0 && !p[at - 1].ends_with('\n') {
            p[at - 1].push('\n');
        }
        p.insert(at, format!("Pin: {}\n", pin.pin.join(" ")));
        p.insert(at + 1, format!("Sha256: {}\n", pin.sha256));
    }
    Ok(paras.concat().concat())
}

/// Remove `Pin:` and `Sha256:` from every rolling paragraph; returns the text and whether it changed.
pub fn remove_pins_spk(text: &str) -> (String, bool) {
    let mut changed = false;
    let mut paras = paragraphs(text);
    for p in paras.iter_mut().filter(|p| is_rolling(p)) {
        let before = p.len();
        p.retain(|l| !is_pin_field(l));
        changed |= p.len() != before;
    }
    (paras.concat().concat(), changed)
}
