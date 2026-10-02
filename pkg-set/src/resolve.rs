use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::model::{Member, parse_member};
use crate::parse::{SetEntry, SetsJson};

/// Bounds `+ref` nesting so a hostile sets.json cannot overflow the stack.
pub const MAX_SET_DEPTH: usize = 64;

/// Every set unioned across a repo chain; what the client resolves `+name` against.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedSets {
    sets: BTreeMap<String, SetEntry>,
}

impl MergedSets {
    /// `chain` is highest-precedence first. Unlike pins, same-named sets are contributors, not alternatives.
    pub fn union_chain(chain: &[SetsJson]) -> Self {
        let mut merged: BTreeMap<String, SetEntry> = BTreeMap::new();
        for repo in chain {
            for (name, entry) in &repo.sets {
                let slot = merged.entry(name.clone()).or_insert_with(|| SetEntry {
                    description: None,
                    members: Vec::new(),
                });
                if slot.description.is_none() {
                    slot.description = entry.description.clone();
                }
                for m in &entry.members {
                    if !slot.members.contains(m) {
                        slot.members.push(m.clone());
                    }
                }
            }
        }
        Self { sets: merged }
    }

    pub fn contains(&self, name: &str) -> bool {
        self.sets.contains_key(name)
    }

    pub fn get(&self, name: &str) -> Option<&SetEntry> {
        self.sets.get(name)
    }

    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.sets.keys().map(String::as_str)
    }

    /// Flat, deduped, depth-first order; package members are kept verbatim.
    pub fn expand(&self, name: &str) -> Result<Vec<String>, Error> {
        if !self.sets.contains_key(name) {
            return Err(Error::UnknownSet(name.to_string()));
        }
        let mut out = Vec::new();
        let mut seen_pkgs = BTreeSet::new();
        let mut stack = Vec::new();
        let mut done = BTreeMap::new();
        self.walk(name, &mut stack, &mut done, &mut out, &mut seen_pkgs)?;
        Ok(out)
    }

    /// Returns the height of `name`: the deepest nesting below it, itself included.
    fn walk(
        &self,
        name: &str,
        stack: &mut Vec<String>,
        done: &mut BTreeMap<String, usize>,
        out: &mut Vec<String>,
        seen_pkgs: &mut BTreeSet<String>,
    ) -> Result<usize, Error> {
        if let Some(&height) = done.get(name) {
            check_depth(stack, name, height)?;
            return Ok(height);
        }
        not_on_stack(stack, name)?;
        let entry = match self.sets.get(name) {
            Some(e) => e,
            None => {
                let from = stack.last().cloned().unwrap_or_default();
                return Err(Error::UnknownNestedSet {
                    from,
                    referenced: name.to_string(),
                });
            }
        };
        check_depth(stack, name, 1)?;
        stack.push(name.to_string());
        let mut height = 1;
        for raw in &entry.members {
            match parse_member(raw, name)? {
                // `vim` and `vim/minimal` are different selections.
                Member::Package { .. } => {
                    if seen_pkgs.insert(raw.clone()) {
                        out.push(raw.clone());
                    }
                }
                Member::Set(child) => {
                    let below = self.walk(&child, stack, done, out, seen_pkgs)?;
                    height = height.max(below + 1);
                }
            }
        }
        stack.pop();
        done.insert(name.to_string(), height);
        Ok(height)
    }

    /// For registry load: an unknown nested ref is a leaf, since it may be defined elsewhere in the chain.
    pub fn check_cycles(&self) -> Result<(), Error> {
        let mut done = BTreeMap::new();
        for name in self.sets.keys() {
            let mut stack = Vec::new();
            self.walk_cycles(name, &mut stack, &mut done)?;
        }
        Ok(())
    }

    fn walk_cycles(
        &self,
        name: &str,
        stack: &mut Vec<String>,
        done: &mut BTreeMap<String, usize>,
    ) -> Result<usize, Error> {
        if let Some(&height) = done.get(name) {
            check_depth(stack, name, height)?;
            return Ok(height);
        }
        not_on_stack(stack, name)?;
        let Some(entry) = self.sets.get(name) else {
            return Ok(0); // unknown nested ref: a leaf here, resolved elsewhere
        };
        check_depth(stack, name, 1)?;
        stack.push(name.to_string());
        let mut height = 1;
        for raw in &entry.members {
            if let Member::Set(child) = parse_member(raw, name)? {
                let below = self.walk_cycles(&child, stack, done)?;
                height = height.max(below + 1);
            }
        }
        stack.pop();
        done.insert(name.to_string(), height);
        Ok(height)
    }
}

/// Memoized heights keep a diamond's second path from slipping under the cap.
fn check_depth(stack: &[String], name: &str, height: usize) -> Result<(), Error> {
    if stack.len() + height <= MAX_SET_DEPTH {
        return Ok(());
    }
    Err(Error::SetTooDeep {
        root: stack.first().map_or(name, String::as_str).to_string(),
        set: name.to_string(),
        limit: MAX_SET_DEPTH,
    })
}

fn not_on_stack(stack: &[String], name: &str) -> Result<(), Error> {
    if !stack.iter().any(|s| s == name) {
        return Ok(());
    }
    let mut path: Vec<String> = stack.iter().map(|s| format!("+{s}")).collect();
    path.push(format!("+{name}"));
    Err(Error::Cycle(path.join(" -> ")))
}

/// Set names that are also package names, in `set_names` order.
pub fn collisions<'a>(
    set_names: impl IntoIterator<Item = &'a str>,
    package_names: &BTreeSet<String>,
) -> Vec<String> {
    set_names
        .into_iter()
        .filter(|n| package_names.contains(*n))
        .map(str::to_string)
        .collect()
}
