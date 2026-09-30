use std::collections::{BTreeMap, BTreeSet};

use crate::error::Error;
use crate::model::{Member, parse_member};
use crate::parse::{SetEntry, SetsJson};

/// The chain-wide merged view of every set, unioned across repos.
///
/// This is the object the client resolves `+name` against. It is produced
/// once per chain from the ordered per-repo `sets.json` files and is
/// version-blind: it names members, never N-V-Rs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MergedSets {
    sets: BTreeMap<String, SetEntry>,
}

impl MergedSets {
    /// Union same-named sets across the chain. `chain` is highest-precedence
    /// first (the same order the pins chain uses).
    ///
    /// - members: union, order-stable, deduped -- higher-precedence repos'
    ///   members come first, then each lower repo's new members in order.
    /// - description: the highest-precedence repo that carries one wins.
    ///
    /// This is the deliberate inverse of the pin shadow rule: two repos
    /// defining `+dev-tools` are contributors, not alternatives. See
    /// docs/design/package-sets.md "Cross-registry resolution".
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

    /// Expand `+name` to a flat, deduped, order-stable list of **package
    /// members** (`gcc`, or the narrowed `vim/minimal`), resolving nested
    /// `+set` references depth-first.
    ///
    /// Version-blind: the result feeds the pins chain / pkg-resolve, which
    /// is where versions enter. An unknown top-level set is `UnknownSet`; an
    /// unknown nested reference is `UnknownNestedSet`; a reference loop is
    /// `Cycle`.
    pub fn expand(&self, name: &str) -> Result<Vec<String>, Error> {
        if !self.sets.contains_key(name) {
            return Err(Error::UnknownSet(name.to_string()));
        }
        let mut out = Vec::new();
        let mut seen_pkgs = BTreeSet::new();
        let mut stack = Vec::new();
        let mut done = BTreeSet::new();
        self.walk(name, &mut stack, &mut done, &mut out, &mut seen_pkgs)?;
        Ok(out)
    }

    fn walk(
        &self,
        name: &str,
        stack: &mut Vec<String>,
        done: &mut BTreeSet<String>,
        out: &mut Vec<String>,
        seen_pkgs: &mut BTreeSet<String>,
    ) -> Result<(), Error> {
        if done.contains(name) {
            return Ok(());
        }
        if stack.iter().any(|s| s == name) {
            let mut path: Vec<String> = stack.iter().map(|s| format!("+{s}")).collect();
            path.push(format!("+{name}"));
            return Err(Error::Cycle(path.join(" -> ")));
        }
        // Present by construction on the top call; a nested miss is the
        // caller-facing UnknownNestedSet.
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
        stack.push(name.to_string());
        for raw in &entry.members {
            match parse_member(raw, name)? {
                // Verbatim: `vim` and `vim/minimal` are different selections,
                // and the coordinate is what the client's spec pipeline takes.
                Member::Package { .. } => {
                    if seen_pkgs.insert(raw.clone()) {
                        out.push(raw.clone());
                    }
                }
                Member::Set(child) => self.walk(&child, stack, done, out, seen_pkgs)?,
            }
        }
        stack.pop();
        done.insert(name.to_string());
        Ok(())
    }

    /// Validate the whole merged view: every set expands without a cycle and
    /// without a dangling nested reference. Use before publish / on a
    /// complete chain, where every nested reference must resolve.
    pub fn validate(&self) -> Result<(), Error> {
        for name in self.sets.keys() {
            self.expand(name)?;
        }
        Ok(())
    }

    /// Cycle-only validation, tolerant of nested references that resolve in
    /// another repo of the chain (cross-registry sets). Use at registry load,
    /// where only one registry's sets are visible: an unknown nested reference
    /// is a leaf here (it may be defined elsewhere in the chain), not an
    /// error, but a reference loop among locally-defined sets is always a
    /// defect. See docs/design/package-sets.md.
    pub fn check_cycles(&self) -> Result<(), Error> {
        let mut done = BTreeSet::new();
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
        done: &mut BTreeSet<String>,
    ) -> Result<(), Error> {
        if done.contains(name) {
            return Ok(());
        }
        if stack.iter().any(|s| s == name) {
            let mut path: Vec<String> = stack.iter().map(|s| format!("+{s}")).collect();
            path.push(format!("+{name}"));
            return Err(Error::Cycle(path.join(" -> ")));
        }
        let Some(entry) = self.sets.get(name) else {
            return Ok(()); // unknown nested ref: a leaf here, resolved elsewhere
        };
        stack.push(name.to_string());
        for raw in &entry.members {
            if let Member::Set(child) = parse_member(raw, name)? {
                self.walk_cycles(&child, stack, done)?;
            }
        }
        stack.pop();
        done.insert(name.to_string());
        Ok(())
    }
}

/// Set names that collide with a package name. A collision means `+x` and
/// `x` would denote two different things; the registry loader rejects it.
/// Order-stable in `set_names` iteration order.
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
