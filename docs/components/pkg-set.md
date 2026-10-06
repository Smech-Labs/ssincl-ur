# pkg-set

**Layer:** Format & primitives
**Status:** MVP; API not stable. See [`STATUS.toml`](../../pkg-set/STATUS.toml).

## Purpose

The pure, version-blind core of package sets (`+name` selections):
parse a registry's `sets/<name>.toml`, carry a repo's
`metadata/sets.json`, union same-named sets across a repo chain, expand
`+name` to a flat member list, and check for cycles and name
collisions. Semantics are in
[`docs/design/package-sets.md`](../design/package-sets.md); it is one
shared crate so the publisher and the client cannot disagree about what
a set means.

No I/O, no repo access, no version or N-V-R knowledge: those belong to
the callers.

## Position in architecture

- **Depends on:** `pkg-format` (`check_name`, `check_subpkg` for member
  and set-name validation), `serde`, `serde_json`, `toml`, `thiserror`.
  No unsafe code.
- **Depended on by:** `autobuilder-deps` (registry-load validation),
  `repo-server` (emits `metadata/sets.json`), `pkg-cli` (`+name` on the
  command line), `compose-disk`, `dispatcher`, `dispatch-web`.

## Public API surface

```rust
pub fn parse_set_toml(doc: &str) -> Result<SetDef, Error>;
pub struct SetDef { pub name: String, pub description: Option<String>,
                    pub members: Vec<String> }        // members verbatim

pub struct SetsJson { pub sets: BTreeMap<String, SetEntry> }   // metadata/sets.json
pub struct SetEntry { pub description: Option<String>, pub members: Vec<String> }
impl SetsJson {
    pub fn from_defs(defs: impl IntoIterator<Item = SetDef>) -> Self;
    pub fn to_json(&self) -> Result<String, Error>;
    pub fn from_json(s: &str) -> Result<Self, Error>;
}

pub struct MergedSets { /* name -> SetEntry */ }
impl MergedSets {
    pub fn union_chain(chain: &[SetsJson]) -> Self;   // highest precedence first
    pub fn expand(&self, name: &str) -> Result<Vec<String>, Error>;
    pub fn check_cycles(&self) -> Result<(), Error>;
    pub fn contains(&self, name: &str) -> bool;
    pub fn get(&self, name: &str) -> Option<&SetEntry>;
    pub fn names(&self) -> impl Iterator<Item = &str>;
}
pub fn collisions<'a>(set_names: impl IntoIterator<Item = &'a str>,
                      package_names: &BTreeSet<String>) -> Vec<String>;

pub enum Member { Package { name: String, subpkg: Option<String> }, Set(String) }
pub fn parse_member(raw: &str, set: &str) -> Result<Member, Error>;
pub fn split_package_member(raw: &str) -> (&str, Option<&str>);  // at the first '/'
pub fn is_set_ref(spec: &str) -> bool;                 // "+name", non-empty
pub fn set_ref_name(spec: &str) -> Option<&str>;
pub const MAX_SET_DEPTH: usize = 64;
pub enum Error { /* Toml, Json, name/member/reference errors, UnknownSet,
                   UnknownNestedSet, Cycle, SetTooDeep, NameCollision */ }
```

## Key invariants

- **Names.** A set name follows the package-name rules and never
  carries the `+` sigil; `+` is worn only at the reference site.
- **Members are version-blind and chain-wide.** A member is `name`,
  `name/subpkg` (split at the first `/`, so a variant suffix stays with
  the subpkg: `coreutils/lang/af`), or a nested `+set`. A version
  (`=`), an `@repo` suffix, an empty coordinate (`vim/`, `/minimal`) or
  a name `pkg-format` refuses is an error. `parse_set_toml` checks every
  member at load and denies unknown TOML keys; `SetsJson::from_json`
  checks set names only, members wait for `expand`.
- **Union, not shadow.** `union_chain` merges same-named sets from every
  repo in the chain (the inverse of the pin rule): members order-stable
  and deduped, description from the highest-precedence repo that has
  one.
- **Expansion.** `expand` is depth-first, deduped, and emits package
  members verbatim, so `vim` and `vim/minimal` are distinct selections.
  It distinguishes `UnknownSet` (the root) from `UnknownNestedSet`, and
  reports a `Cycle` as the legible path `+a -> +b -> +a`.
- **Bounded.** Nesting deeper than `MAX_SET_DEPTH` is `SetTooDeep`, so a
  hostile `sets.json` cannot overflow the stack. Finished sets are
  memoized with their height, which keeps diamond graphs linear and
  stops a second path from slipping under the cap.
- **Registry load.** `check_cycles` is the cycle-and-depth check for one
  registry: an unknown nested reference is a leaf there, since another
  repo in the chain may define it. `collisions` lists set names that are
  also package names.

## Testing

`tests/sets.rs` (parse, union, expansion,
cycles, depth, collisions). Mutation testing: all viable mutants caught.
