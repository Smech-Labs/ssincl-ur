# version-line

**Layer:** Autobuilder (shared library)
**Status:** Implemented; consumed by `autobuilder-cve`, `upstream-watcher` and `dispatch-web`. See [`STATUS.toml`](../../version-line/STATUS.toml).

## Purpose

Shared version primitives, so the crates that reason about upstream
versions agree on one meaning:

- a total-order comparator and OSV range match (`autobuilder-cve`'s CVE
  bounds);
- upstream tag normalization (`R_2_8_1` -> `2.8.1`) and its inverse;
- a Lua substrate over a `v` table for the per-recipe knobs that do not
  generalize: a **track predicate** (bump membership, `upstream-watcher`),
  a **transform** (version pack/unpack, e.g. sqlite's packed URL form) and
  a **line projection** (the release branch a version belongs to, for CVE
  tiering).

Not here: `upstream-watcher`'s own `Version`/`latest_of` ordering, which
treats rc and date tags as unorderable when picking "latest". That is a
different contract and stays local to that crate.

## Position in architecture

- **Depends on:** `pkg-lua` (the sealed Lua sandbox). No unsafe code
  (`#![forbid(unsafe_code)]`).
- **Depended on by:** `autobuilder-cve` (`compare`, `in_range`,
  `line_key`, `DEFAULT_LINE`, `validate` for a line override),
  `upstream-watcher` (`Track`, `normalize`, `TagTemplate`,
  `eval_transform`, `validate`), `dispatch-web` (`Track::parse` when an
  upstream row's track is edited).

## Public API surface

```rust
pub fn compare(a: &str, b: &str) -> Ordering;
pub fn in_range(version: &str, introduced: Option<&str>, fixed: Option<&str>) -> bool;

pub fn normalize(raw: &str) -> String;
pub struct TagTemplate { /* prefix, separator */ }
impl TagTemplate {
    pub fn parse(raw: &str) -> Option<(Self, String)>;   // (template, dotted)
    pub fn render(&self, dotted: &str) -> String;
}

pub fn validate(src: &str) -> Result<(), String>;      // compile-check, no run
pub fn eval_predicate(src: &str, raw: &str) -> Result<bool, String>;
pub fn eval_predicate_with(src: &str, raw: &str,
    published: &dyn Fn(&str) -> Result<String, String>) -> Result<bool, String>;
pub fn eval_transform(src: &str, input: &str) -> Result<String, String>;
pub fn eval_line(src: &str, raw: &str) -> Result<Vec<LineAtom>, String>;
pub fn pkg_refs(src: &str) -> Result<Vec<String>, String>;

pub struct Track { /* src, refs */ }
impl Track {
    pub fn parse(src: &str) -> Result<Self, String>;     // validate + pkg_refs
    pub fn pin_major(version: &str) -> Option<Track>;    // "return v.major == N"
    pub fn matches(&self, raw: &str) -> Result<bool, String>;
    pub fn matches_with(&self, raw: &str,
        published: &dyn Fn(&str) -> Result<String, String>) -> Result<bool, String>;
    pub fn references(&self) -> &[String];
    pub fn as_str(&self) -> &str;
}

pub enum LineAtom { Int(i64), Text(String) }
pub struct LineKey(pub Vec<LineAtom>);                 // Display: "3.5"
pub const DEFAULT_LINE: &str = "return v.major, v.minor";
pub fn line_key(version: &str, src: &str) -> Result<LineKey, String>;
```

## Order rules (`compare`)

- An RPM-style epoch prefix (`N:`, digits only, first `:`) is dropped.
- Components split on `.`, `-`, `_` and at every digit/letter boundary
  inside a component, so `10.3p1` tokenizes as `10 . 3 . p . 1`, the same
  as `10.3_p1`.
- The shorter side is padded with numeric zero (`1.0 == 1.0.0`).
- Numeric vs numeric compares numerically, text vs text lexically, and a
  numeric component outranks text: `1.0.0 > 1.0.0-alpha`.
- A digit run too long for `u64` is compared as text.
- No tag prefix is stripped; CVE inputs are already dotted versions.

`in_range` is the half-open OSV range `introduced <= version < fixed`.
An `introduced` of `None`, `"0"` or `""` is open below; a `fixed` of
`None` or `""` is open above. Because text always ranks as a pre-release,
a post-release such as `10.3p1` or `1.0.2a` sorts below its base and falls
outside a range introduced at that base; callers compensate.

## Tag normalization

`TagTemplate::parse` walks back from the trailing digit run over groups
joined by one consistent separator (`.` or `_`, each preceded by a digit).
What is left is the literal prefix (`v`, `openssl-`, `R_`, `libnl3_`). It
returns `None` when the tag does not end in a digit, or when the prefix
still contains a digit followed by `.`/`_` (the walk cut into a version,
so `1.11.0-rc1` does not read as version `1`). `render` puts a dotted
version back into the tag shape. `normalize` returns the dotted version or
the input unchanged, and keeps an OpenSSH-style glued `p<digits>` tail
verbatim, normalizing only the head.

## The `v` table contract

Every snippet runs in the `pkg-lua` sandbox (safe stdlib only; 8 MiB
memory cap, 200,000 instruction cap) after a preamble that binds `v` for
the normalized input:

- `v[1]`, `v[2]`, ... and `v.n` -- the leading integer components;
- `v.major`, `v.minor`, `v.patch` -- the first three, `nil` past the end;
- `v.raw` -- the normalized dotted string, as an escaped Lua literal
  (control bytes, including NUL, as `\ddd`).

The components stop at the first component that is not a plain integer,
or one past `i64`. This is a deliberate difference from `compare`'s
tokenizer: `10.3p1` has `v.major = 10` and no `v.minor`, while `compare`
sees four components. The snippet classifies one version; ordering stays
in `compare`.

A predicate may call `pkgversion("name")` for another recipe's published
version, returned as a table of the same shape. The argument must be a
string literal (`pkg_refs` rejects anything else), so the caller resolves
every name before the snippet runs and the sandbox never calls out. A
lookup that fails is an error carrying its reason; plain `eval_predicate`
binds a lookup that always fails.

## Key invariants

- **Snippets are pure.** Each is a function of its input version (and,
  for a predicate, the pre-resolved `pkgversion` names), so none can
  destabilize the shared ordering.
- **Errors surface, never skip.** A snippet that raises, exceeds a cap or
  returns nothing is an `Err`. A predicate that returns anything but a
  boolean is an error (no Lua truthiness: `return 0` does not mean "every
  version"). A transform must return a string or number.
- **Lines are an equivalence, not an order.** Two versions are on the same
  line iff their `LineKey`s are equal. `eval_line` trims trailing `nil`s
  (`return v.major, v.minor` on `"8"` is `[Int(8)]`) and rejects an empty
  result or an interior `nil`. The default projection is itself Lua, so a
  recipe override runs through the same path.
- **Validate at assignment.** `validate` compiles the snippet both as a
  function body and at chunk level, so a stray `end` cannot close the
  evaluation wrapper early; it does not run it.

## Testing

Unit tests per module (comparator order cases, tag corpus from the
2026-06-07 sweep, escaper, sandbox caps, track and line edge cases) and
proptest properties for `compare` and `normalize`.
