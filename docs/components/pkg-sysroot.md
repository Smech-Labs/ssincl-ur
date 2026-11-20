# pkg-sysroot

**Layer:** Build
**Sizing:** S (~2 weeks)
**Status:** Implementing (~65%); consumed by the dispatcher's worker pipeline

## Purpose

Assemble a sysroot tree from one or more stage repos. Given a list of
packages to install, populate a target directory with the union of those
packages' files, verifying every file's sha256 against its manifest before
committing it.

This is the crate that turns "a resolved list of N-V-Rs" into "a directory
`pkg-build` can pivot a sandbox into". It is deliberately the narrow half of
that job: it does not decide *which* packages belong in the sysroot, only how
to materialize a list it is handed.

## Position in architecture

- **Depends on:** pkg-format (manifest parsing), pkg-payload (the verifying
  extractor), pkg-resolve (version comparison), repo-layout (stage-repo
  paths).
- **Depended on by:** dispatcher (`worker_pipeline`'s two-pass sysroot
  assembly).

## Stage repo layout

The layout the dispatcher's `FilesystemPublisher` writes:

```
<root>/data/<sha[0:2]>/<sha[2:4]>/<sha>              content-addressed payloads
<root>/pkgs/<name>/<subpkg>/<v>/<r>/<arch>/pkg-meta  name-addressed manifests
```

## Public API surface

```rust
pub struct AssembleRequest<'a> {
    /// Stage repos to search, in priority order. Each install name is
    /// looked up in `stage_repos[0]` first, falling through on a miss.
    /// The canonical chain is `[stage-dev, stage0]`: the dev registry's
    /// own builds win, everything else falls through to the bootstrap
    /// seed.
    pub stage_repos: &'a [&'a Path],

    /// Packages to install: `"name/subpkg"` as given, or a bare `"name"`
    /// expanded by `context`.
    pub install: &'a [String],

    /// What a bare name is in the sysroot for (see "Bare names" below).
    pub context: Context,

    /// Named-pointer version pins, keyed by package name. A pin binds
    /// every subpackage of that name to one `(version, release)`.
    pub pins: &'a BTreeMap<String, (String, u32)>,

    /// Soft-pin mode. `false` (closure / scratch default): a pin matched
    /// nowhere is a hard `PackageNotFound` -- the named build is
    /// required. `true` (canonical registry builds): a pin matched
    /// nowhere falls back to max-over-available, so a bootstrap dep
    /// whose registry N-V-R is not built yet still resolves from the
    /// prior stage. When the named build *is* present it wins over any
    /// higher one in both modes.
    pub soft_pins: bool,

    /// Target directory. Created if absent; pre-existing files are
    /// preserved, so clearing it is the caller's job.
    pub sysroot: &'a Path,
}

pub fn assemble(req: &AssembleRequest<'_>) -> Result<AssembleSummary, Error>;

/// What a bare name is for. `Host`: a tool the build runs (floor
/// `[floor].base`, `host_only`, probe tools) -- stages `HOST_SUBPKGS`.
/// `Build`: a dependency it compiles or links against
/// (`[build_deps].needed`) -- stages every build-relevant subpackage.
pub enum Context { Host, Build }
pub const HOST_SUBPKGS: &[&str] = &["bin", "data", "lib"];
pub fn is_build_relevant_subpkg(subpkg: &str) -> bool;

/// Expand names under `ctx` the way assembly resolves them: an explicit
/// `name/subpkg` passes through; a bare name becomes every subpackage
/// `ctx` keeps from its owning repo (first chain member carrying it at its
/// pin), at one coherent build. Under soft pins, a pin no repo carries
/// falls back to the newest build in the first repo carrying the name.
/// For callers that need the specs before assembling (fetch-on-demand,
/// floor cache keys, pin-unbacked checks).
pub fn expand(names: &[String], ctx: Context, repos: &[&Path],
              pins: &BTreeMap<String, (String, u32)>, soft: bool)
    -> Result<Vec<String>, Error>;

/// `expand`, also returning the leaves each bare name's owning repo holds
/// that the chosen build left out. The library prints nothing; logging
/// `skipped` (each has a Display), and how often, is the caller's choice.
pub fn expand_reporting(names: &[String], ctx: Context, repos: &[&Path],
                        pins: &BTreeMap<String, (String, u32)>, soft: bool)
    -> Result<Expansion, Error>;
pub struct Expansion { pub specs: Vec<String>, pub skipped: Vec<Skipped> }
pub enum Skipped {
    Stale { name: String, subpkg: String, last: (String, u32), build: (String, u32) },
    StaleLangs { name: String, langs: Vec<String>, last: (String, u32), build: (String, u32) },
    Undecodable { dir: PathBuf, reason: String },
}

/// The repo walks `expand` is built on, shared with the dispatcher's
/// candidate index: the subpackages of `name` at one build (pinned, else
/// newest), the newest build, and the sole build (never a computed max).
pub fn subpackages_of(repo: &Path, name: &str, pin: Option<&(String, u32)>)
    -> Result<Vec<String>, Error>;

/// The pkg-config closure (docs/design/dependency-kinds.md), shared by the
/// farm worker and `pkg build` so both stage the same sysroot.
/// `is_pkgconfig_dep` tells a `pkgconfig:<module>` build-dep from a package
/// name. `inherited_pkgconfig_reqs` is the `pkgconfig:` requires of
/// `declared` (the recipe's own build deps only) that nothing in `staged`
/// provides. `pkgconfig_closure` resolves `reqs` in `ResolveMode::SysBuild`
/// over `index` (consumed: a synthetic goal is inserted) and returns every
/// provider to stage beyond `staged`; an unprovided module is
/// `Error::PkgconfigClosure`.
pub fn is_pkgconfig_dep(name: &str) -> bool;
pub fn inherited_pkgconfig_reqs(declared: &[Manifest], staged: &[Manifest]) -> Vec<String>;
pub fn pkgconfig_closure(index: RepoIndex, staged: &[Manifest], reqs: &[String])
    -> Result<Vec<PackageId>, Error>;
pub fn max_available_nvr(repo: &Path, name: &str) -> Result<Option<(String, u32)>, Error>;
pub fn sole_unpinned_nvr(repo: &Path, name: &str) -> Result<Option<(String, u32)>, Error>;

/// Like `assemble`, but does not apply the manifest-declared directory
/// modes. The pending list is returned for the caller to apply later.
///
/// Exists for callers that assemble into one sysroot in several passes.
/// Without it, pass N's chmod locks down a restrictive directory that
/// pass N+1 still needs to write into -- the canonical case is stage0's
/// `filesystem` declaring `/usr/include` at 0555, followed by
/// `libxcrypt-devel` extracting `/usr/include/crypt.h`.
pub fn assemble_deferred_dir_chmod(
    req: &AssembleRequest<'_>,
) -> Result<(AssembleSummary, Vec<(PathBuf, u32)>), Error>;

pub fn apply_dir_chmod_pass(
    pending: &[(PathBuf, u32)],
    sysroot: &Path,
) -> Result<(), Error>;

pub struct AssembleSummary {
    pub installed: Vec<InstalledPackage>,
    pub bytes_extracted: u64,
}

pub struct InstalledPackage {
    pub name: String,
    pub subpkg: String,
    pub version: String,
    pub release: u32,
    pub arch: String,
    pub file_count: usize,
    /// Content key of the payload extracted. The replay key for
    /// buildroot attestation: two builds of the same N-V-R with
    /// different content carry different `payload_sha256`, so a
    /// name/N-V-R list cannot stand in for it.
    pub payload_sha256: String,
    /// SHA-256 of the source `pkg-meta` bytes. Pins the input's signed
    /// metadata, not just its payload bytes.
    pub manifest_sha256: String,
    /// Stage repo this package actually resolved from -- the first in
    /// the chain that owned it.
    pub origin: PathBuf,
}

pub enum Error {
    NotADirectory(PathBuf),
    NoStageRepos,                         // empty stage_repos list
    InvalidSpec(String),                  // no "/", or a name/subpkg segment that is not a safe path component
    ManifestMismatch { path: PathBuf, expected: String, found: String },
    PackageNotFound { name: String, subpkg: String, root: PathBuf },
    PackageDirEmpty { name: String, subpkg: String, dir: PathBuf },
    PayloadMissing { path: PathBuf },
    Read { path: PathBuf, source: io::Error },
    Parse { path: PathBuf, source: pkg_format::Error },
    Extract(Box<ExtractFailure>),
    ChmodPass { sysroot: PathBuf, source: pkg_payload::Error },  // deferred directory chmod pass
    PathConflict { path: String, first: String, second: String },
    Io(io::Error),
}
```

`ManifestMismatch` is a pkg-meta whose declared name/subpkg is not the
one the request resolved. `PathConflict` is two packages in one install
set shipping the same path with different content: extraction order would
otherwise pick the winner, so the sysroot would vary run to run.

## Bare names

The same package name stages different subpackages depending on what it is
in the build for, so a bare name always expands under a `Context`:

| Context | Comes from | A bare name stages |
|---|---|---|
| `Host` | `[floor].base`, `host_only`, probe tools: tools the build runs | `bin`, `data`, `lib` -- never `dev` |
| `Build` | `[build_deps].needed`: what it compiles or links against | every build-relevant subpackage: all but `debug`, `debugsrc`, `source`, `mod`, `man`, `info`, `doc`, `lang`, `lang/*` |

There is no `main` subpackage any more and no context-free default. An
explicit `name/subpkg` is always taken as written, which is how a host
entry opts into a compile-time bit (`glibc/dev` in the floor). A bare name
no repo in the chain carries is `PackageNotFound` at assembly; `expand`
returns nothing for it and leaves the warn-or-fail choice to the caller.

## Key invariants

- **Every extracted file is verified.** Extraction goes through
  `pkg-payload`'s verifying reader, which checks each file's sha256 against
  the manifest's `[[files]]` entry before committing it (tmp+rename), and
  refuses to follow symlinks while extracting.
- **A named pin wins over a higher N-V-R.** This is the build-time
  realization of the named-pointer rule in
  [`../design/downgrades.md`](../design/downgrades.md) and
  [`../design/closure-resolution.md`](../design/closure-resolution.md): a
  superseded higher N-V-R left on disk is never silently chosen over the
  named one.
- **Repo ownership is decided once per name, not per subpackage.** A
  subpackage the owning repo lacks is a hard miss, not a fall-through to a
  lower repo. Otherwise one package could be assembled from two repos at two
  different builds -- reachable in practice whenever two repos publish the
  same N-V-R with differing subpackage sets.
- **A partial sysroot is untrusted.** A failure mid-assembly leaves
  already-installed packages in place; the caller must treat the directory as
  unusable rather than retry into it.

## Out of scope

Deliberate non-goals, each belonging to a neighbouring crate:

- **Closure expansion.** Callers pass an explicit list. Transitive
  `[deps.requires]` walking is `pkg-resolve`'s job.
- **Conflict resolution.** Two packages in one install set may share a
  path only as directories or with identical content (bytes and mode, or
  symlink target). Any other overlap fails assembly with `PathConflict`
  naming both packages, before extraction starts -- the four extraction
  workers would otherwise race for it. Merging conflicting files is not
  this crate's job.
- **Version *selection* beyond pins.** Multi-version stage repos take the
  max over available, or the pin when one is given.

## Test requirements

- **Unit:** repo-chain fall-through, pin resolution in both soft and hard
  modes, subpackage ownership, the deferred-chmod split.
- **Integration:** assemble a multi-package sysroot from a synthetic stage
  repo and verify file contents, modes, and the summary's hashes.
- **Failure modes:** missing payload, malformed manifest, a pin matched
  nowhere -- each surfaces as its own `Error` variant, never a partial
  success.

## Acceptance criteria for MVP

- [x] Assembles a sysroot from a stage-repo chain with correct precedence.
- [x] Every file verified against its manifest sha256 before commit.
- [x] Named pins bind every subpackage of a name to one `(version, release)`.
- [x] Deferred directory chmod supports multi-pass assembly into one sysroot.
- [ ] Coverage >=90%.
- [ ] Closure expansion via pkg-resolve once stage repos carry real Requires.
