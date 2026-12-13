# SPK-DIR: the Debian-shaped `spk/` package directory

Status: design, branch `ssincl/spk-debian-workflow`, 2026-11-24. Replaces `recipe.toml`.

## Goal

A Debian packager opening an SSINCL package should recognize it. Every package source has a
`spk/` directory, as Debian has `debian/`, and Ur's own code reads it natively. This isn't a
converter on top of `recipe.toml`: `recipe.toml` goes away once everything is migrated (stage 4).

The in-memory model doesn't change. `autobuilder_core::recipe::RecipeToml` stays the single type
every crate consumes. Only the on-disk format and the code that reads and writes it change, so
the 19 crates that consume recipes keep working throughout.

## Layout

```
<package>/
  spk/
    control          deb822: source paragraph + one paragraph per binary package
    changelog        Debian changelog format; the top entry gives version and release
    copyright        DEP-5 (machine-readable copyright 1.0)
    sources          deb822: one paragraph per upstream source (URL + sha256)
    rules            deb822: build, check, env, rust, classify, permissions settings
    patches/
      series         quilt series file
      *.patch        DEP-3 headers
    watch            uscan-style, read by smech-upstream-watcher (stage 5)
    tests/control    autopkgtest format, run in the sandbox after install (stage 5)
```

All deb822 files use Debian's syntax:
- `Field: value`;
- continuation lines start with whitespace;
- ` .` marks an empty line inside a long description;
- paragraphs are separated by blank lines;
- `#` starts a comment line.

Field names are case-insensitive, as in Debian.

## spk/changelog

```
evolution-data-server (3.56.2-17) rolling; urgency=medium

  * Backport libical 4 API support.

 -- Smech <smech@smech.xyz>  Mon, 24 Nov 2026 21:00:00 +0200
```

- The top entry's `version-release` gives `RecipeHeader.version` and `.release`. Version is the
  part before the **last** `-`; release must be a `u32`.
- The package name must match `Source:` in `spk/control`.
- The distribution names the suite (`rolling`). Urgency is informational.
- The trailer line gives the maintainer and date, as in Debian.

As in Debian, the version lives in the changelog, not in `control`. Bumping a version means
adding a changelog entry (`smech-changelog`), so every bump leaves a history.

## spk/control

### Source paragraph

| Field | RecipeToml | Notes |
|---|---|---|
| `Source` | `recipe.name` | required |
| `Homepage` | `recipe.homepage` | |
| `Architecture` | `recipe.arch` | `any` (default, means None), `all`, or one arch name |
| `Build-Depends` | `build_deps.needed` / `build_deps.host_only` | comma-separated. A `:native` qualifier (Debian's cross-build syntax) marks a host-only tool, which goes to `host_only`. |
| `Description` | `recipe.description` / `recipe.summary` | first line = synopsis (`description`); continuation lines = long text (`summary`) |
| `Maintainer` | none (informational) | checked by smechlint |

`recipe.license_hint` is not a control field. It comes from the `License:` of the `Files: *`
stanza in `spk/copyright`.

### Binary paragraphs

One `Package:` paragraph per output package. The paragraph whose name equals `Source` is the
main package; any other name must be `<source>-<subpackage>`.

| Field | RecipeToml |
|---|---|
| `Depends` on the main package | `deps.extra_requires` |
| `Depends` on a subpackage | `deps.subpackage_requires[<subpackage>]` |
| `Conflicts` | `deps.extra_conflicts` (main package only in v1; smechlint rejects it elsewhere) |
| `Description` | optional per-package text (informational in v1) |

Dependency entries use the SSINCL grammar from plan §6.3: `name[:subpackage] [(op version[-release])]`.
Ur's automatic dependencies (shared-library and probe detection) still apply; `Depends` only
adds what detection can't see, exactly like `extra_requires` today.

## spk/copyright

DEP-5. Requirements:
- a `Files: *` stanza is required, and its `License:` short name becomes `recipe.license_hint`;
- every stanza is recorded into `LICENSES.tsv` (plan §10) by `spk-licenses` (stage 5);
- `lrc`, `licensecheck` and `cme check dpkg-copyright` keep working on it unchanged.

## spk/sources

```
Name: evolution-data-server
Url: https://download.gnome.org/sources/evolution-data-server/3.56/evolution-data-server-3.56.2.tar.xz
Sha256: df4ec29950f29a76eac6fbe0f814c48d2cef7d3fdb905002a4a883dd761ce93c
Unpack-To: .
```

Fields map one-to-one onto the `[[source]]` table: `Name`, `Url`, `Sha256`, `Path`, `Unpack-To`.
The validation rules don't change: a source has either `Url` + `Sha256`, or a local `Path`.
(Debian uses an orig tarball here; SSINCL pins the upstream URL and hash instead, because
builds are air-gapped and fetches are verified.)

## spk/patches

`series` is a plain quilt series file. One patch per line, with an optional `-pN`
(default `-p1`, giving `strip`). Comments and blank lines are allowed.

Ur's patch **stage** has no quilt equivalent, so it comes from the patch's **DEP-3 header**:

```
Description: Backport libical 4 API support
Origin: upstream, f6a279a 6369565 9adf3d2
X-Spk-Stage: build
```

When `X-Spk-Stage` is missing, the stage defaults to `PatchStage::default()`. quilt, gbp pq and
Debian tooling ignore unknown DEP-3 fields, so the patches stay usable with standard tools.

## spk/rules

Debian's `rules` is a makefile. Ur's build is declarative and probe-driven, so `spk/rules` is a
**deb822 file with named paragraphs**. The first field of each paragraph names its section;
every section is optional. Field names use dh terms where they exist.

```
Section: build
Parallel: no                    # build.serial = true
Timeout: 7200
Hardening: yes
Lto: no
Makefile: GNUmakefile
Subdir: src
Seccomp: errno
Strip-Exclude: usr/lib/firmware/*
License-Scan-Exclude: tests/data/*
Post-Install: rm -f $DESTDIR/usr/lib/*.la
Probes-Disabled: cmake
Probe-Preferred: meson
Probe-Args-meson: -Dgtk3=false -Dweather=false

Section: check
Enabled: yes
Required: no
Command: make
Args: check
Cwd: build
Runner: qemu

Section: env
CFLAGS: append -fno-plt
PATH: prepend /usr/lib/llvm/bin

Section: rust
Features: vendored, tls
Default-Features: no
Crate-Type: cdylib
Cdylib-Name: foo
Cdylib-Soversion: 1
Crate-Override: ring 0.17.8 needs the asm feature
Dep-Extern: openssl-sys=openssl

Section: classify
Arch-Neutral: usr/share/foo/*
Arch-Specific: usr/lib/foo/*.dat
Rule: usr/share/locale/* -> lang locale

Section: permissions
usr/bin/foo: 4755

Section: package
Exclude: usr/share/doc/foo/html/*
```

Values:
- multi-value fields are comma-separated, or one value per continuation line;
- `Probe-Args-<probe>` and `Post-Install` are whitespace-split, one command per continuation line;
- env values are a plain string, or `erase`, `prepend <v>` or `append <v>` (EnvOps);
- `Rule:` is `pattern -> target [locale]`.

Every `RecipeToml` field has exactly one home in this file. The parser **rejects unknown
sections and fields**, the same way `deny_unknown_fields` protects `recipe.toml` today.

## What Debian packagers must unlearn (put first in the "Coming from Debian" guide)

1. **No maintainer scripts.** There is no `postinst`, `prerm` or similar. Use `sysusers.d`,
   `tmpfiles.d` and `/usr/share/defaults` instead (plan §8.1.6).
2. **No conffiles.** Packages never ship `/etc` or `/var`. Defaults live in `/usr`, and admin
   overrides go in `/etc`.
3. **`rules` isn't a makefile.** Build systems are auto-detected by probes, and `spk/rules`
   only tunes them.

## Stages (one or more commits each, tests with every stage)

1. **Reader:**
   - a new crate `spk-dir` (deb822, changelog and DEP-5 parsing);
   - `parse_recipe(root)` reads `root/spk/` when present, still `recipe.toml` otherwise;
   - golden test: an `spk/` dir and its `recipe.toml` parse to an identical `RecipeToml`.
2. **Writer and migration:**
   - `spk-dir` writes `spk/` from a `RecipeToml`;
   - `spk-migrate` converts `recipe.toml` into `spk/`, verified by a parse round-trip.
3. **Consumers:**
   - designer/curate writes `spk/`;
   - upstream-watcher and bump-watcher add changelog entries instead of editing `version`;
   - dispatcher and dispatch-web read and show `spk/`;
   - recipe bundles and provenance hash the `spk/` tree.
4. **Cut-over:**
   - migrate smechports and every test fixture;
   - remove `recipe.toml` reading.
5. **Debian-style tools:**
   - done, all of them reading both rolling and pinned sources: `smech-changelog` (add entries),
     `smechlint` (`--stable` refuses unpinned rolling sources), `spkg-buildpackage` (lint, then
     `smech-pkg build`), `spk-sbuild` (clean scratch build; `--frozen` pins the copy only),
     `spk-put` (files first, `timestamp.json` last; `--stable` needs linted sources),
     `deb2recipe` (Debian stanza to `spk/`, upstream source only: plain, rolling or pinned) and
     `spk-licenses` (DEP-5 to `LICENSES.tsv`). The names `spk-sbuild`, `spk-put`, `deb2recipe` and
     `spk-licenses` are still Smech's to confirm;
   - `watch` and `tests/control` support.
6. **Docs:** the SSINCL Policy Manual and the "Coming from Debian" guide.

## Open questions for Smech

None block stage 1. The `spk/rules` deb822 layout above is the one decision most worth
reviewing before stage 3 starts writing it everywhere.
