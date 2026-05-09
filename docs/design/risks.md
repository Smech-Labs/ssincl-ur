# Named risks

The risks worth surfacing before they bite. Bootstrap risks live in [`roadmap.md`](roadmap.md); these are the broader project-survival risks.

## Bootstrap & first mile

- **gcc-from-nothing.** The canonical bootstrap problem. First builds happen on a host distro (Fedora, given the RPM-shaped lineage). Document the bootstrap recipe ruthlessly -- if it rots, future contributors can't reproduce the genesis. Mitigation: keep the bootstrap recipe in the per-upstream git trees from day one (no separate "bootstrap branch" that rots); regenerate periodically against current Fedora.
- **First-100 vs first-1000 vs first-10,000 packages.** 100 is a weekend. 1000 is months. 10,000 is small-team full-time. Most projects underestimate this curve by 10x. The autobuilder helps, but the long tail of weird upstreams multiplies, not divides.

## Build farm economics

- **Rebuild storms.** Every glibc bump, every kernel ABI bump, every CVE in a leaf library cascades into thousands of rebuilds. Reproducibility lets users verify without rebuilding, but the canonical farm still has to crank.
- **CDN / bandwidth at scale.** A popular distro pushes terabytes/day. Free OSS tiers (Cloudflare, Fastly OSS) saturate. Either sponsors or real money.
- **PR-validation farm vs canonical signing farm.** Keep them separate. Cheap ephemeral runners for PR validation; hardened, audited, isolated farm for signed-output builds. Conflating them is how supply chains get compromised.

## Bus factor & burnout

- **BDFL transition is the moment most projects die.** The worst time to figure out governance is when you suddenly need it. Day-one hooks (license, recoverable keys, reproducibility, written transition criteria) are cheap insurance, but the actual handoff still requires another person who's been around long enough to be trusted.
- **Security response staffing.** A 0day in libfoo lands at 3am Sunday; you need triage, patch, rebuild, sign, publish, disclose within hours. Sustainable only with a team. Solo distros routinely sit on critical CVEs for months.
- **Documentation debt accrues silently.** BDFL projects have thin docs because it's all in the BDFL's head. By the time contributors arrive, the gap is a hard wall. Write docs while building; budget ~30% of effort.

## Long tails this design touches specifically

- **"No scriptlets ever" will leak.** There will be packages that genuinely need install-time logic outside the trigger ruleset and systemd primitives. Principle is right; implementation will hit cases. Plan the escape hatch -- likely: declarative directives can be added to the system-level vocabulary by RFC, slowly. Avoid letting it become per-package per-need negotiation.
- **Trigger ruleset becomes a bottleneck.** Every "we need to update this cache" goes through ruleset review. Risks calcification *or* sprawl, depending on policy. Decide explicitly: frozen ruleset (forks must add downstream) or open-PR (and budget the review work).
- **Lua escape hatch becomes the new spec-macro hell** if it grows unchecked. Mitigate with strict per-package size budget (fail builds if any single Lua file exceeds N lines without explicit override) and aggressive default classify rules so most packages need zero Lua.
- **Reproducibility is a moving goalpost.** Timestamps, RNG-seeded outputs, parallel-build nondeterminism, locale leaks, kernel UID-namespace differences. Debian's reproducible-builds project has fought this for a decade and is still at ~94%. You'll inherit those fights.
- **`dlopen` and runtime loaders escape DT_NEEDED.** Python imports, Ruby gems, Node modules, JIT-loaded SOs, plugin paths -- all live outside the linker graph. Each ecosystem needs its own small refcount story or you accept the GC blind spot.

## Ecosystem & adoption

- **Binary ISV support is uphill.** ISVs target deb and rpm. A third format means Flatpak / AppImage / OCI for proprietary apps -- fine, but loses the system-coherence story. Decide explicitly whether you're courting ISVs or accepting that proprietary apps live in Flatpak.
- **"Becoming a distro" scope creep.** This is plumbing, not a distro. The moment users want a curated working system, you're picking kernels, default DEs, theming, init policies, network stacks. Either commit to it or be loud about "we're the plumbing; build your distro on top."
- **Legal long tail.** License compatibility, patent risks (codecs, AV1), GPL compliance for shipped binaries, export controls. Solo BDFLs are de-facto legal counsel until they're not. Get a lawyer earlier than feels necessary.

## Design-specific bets worth watching

- **Path-component naming.** Clean, but every existing tool, package-search website, and human's mental model is `name-version-release.arch.rpm`. Translation layers will be everywhere. Worth it, but expect friction.
- **TUF threshold = 1 in BDFL phase.** Cryptographically equivalent to "trust the BDFL." Be explicit with users. Multi-sig the day there's anyone else to sign.
- **Per-file hashes scale.** For packages with 100k files (texlive-full, chromium source), the manifest gets large. Probably fine -- manifests stay small relative to payload -- but worth measuring early.
- **erofs maturity.** Kernel-mainline since 5.4, but the desktop integration story (mount-on-boot, swap layers, signed verification with `dm-verity` / `fs-verity`) is less battle-tested than ext4. Have a fallback path to squashfs in case erofs hits a regression.

## Top three to lose sleep over

1. **Build farm economics** -- forces commercial decisions you can't dodge.
2. **Security response staffing** -- the math is cruel.
3. **Autobuilder correctness ceiling** -- going from 80% -> 95% probe accuracy is exponentially harder than 0% -> 80%, and that last 5% is where projects burn out.
