# Governance

BDFL phase. Single committer until that's no longer true.

## Why BDFL now

- Design is opinionated. Bold defaults ("no scriptlets ever," "no epoch," "path-component naming") survive better under a single technical vision than under a committee.
- Project is at zero. Foundation, vendor consortium, and distro-foundation governance all have substantial overhead that exceeds the value at this scale.
- Most successful projects (Linux, Rust, Nix, systemd) ran on a strong individual vision for years before formal governance.

## Day-one hooks for transition

Choices made now to keep the BDFL -> broader-governance transition cheap when the time comes:

- **Copyleft license: GPL-3.0-or-later.** Derivatives and downstream redistributions stay open under the same terms, so a fork can never be taken proprietary and improvements flow back -- forks remain a credible continuity path that cannot diverge into a closed competitor. GPL-3.0 also carries an explicit patent grant and anti-tivoization terms, which matter for distro-scale projects; the "or-later" suffix lets the project adopt future GPL revisions without re-licensing every file.
- **TUF format from day one, threshold = 1 initially.** Future migration to multi-key signing is "add a key, rotate," not "redesign the trust root."
- **Root signing keys offline** (hardware token + paper backup). Day-job key for routine signing. Recoverable if the BDFL is incapacitated; nobody can use them without physical access.
- **Reproducible builds enforced.** Anyone can rebuild from source and verify the published bytes. This weakens "trust the build farm" and gives a recovery story if infra is compromised.
- **Written transition criteria.** Documented now (this file): "BDFL phase ends when >=3 sustained active maintainers, or sponsor commitments reach X." Vague is fine; written-down is what matters.

## Transition criteria (current)

BDFL phase ends, and a maintainer-team governance model begins, when **any** of:

- >=3 active maintainers have sustained >=6 months of substantive contribution.
- Commercial sponsor commits annual funding >= X (TBD).
- BDFL voluntarily steps down.
- BDFL is incapacitated for >6 months.

The "what comes next" model is documented but not committed: a Rust-Foundation-shape (foundation owns IP, sponsors fund development, technical governance via documented maintainer/subsystem structure) is the leading candidate.

## Sub-questions handled in BDFL phase

- **TUF root custody** -- BDFL holds the offline root key; threshold = 1.
- **Probe / trigger ruleset contribution** -- open PR model with BDFL review; design-level changes via written RFCs.
- **Per-upstream git tree commit policy** -- automated bumps from the upstream tracker bot; BDFL reviews and signs. Commit access can be broad (anyone can propose) but signing is narrow.
- **Security response** -- BDFL is also de-facto security team. This is a known weakness; first hire/contributor when the project becomes load-bearing should be co-security-lead.
- **Build farm** -- BDFL runs the canonical farm. Mirrors can run anywhere. Reproducibility is the integrity check.

## Code of conduct

Standard contributor covenant equivalent, scoped to project communications and contributions. Adoption deferred until first external contributor.

## Trademarks

GPL-3.0 doesn't grant trademark rights. The "Ur Linux" name is held by the BDFL until the project incorporates an entity to hold it. Forks must rename.

For the **"Linux"** part of the name: register with the Linux Mark Institute (LMI) for sublicense before any public launch. Standard process; free for OSS use.
