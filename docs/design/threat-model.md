# Threat model

Classifies every component by exposure (who can feed it attacker-controlled
input) and severity (what an attacker gains by compromising it), names the
attacker positions, and ranks the risks that follow. Companion to
[`trust.md`](trust.md) (the signing chain), [`rbac.md`](rbac.md) (operator
authorization) and [`risks.md`](risks.md) (project risks).

Revision of 2026-10-03. It replaces the untracked `THREAT-MODEL.md` of
2026-07-02; what changed in between, with the facts behind it, is in
`review-reports/threat-model-20261003/DELTA.md`. Claims marked
*(verify)* are checked against the implementation in the next step of the
re-assessment, not assumed.

Scope: the toolchain in this monorepo, the sibling repos that ship in images
(boot-manager, ca-trust, flagger, instance-setup, live-init, live-install,
ur-test), and how they are deployed: one build host (ur-build.lan), one public
mirror host, two client machines, remote test hosts. Distribution *content*
(recipes, upstream code) is covered only as an input class.

## Assets

Ranked by blast radius if compromised.

1. **The offline root key.** One Ed25519 key holds the root role of every
   public repo (Sandcastle Base and Common). Kept on two passphrase-encrypted
   USB sticks and two XOR paper shares in separate places; used only on an
   offline machine. Stolen, it can sign a competing root chain that every
   client follows; recovery means re-anchoring every machine by hand.
2. **Online signing keys on the build host** (`/var/lib/dispatcher/keys`):
   - per-repo clerks for the public repos -- sign targets, snapshot, timestamp
     and every new manifest; a thief can ship packages until a root ceremony
     revokes the clerk;
   - single-key seeds of the internal stage and buildroot repos;
   - the image signing key (outside the TUF chain);
   - `auth.seed`, the PASETO mint key: its holder mints any role, Admin
     included.
3. **The canonical recipe registry.** A malicious recipe is a signed,
   reproducible backdoor; reproducibility verifies the build, not the intent.
4. **Published repos and images.** What every client installs as root and
   every machine boots.
5. **The build host itself.** Key adjacency, plus the ability to change
   artifacts between build and sign.
6. **Operational credentials:** the mirror's ssh push key, the designer
   token, ntfy tokens (build host, VPS), forge ssh credentials.
7. **Evidence:** buildroot attestations, provenance records, the designer
   journal and audit log. Corrupting them defeats after-the-fact detection.
8. **The seed sysroot.** The trusting-trust anchor (Fedora-derived stage0).

Retired keys stay assets: the destroyed v1 root keys remain the trust anchor
of any client or image still pinned at root v1, and the signer of most
published manifests, which compositions still trust.

## Attacker positions

July's B1-B8 stand; B6 and B7 changed shape; B9-B11 are new.

- **B1 -- Upstream internet.** Malicious or compromised upstreams, poisoned
  release feeds, keyservers, CVE feeds. Reaches pkg-fetch and the watchers.
- **B2 -- Hostile code inside the build sandbox.** Every upstream build
  script is arbitrary code; userns + landlock + seccomp with no network is the
  containment.
- **B3 -- Untrusted parsed content.** Tarballs, ELF, diffs, build files,
  license texts, manifests before verification, parsed outside the sandbox.
- **B4 -- Network-facing operator surface.** dispatch-web listens on
  `0.0.0.0:8081` (the whole LAN) by decision of 2026-10-01: LAN bind kept on
  an isolated LAN, with a Host allowlist (f2cb57a0). nginx serves the repos on
  `:80` and `:8080`.
- **B5 -- Local IPC.** Dispatcher, designer, license, malware and cve APIs
  over UDS; MCP servers over stdio.
- **B6 -- The client install path, now public.** Base, Common and the images
  are served from a public VPS, so any internet host is a potential client
  and any network path a potential attacker. The TUF chain and the
  per-manifest signatures are the only defence; the mirror is untrusted by
  design.
- **B7 -- Key custody.** Changed: the root is offline. The clerks, the
  internal seeds, the image key and the mint key are still online files on
  the build host, read by in-process signers.
- **B8 -- Toolchain supply chain.** The pinned workspace dependencies.
- **B9 -- The public mirror host** *(new)*. Holds no keys; serves every byte;
  receives pushes over ssh with a dedicated key; runs the freshness
  dead-man. Owning it gives freeze and withholding, not forgery.
- **B10 -- Federation peers** *(new, idle)*. A dispatcher can pull a remote
  repo into a local view (`base_sync`) and pin its root
  (`POST /layout/repos/{name}/trust-root`). Pinned by root fingerprint; no
  peer is configured today, so this ranks low until one is.
- **B11 -- LLM agents** *(new)*. Agent sessions (any harness; Claude Code
  today) act on the build host as `sofar`, and designer, upstream-resolver and license agents
  read upstream-authored text while filing candidates, attaching URLs and
  resolving license groups. Hostile text in a README, changelog, test corpus
  or scan snippet is a prompt-injection path into the recipe funnel and into
  whatever the session's user can do. State on 2026-10-03: passwordless sudo
  for `sofar` removed; the nightly unattended review agent removed; the
  project allowlist still pre-approves broad patterns (`python3 *`,
  `curl *`, `rm *`, `git *`) and interactive sessions run in auto mode. The
  pattern that holds: `license-opinion` gives its model no tools at all, so
  injected text can bias one verdict and nothing else.
- **Remote test hosts.** ur-test boots published images on them; they hold
  no keys and see only public artifacts. Low.

## Classification scheme

Unchanged from July.

**Exposure** -- who can feed the component attacker-controlled input:

| Class | Meaning |
|---|---|
| E0 | Ingests bytes from the public internet, or hosts hostile code by design |
| E1 | Parses untrusted content handed on by the pipeline |
| E2 | Network- or operator-facing service; an authn/authz boundary |
| E3 | Local trusted input only |
| E4 | Dev/test infrastructure, outside the production trust path |

**Severity** -- impact of a bug or compromise:

| Class | Meaning |
|---|---|
| Critical | Breaks the trust root: signature bypass, key exposure, root code-exec on every client, sandbox escape on the signing host |
| High | Code-exec or arbitrary write on one host, repo or image tampering before signing, cross-service privilege escalation |
| Medium | Pipeline corruption, wrong data reaching human review, DoS |
| Low | Dev-time impact only |

## Per-component classification

The groups below list what is new or changed since July. Every other
component keeps its July classification, summarized in "Unchanged since July"
at the end of this section; July's per-component threat notes are archived in
`review-reports/threat-model-20261003/THREAT-MODEL-20260702.md`.

### Trust core

| Component | Exposure | Severity | Change and dominant threats |
|---|---|---|---|
| pkg-tuf | E1 | Critical | now also root rotation, expiry and rollback floors in production; `is_pkg_meta_key` traversal guard (733cf469); a root-walk or threshold bug is fleet-wide |
| root-ceremony *(new)* | E3 | Critical | holds the root key in memory on the offline machine; key-file crypto (Argon2id, XChaCha20-Poly1305) and paper-share parsing; a signing bug yields a root the fleet follows |
| repo-server | E2 | Critical | now built: rolls TUF on every publish with an online clerk, installs ceremony roots, re-signs on the heartbeat; real expiry means a stuck heartbeat is fleet-wide denial after 4 days |
| pkg-fetch-blob | E0 | High | adds the root-chain walk (`fetch_root_chain`) on unauthenticated bytes, bounded and verified hop by hop |
| catalog | E3 | High | unchanged; the owner key is still a dev key *(verify)* |

### Sandbox and build execution

Unchanged rows. The sandbox's July status as the top risk is re-examined
below: it is no longer the only path from hostile input to key material.

### Untrusted-content parsers and the bump funnel

| Component | Exposure | Severity | Change and dominant threats |
|---|---|---|---|
| autobuilder-malware *(new)* | E1 | Medium | scans payloads and sources; a false negative ships known malware, a rule-update gap does too |
| autobuilder-crate, autobuilder-probe-perl, autobuilder-probe-rustcrate *(new)* | E1 | Medium | crate and perl ingest over hostile trees; rlib/ABI tokens decide rebuild cascades |
| bump-watcher *(new)* | E0 | Medium | another feed into candidate recipes; same reviewer-fatigue attack as upstream-watcher |
| recipe-bundle *(new)* | E1 | Medium | content-addressed recipe archives fetched back into builds |
| pkg-set *(new)* | E1 | Medium | `sets.json` parsed on clients after TUF; a set expands to what gets installed |

### Client install path and boot chain

| Component | Exposure | Severity | Change and dominant threats |
|---|---|---|---|
| boot-manager *(sibling)* | E1 | High | runs as root at boot, writes the ESP and BLS entries, mounts the kernel erofs; a bug decides what executes pre-OS |
| live-init *(sibling)* | E1 | High | static PID 1 of the live medium; parses GPT and the cmdline, assembles the overlay; runs before any policy |
| live-install *(sibling)* | E3 | High | partitions and writes disks as root from a seed and operator input |
| instance-setup *(sibling)* | E1 | High | turns a cloud seed (provider-controlled) into accounts and credentials |
| ca-trust *(sibling)* | E3 | High | builds the system TLS trust store; a wrong anchor silently trusts an attacker CA everywhere |
| flagger *(sibling)* | E0 | High | regex-matches journal lines attackers partly author (logins) and drives nftables as root: injection, self-DoS by banning the wrong hosts |

### Composition layer

| Component | Exposure | Severity | Change and dominant threats |
|---|---|---|---|
| compose-disk | E1 | High | now produces the published live and cloud images; images carry the trust anchors every installed machine starts from |
| compositions (descriptors) | E3 | High | name the repos, mirror URLs and manifest keys each image trusts; a wrong key list or URL is a silent trust or bandwidth change |
| sbom-core *(new)* | E3 | Low | SBOM output; wrong data misleads audits |

### Ops, orchestration, operator surfaces

| Component | Exposure | Severity | Change and dominant threats |
|---|---|---|---|
| dispatcher | E2 | Critical | still holds the online clerks in process next to code that orchestrates hostile builds; new: install-root endpoint, trust heartbeat, federation pin, layout and trust-key reload APIs |
| dispatch-web | E2 | High | LAN-wide on `0.0.0.0:8081` by decision (2026-10-01, Host allowlist f2cb57a0); July's token-storage and XSS -> admin-action concerns stand |
| dispatch-tui *(new)* | E3 | High | operator console that mints seeds and tokens and retracts packages; runs with the operator's privileges |
| registry-git *(new)* | E2 | High | the canonical recipe registry as git; integrity of asset 3 |
| malware-mcp, mcp-api-client, cve-api, malware-api *(new)* | E3 | Low-Medium | local services and clients; robustness, plus audit identity on the MCP path *(verify)* |
| designer, upstream-resolver, license-mcp | E2 | High | now driven by LLM agents (B11): the human gate is unchanged, but candidate text, URL choices and license verdicts can be agent-produced from hostile input |
| repo-freshness-check *(new, mirror host)* | E3 | Medium | the dead-man for the public repos; silent failure leaves expiry unwatched |
| fixed-point *(new)* | E3 | Medium | decides the bootstrap fixed point; a false match weakens the trusting-trust check |
| version-line, version-stamp *(new)* | E3 | Low | plumbing |

### Test infrastructure

| Component | Exposure | Severity | Change |
|---|---|---|---|
| ur-test *(sibling)* | E4 | Low | replaces test-vm; drives remote hosts with published images only |

### Unchanged since July

| Component | Exposure | Severity |
|---|---|---|
| pkg-format | E1 | Critical |
| pkg-sign | E3 | Critical |
| dispatch-token | E3 | Critical |
| repo-layout | E1* | High |
| pkg-sandbox | E0 | Critical |
| pkg-build | E1 | High |
| pkg-lua | E1 | High |
| pkg-sysroot | E1 | High |
| pkg-strip | E1 | High |
| test-repro | E3 | Medium |
| pkg-fetch | E0 | High |
| autobuilder-core | E1 | High |
| autobuilder-patch | E1 | High |
| elf-read | E1 | High |
| autobuilder-probe-* (11) + autobuilder-probes | E1 | Medium |
| autobuilder-license | E1 | Medium |
| autobuilder-classify | E1 | Medium |
| autobuilder-cve | E0 | Medium |
| autobuilder-deps | E3 | Medium |
| autobuilder-rebuild | E3 | Medium |
| autobuilder-abi-symbols (planned) | E1 | Medium |
| pkg-install | E1 | Critical |
| pkg-payload | E1 | Critical |
| pkg-tar | E1 | High |
| pkg-resolve | E1 | Medium |
| pkg-state | E3 | High |
| pkg-gc | E1 | Medium |
| triggers-core | E3 | Medium |
| triggers-runner | E1 | High |
| pkg-cli | E3 | High |
| compose-core | E1 | High |
| compose-fhs | E1 | High |
| compose-slice | E1 | High |
| compose-oci | E1 | Medium |
| compose-registry (planned) | E3 | Medium |
| submission-ui (in dispatch-web + designer-api) | E2 | High |
| signing-farm-controller (not started) | E2 | Critical |
| upstream-watcher | E0 | Medium |
| cve-watcher | E0 | Medium |
| repo-search | E1 | Medium |
| dispatch-cli | E3 | Low |
| removal-workflow (planned) | E3 | Medium |
| uds-http | E2 | Medium |
| mcp-stdio | E3 | Low |
| deploy-env | E3 | Low |
| autobuilder-api | E3 | High |
| test-fuzz / test-corpus / test-coverage/gate / test-mutation/gate | E4 | Low |
| bootstrap-assets | E3 | Medium |

## Top risks, ranked

1. **Prompt injection through LLM agents reaching keys or the recipe funnel
   (B11).** Agents act as a user on the host that holds every online signing
   key while reading attacker-authored text. Since 2026-10-03 that user has no
   passwordless root, which removes the direct path to the key files (owned by
   `dispatch`, mode 0600 *(verify)*). Remaining: anything `sofar` can do
   (source tree, `~/.config`, the compositions repo through the operator's own
   actions, filing candidates through MCP), under broad pre-approved command
   patterns and auto mode. Ranked first because it needs no exploit: a
   sentence in an upstream README is enough to try.
2. **Sandbox escape from a hostile build (B2).** Unchanged mechanism; the
   impact is still the dispatcher's in-process clerks. The offline root caps
   the damage: a stolen clerk is revoked by one ceremony, not by visiting
   every machine.
3. **Signature-boundary bugs** (pkg-format, pkg-sign, pkg-tuf, root-ceremony).
   Larger surface than in July: root rotation, expiry, rollback floors, the
   root-chain walk and ceremony crypto are all live now.
4. **Malicious recipes through the automated funnels** (upstream-watcher,
   bump-watcher, designer, agents). Gate bypass, gate fatigue, and now
   agent-produced candidates that look reviewed.
5. **Client extraction and boot as root** (pkg-payload, pkg-install,
   boot-manager, live-init). The classic package-manager CVE class, now on
   machines reached from the public internet.
6. **Availability of the public repos.** Real expiry makes the heartbeat and
   the mirror push load-bearing: four days of silence stops every client and
   every compose. Alarms exist (ntfy from both hosts); their own failure is
   silent.
7. **Secret sprawl.** Copies of live keys turned up in two btrfs snapshots and
   on pc-dad.lan on 2026-10-03; there is no inventory of where secrets are
   copied, so rotation and destruction cannot be shown complete.

## Cross-cutting threats

July's (trusting trust, decompression, centralized path safety, audit
integrity on the MCP path, network exposure creep, dependency supply chain)
all stand. Additions:

- **Online targets key.** TUF recommends an offline targets key; the clerk is
  online because publishing is continuous ([`trust.md`](trust.md), "Relation
  to TUF"). Accepted, bounded by six-month rotation and the emergency
  procedure.
- **The first root.** New machines learn the root from a published
  fingerprint ([`../verify-signatures-howto.md`](../verify-signatures-howto.md));
  `pkg repo add` and the federation pin now pin the newest root, not
  `1.root.json`.
- **Agents as operators.** Every operator-facing control (rbac, audit, the
  human gate) assumed a human at the keyboard. An agent acting with the
  operator's credentials inherits the operator's authority and none of the
  operator's judgement.

## Hardening priorities

July's list with today's status *(verify each in step 3)*, then new items.

1. Keys out of the dispatcher process (signing-farm split): **open**.
   Mitigated in part by the offline root.
2. Crypto-class test regime: **extended** (rotation, expiry, rollback,
   verify_strict, small-order keys, root-chain walk).
3. Token-derived actor on the MCP path; per-closure registry scope:
   **unknown** *(verify)*.
4. Patch and unpack as attack surface: covered by the September review
   sweep; open items remain *(verify)*.
5. Loopback-only dispatch-web or WebAuthn: **decided against for now**
   (2026-10-01): LAN bind kept on the isolated LAN behind a Host allowlist.
   Revisit when a second operator or network joins.

New:

6. Narrow agent authority: remove broad allowlist patterns, keep agents off
   auto mode on the build host, give agent-run model calls no tools where the
   task allows (the `license-opinion` pattern).
7. A secrets inventory: where every key and token lives, every copy, and how
   it is destroyed.
8. Publish the image key's fingerprint and bring image verification into the
   documented chain.
