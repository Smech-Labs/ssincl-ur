% DISPATCH.TOML(5)
% Auke Kok `<sofar@foo-projects.org>`

# NAME

dispatch.toml - operator policy for the dispatcher build host

# SYNOPSIS

`/etc/dispatcher/dispatch.toml`

# DESCRIPTION

`/etc/dispatcher/dispatch.toml` is the operator-owned policy file of the
producer-side stack: the `dispatch` daemon, its subprocess workers, and
dispatch-web(1). It is TOML, owned by root, group `dispatch`, mode 0640. The
daemon reads it and never writes it.

tmpfiles seeds it from `/usr/share/factory/etc/dispatcher/dispatch.toml` when
it is absent, and never again, so edits survive every upgrade. To start over,
delete the file and run `systemd-tmpfiles --create`. The daemon refuses to
start without it.

The factory file shows every key at its built-in default, commented out.
Uncomment a key to tune it, or to pin today's value against a future default
change.

Changes take effect when the reading service restarts: `dispatcher.service`
for every section but `[web]`, `dispatch-web.service` for `[web]`.

What is *not* here, deliberately:

- The topology: registries, stage repos, and which repo is the scratch floor.
  The layout API rewrites it at runtime, so it lives in
  `/var/lib/dispatcher/topology.toml`, which the daemon owns.
- Key material. Signing seeds and the auth verify key are files under
  `/var/lib/dispatcher/keys/`, written by `dispatch init`. No secret ever
  appears in this file; a key that needs a secret names a file holding it.
- Paths. They are fixed by the deployment layout.

# TOP-LEVEL KEYS

`worker_mode` = `"subprocess"` | `"noop"`
:   How a build job runs. `subprocess` (the default) runs each build in a
    supervised worker process; `noop` runs nothing and is for testing the
    daemon itself.

`worker_run_pipeline` = *bool*
:   Whether a worker fetches, builds, checks reproducibility, signs and
    publishes. Default `true`. `false` fails every build job without building
    anything; compose jobs are unaffected.

`seccomp_deny_action` = `"fatal"` | `"softgap"` | `"errno"`
:   What a build sandbox does with a syscall its seccomp allowlist does not
    name. `fatal` (the built-in default) kills the build with SIGSYS and a
    coredump. `softgap` keeps the dangerous deny set fatal but returns ENOSYS
    for the unclassified tail, so a build tool reaching for a benign unlisted
    syscall degrades instead of dying. `errno` returns ENOSYS for every blocked
    syscall. The factory file sets `softgap`. A recipe's `[build] seccomp`
    overrides this per package.

`max_parallel_builds` = *N*
:   Concurrent worker processes across all runs. Default: half the available
    parallelism, at least 1.

`interrupt_retry_cap` = *N*
:   How many times a job interrupted by a daemon death (crash, SIGKILL, reboot)
    is resumed before it fails. Default 3. Without a cap, a job that kills the
    daemon on every boot wedges it in a restart loop.

`license_reference_dir` = *"DIR"*
:   Directory of SPDX reference texts (*id*`.txt`) that extends the bundled
    license-template corpus during license discovery. Default unset: the
    bundled corpus only. Set but unreadable or empty fails the build.

# THE \[gc] TABLE

Reclaims per-job build trees under `/var/cache/dispatcher/work/` and logs. A
succeeded job's tree is reaped as soon as it finishes; a failed one is kept
while it is both among the newest `max_kept_failures` and younger than
`work_retention_days`.

`enabled` = *bool*
:   Default `true`. `false` stops the eager reap and the sweep; `dispatch gc`
    still works.

`work_retention_days` = *N*
:   Default 7.

`max_kept_failures` = *N*
:   Default 20.

`max_kept_scratch` = *N*
:   Succeeded designer closure and scratch trees kept for inspection, newest
    first. Default 20.

`log_retention_days` = *N*
:   Default 5, independent of the work tree's lifetime.

`sweep_interval_secs` = *N*
:   Default 3600.

`min_free_bytes` = *N*
:   Disk-pressure floor for the filesystem holding the work trees. Below it the
    sweep reaps the oldest kept failures ahead of the windows above. Default
    53687091200 (50 GiB); 0 disables.

`pressure_check_interval_secs` = *N*
:   How often free space is checked against that floor. Default 60.

# THE \[converge] TABLE

Drives each registry toward its stage repo: builds recipes missing at their
current N-V-R whose build dependencies are present. `dispatch-cli converge`
still works as a one-shot when this is disabled.

`enabled` = *bool*
:   Default `true`.

`interval_secs` = *N*
:   Default 120.

`max_in_flight` = *N*
:   Convergence builds in flight at once. Default 4.

`arch` = *"ARCH"*
:   Architecture the built-state check matches. Default `x86_64`.

`retry_base_secs` = *N*
:   Delay before retrying a same-input failure, doubling with each consecutive
    failure. Default 3600.

`max_auto_retries` = *N*
:   Retries after the first attempt; then the recipe is suppressed until its
    inputs change or an operator rebuilds it. Default 3.

# THE \[compose] TABLE

The composition drift sweep, image-store retention, and what an image build
publishes beside its artifact. A composition descriptor says what to compose;
how often this machine is willing to is set here.

`enabled` = *bool*
:   The automatic sweep. Default `true`. A manual compose request works either
    way.

`interval_secs` = *N*
:   Default 300. The sweep also wakes when a build completes.

`max_in_flight` = *N*
:   Default 1.

`hold_off_secs` = *N*
:   Minimum time between two successful builds of one composition. Drift inside
    the window is deferred, not dropped. Default 3600.

`retry_base_secs` = *N*
:   Backoff after a failed compose, doubling per consecutive failure. Default
    3600.

`max_auto_retries` = *N*
:   Default 3.

`keep_builds` = *N*
:   Builds kept per composition. Default 5.

`pkg_binary` = *"PATH"*
:   The binary a compose job runs. Default `/usr/bin/pkg`.

`resolve_timeout_secs` = *N*
:   Limit on the sweep's `pkg compose --dry-run`; a timeout reads as
    unresolvable. Default 600; 0 means no limit.

`timeout_secs` = *N*
:   Limit on one real compose; the job fails on expiry. Default 7200; 0 means
    no limit.

`sbom` = \[ *format*, ... ]
:   SBOM formats written beside every image: `spdx`, `cyclonedx`. Default both;
    empty writes none.

`licenses` = *bool*
:   Whether a license report is written beside every image. Default `true`.

# THE \[federation] TABLE

Polls each remote stage repo (one carrying a url) into the upstream cache and
reaps blobs no upstream references. `dispatch base-sync` still works as a
one-shot when this is disabled.

`enabled` = *bool*
:   Default `true`.

`poll_interval_secs` = *N*
:   Default 3600. A cheap timestamp check; a full fetch only when it advanced.

`gc_interval_secs` = *N*
:   Default 86400.

`retention_days` = *N*
:   Grace before an unreferenced blob is reaped. Default 14.

`min_free_bytes` = *N*
:   Below this many free bytes on the cache filesystem, unreferenced blobs are
    reaped ahead of the grace. Default 21474836480 (20 GiB); 0 disables.

# THE \[trust] TABLE

Freshness of the repos this daemon signs. A repo is public once its root key
is offline; internal repos ignore these and keep a far-future expiry.

`timestamp_ttl_secs` = *N*
:   Default 345600 (4 days).

`metadata_ttl_secs` = *N*
:   Lifetime of `targets.json` and `snapshot.json`. Default 31536000 (365
    days).

`heartbeat_interval_secs` = *N*
:   How often every public repo's timestamp is re-signed. Default 21600; 0
    disables.

`root_expiry_warn_days` = *N*
:   Alert when the newest root expires sooner. Default 90.

`probe_urls` = \[ *url*, ... ]
:   Public repo base URLs whose published `metadata/timestamp.json` is probed,
    to catch a dead mirror or a stuck push. Default empty.

`probe_interval_secs` = *N*
:   Default 3600.

# THE \[alerts] TABLE

Where alerts go. With neither key set, alerts are only logged.

`ntfy_url` = *"URL"*
:   The ntfy topic.

`ntfy_token_file` = *"PATH"*
:   A file holding a bearer token, for a topic that needs one.

# THE \[web] TABLE

Read by dispatch-web(1), ignored by the daemon. Unknown keys in this table,
and an address that does not parse, stop `dispatch-web` from starting, so a
typo cannot silently leave it on loopback.

`listen` = *"ADDR:PORT"*
:   The web UI's bind address. Default `127.0.0.1:8081`.

`allowed_hosts` = \[ *name*, ... ]
:   `Host` header names accepted beside localhost, this machine's hostname and
    its first label, and IP literals. Default empty. Any other name gets 421
    Misdirected Request, which is the guard against DNS rebinding.

# LEGACY KEYS

Still parsed, not to be set on a new host: `scratch_buildroot_repo` (alias
`default_buildroot_repo`) seeds the scratch floor once when no repo in the
topology carries it; `scratch_repo_root` and `attestation_key_seed_hex` are
development-only.

# NOTES

Unknown keys outside `[web]` are ignored rather than refused. Check a change
against the factory file or this page.

# EXAMPLES

Serving the web UI on the LAN:

    [web]
    listen = "0.0.0.0:8081"
    allowed_hosts = ["ur-build.lan"]

Anyone who can reach the port reads the dashboard; every write still needs the
caller's own token. Widen it only on a trusted network.

Alerts to ntfy:

    [alerts]
    ntfy_url = "https://ntfy.example.org/builds"
    ntfy_token_file = "/etc/dispatcher/ntfy.token"

A build host that recomposes images at most every six hours:

    [compose]
    hold_off_secs = 21600

# FILES

`/etc/dispatcher/dispatch.toml`
:   This file.

`/usr/share/factory/etc/dispatcher/dispatch.toml`
:   The shipped defaults it is seeded from.

`/var/lib/dispatcher/topology.toml`
:   Registries and stage repos, written by the daemon.

`/var/lib/dispatcher/keys/`
:   Signing seeds and the auth verify key.

# SEE ALSO

dispatch-web(1), pkg-compose(1), systemd-tmpfiles(8)

`docs/components/dispatcher.md`, `docs/components/dispatch-web.md`,
`docs/design/deployment-layout.md`, `docs/design/trust.md`
