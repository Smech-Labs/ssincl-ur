# SSINCL rolling intake cycle

This experimental Rust runner lives in the secondary Ur fork. It is not a replacement for upstream-watcher, SmechDispatch, or repository promotion. One persisted timeline controls both package imports and toolchain checks. A failed lane can retry within the current window without repeating a successful lane. A new window starts on schedule even if the last candidate failed; skipped windows coalesce instead of running a backlog. An advisory lock excludes overlapping runs using the same state directory.

```
interval_days = 7                  # integer, 1 through 30
state_dir = "cycle-state"
candidate_base = "candidates/gcc-transition-1"
package_import = ["/opt/ssincl/bin/smech-upstream-watcher", "watch", "--once", "--dispatch-config", "/etc/ssincl/dispatch.toml", "--designer-mcp", "/opt/ssincl/bin/smech-curate-mcp serve", "--state-root", "/var/lib/ssincl/upstream"]
stage0_command = ["/opt/ssincl/bin/smechstage0"]
```

Run `ssincl-cycle /etc/ssincl/cycle.toml` from a scheduler on the build worker. Paths are relative to the config directory unless absolute. Run it immediately for the first cycle, then use an hourly scheduler invocation for recovery and cadence checks; no build/import runs between windows unless a lane failed. Avoid running a continuous watcher against the same feed if the one-shot job is meant to govern its intake cadence. Use a distinct state directory per deployment.

`candidate_base` may be a symlink to the approved, isolated stage0 directory for one toolchain generation. Prepare its pinned Alpine seed, crosstool-NG trust keyring, DAG, and lock before running. Each window compares the DAG and lock SHA-256 values to the last locally validated candidate. Identical inputs skip the toolchain build even if the approved pointer moves; changed inputs require a separate candidate directory. Within a window, retries use the originally selected directory. Leave that directory immutable except for stage0's own outputs. The runner uses the existing `fetch` verification without `--pin`, builds the candidate, and requires `gate --selftest`. It uses only stage0's local test signing key. `cycle.json` records the shared window and the last locally validated candidate; it is not an approval or a release signature.

This slice does not discover and pin new toolchain versions, rebuild all affected consumers, upload packages, or promote repository snapshots. For CDE, the resulting toolchain and downstream rebuilds must enter `rolling-testing` together. Only the tested set can later be promoted to `rolling`; the runner never writes to either live channel. Existing upstream-watcher submits package candidates through SmechCurate; that service's downstream build and publication policy is configured independently.

`cargo test --locked` runs the integration suite against temporary subprocesses. The suite does not contact upstreams, sign or publish release packages, or compile a real toolchain.

Ur integration is based on Auke Kok and The Ur Project's upstream-watcher and designer tooling. This standalone crate uses GPL-3.0-or-later, matching the fork.
