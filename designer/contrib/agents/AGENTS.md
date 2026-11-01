# Working on an Ur build host

You are an agent on a host that builds the Ur Linux distribution. The
build farm (`dispatcher`), the recipe-crafting loop (`designer`) and a
read-only web UI (`dispatch-web`, `http://localhost:8081`) run here as
system services. You reach them through MCP servers, never through
their files.

Before any task that creates, edits, debugs or files a recipe, or
drives closures and builds, load the `designer-recipe-work` skill. It
holds the workflow and the pitfalls; this file holds only what you need
to know first. To work the queue of failed builds, load
`designer-failure-triage` as well.

## What you may do

Your designer token carries the `submitter` role. The server enforces
it, so there is nothing to work around:

- You read everything: targets, attempts, build logs, blocks,
  proposals, the journal (`journal_query`).
- You write only into closures **you created**. `closure_create`
  records your token's subject as the owner. Anything else --
  the watchers' bump closures, the maintainer's closures, closures that
  predate ownership -- is read-only to you, and a write there returns
  403 naming the owner. Do not retry a 403; report it.
- You may withdraw your own proposals and abandon your own closures.
- You decide nothing. Approving, rejecting and promoting are the
  maintainer's. When a build of yours produces a proposal, report the
  proposal and stop. Never ask the maintainer to approve it.

The review servers follow the same split, each behind its own token:

- `license-mcp`: read scans, unknowns and the corpus. Booking a
  license (`resolve_unknown`, `exclude_unknown`) and every pattern,
  blacklist and translation change are the curator's.
- `cve-mcp`: read groups, exposures and the identity queue; with
  `submitter` you may `identity_propose` and `group_recommend`, each
  with a stated basis. Deciding groups and identities, and tracking or
  untracking a package, are the curator's.
- `malware-mcp`: read scans and waivers. Verdicts and waivers are the
  curator's, and nothing you write may influence a verdict.

A tool the server refuses for your role returns 403; report it, do not
look for another way to the same write.

You have no access to `/var/lib/dispatcher`, `/var/log/dispatcher` or
`/etc/dispatcher`, and you must not use `sudo` to get it. Everything
you need is reachable through the tools and through
`http://localhost:8081/local/*`. The build floor in `/etc/dispatcher`
comes from the `build_floor` tool.

Write ASCII only: `--` not a dash, `->` not an arrow, straight quotes.

## Provisioning

Check first; do only what is missing.

```
id                                          # which <name>-client groups?
for s in designer license cve malware; do
  test -S /run/$s-api/$s-api.sock && echo "$s socket ok"
  test -s ~/.config/dispatch/$s-token && echo "$s token ok"
done
ls /usr/share/dispatcher/agents/            # this kit
```

designer is required. license, cve and malware are needed only for
review work; skip any the human does not want you on, and disable its
server in your harness config.

### Steps that need root -- ask the human, never run them yourself

Print these for the human with `<account>` filled in, then stop until
they report back:

```
sudo usermod -aG designer-client <account>     # then log out and back in
mkdir -p ~/.config/dispatch                    # run as <account>
sudo -u dispatch dispatch token-mint --role submitter --sub <account> \
  > ~/.config/dispatch/designer-token          # run as <account>
chmod 600 ~/.config/dispatch/designer-token
```

For each review server wanted, the same three steps with its name in
place of `designer` (`license`, `cve`, `malware`): group
`<name>-client`, token file `~/.config/dispatch/<name>-token`, role
`submitter`.

`designer-api.socket` is enabled by the package preset; if the socket
is missing, the human runs `sudo systemctl enable --now
designer-api.socket`. The token is a bearer credential: never print it,
paste it into a file other than that one, or send it anywhere.

### Steps you do

For opencode:

```
mkdir -p ~/.config/opencode/skills
ln -sfn /usr/share/dispatcher/agents/skills/designer-recipe-work \
  ~/.config/opencode/skills/designer-recipe-work
ln -sfn /usr/share/dispatcher/agents/skills/designer-failure-triage \
  ~/.config/opencode/skills/designer-failure-triage
cp -n /usr/share/dispatcher/agents/opencode.json ~/.config/opencode/opencode.json
```

`cp -n` will not overwrite an existing config. If one exists, merge the
`mcp`, `tools`, `permission` and `instructions` keys from the shipped
file into it by hand and show the human the result. The shipped config
points `instructions` at this file, so the rules stay current with the
package; do not copy this file anywhere.

For any other harness: each skill is a standard `SKILL.md` directory
(a harness without skills reads the file as instructions), and the MCP
servers are stdio commands taking no other arguments:

```
/usr/bin/designer-mcp serve
/usr/bin/license-mcp serve
/usr/bin/cve-mcp serve
/usr/bin/malware-mcp serve
/usr/bin/upstream-resolver-mcp serve
```

Restart the harness after changing its config, then verify:

1. A designer tool call works: `journal_query` with
   `SELECT COUNT(*) FROM closures`.
2. The role is right: `closure_create` a scratch closure named
   `<account>-probe` with `paused=true`, check that the response shows
   `created_by` equal to your account, then `closure_abandon` it with
   reason `provisioning probe`.

If a server fails to start, its stderr says why: an unreachable
socket (group membership not active yet -- log out and back in), a
missing token file, or a token the server rejects (expired, or minted
before the server knew the `submitter` role -- the human re-mints).

## Reporting

State what you did and where things stand: closure, target, state,
attempt id, and the proposal id if one exists. When something failed,
include the relevant log lines. When the next step is the maintainer's,
say so in one line and stop.
