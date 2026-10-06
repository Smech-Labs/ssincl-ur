# dispatcher manual pages

Unix manual pages for the producer-side stack. Each page is authored in
markdown (`<page>.md`) and rendered to roff with mandown; the rendered roff is
committed beside it, so nothing that builds or packages them needs mandown.
After editing a page, run `make man` here; `make man-check` fails when a
committed page is stale.

The code is the source of truth these pages describe:
`dispatcher/src/config.rs` and `dispatcher/contrib/factory/dispatch.toml` for
the policy file, `dispatch-web/src/main.rs` and `dispatch-web/src/config.rs`
for the web server.

| Page | Covers |
|---|---|
| [`dispatch-web.1.md`](dispatch-web.1.md) | `serve`, `check-config`, `version`; the listener and `Host` guard |
| [`dispatch.toml.5.md`](dispatch.toml.5.md) | `/etc/dispatcher/dispatch.toml` -- every section, `[web]` included |

```
make man-read
```
