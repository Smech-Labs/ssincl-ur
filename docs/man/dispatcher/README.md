# dispatcher manual pages

Unix manual pages for the producer-side stack, in roff (`man(7)`) source,
written by hand. The code is the source of truth these pages describe:
`dispatcher/src/config.rs` and `dispatcher/contrib/factory/dispatch.toml` for
the policy file, `dispatch-web/src/main.rs` and `dispatch-web/src/config.rs`
for the web server.

| Page | Covers |
|---|---|
| [`dispatch-web.1`](dispatch-web.1) | `serve`, `check-config`, `version`; the listener and `Host` guard |
| [`dispatch.toml.5`](dispatch.toml.5) | `/etc/dispatcher/dispatch.toml` -- every section, `[web]` included |

```
man ./dispatch-web.1
man ./dispatch.toml.5
```
