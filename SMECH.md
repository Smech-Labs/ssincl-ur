# ur-project (Smech Labs fork of The Ur Project, Burisuxil family)

One upstream monorepo, several Smech Labs tools. Crate folders keep their
upstream names so the soft fork can rebase on Ur's `main` (plan D5).

| Smech Labs name | Crates |
|---|---|
| SmechDispatch | dispatcher, dispatch-cli, dispatch-web, dispatch-tui |
| SmechAutobuild | autobuilder-* |
| SmechPkgCore | pkg-* libraries |
| SmechCompose | compose-* |
| SmechRepo | repo-*, pkg-tuf |
| SmechCurate | designer |

Upstream license: GPL-3.0-or-later (kept). SSINCL work lives on `ssincl/main`.
Registry of all SSINCL tools: `ssincl/stage0` -> `TOOLS.md`.

## Credits

Original work: **The Ur Project** by **Auke Kok (sofar)**, its author and
maintainer (https://ur.foo-projects.org/), and its contributors. Licensed
GPL-3.0-or-later; all upstream notices are kept. Smech Labs only adds the
SSINCL changes on `ssincl/main` and the Smech Labs name.
