> **Archived.** SSINCL is closed as a standalone project and this repository is read-only. It is not deleted. Please read [ARCHIVED.md](ARCHIVED.md).

# SSINCL Ur

This is Smech Labs' fork of [The Ur Project](https://ur.foo-projects.org/). Its build and packaging tools are being adapted for **SSINCL Is Not Clear Linux (SSINCL)**, the project that will replace SmechOS's `spk-compile.py` workflow.

**Status:** SmechOS is still early and is not a rolling release today. The goal is a rolling Plasma distribution; the SSINCL transition is work in progress. This repository contains the tooling, not a finished distro or installer.

## Where to start

- [Package recipes](https://github.com/Smech-Labs/ssincl-recipes): browse the `rolling/` tree if you want to work on a package or report a recipe issue.
- [Packaging design](SPK-DIR.md): see the in-progress `spk/` format and tools. Don't assume every recipe has already moved to the new format.
- [Tool map](SMECH.md): see which Ur components became Smech Labs tools, including SmechDispatch, SmechAutobuild, and SmechCompose.
- [Stage0](https://github.com/Smech-Labs/ssincl-stage0): see the bootstrap graph and pinned sources. The companion repositories are [SmechStage0](https://github.com/Smech-Labs/smechstage0), [SmechToolchain](https://github.com/Smech-Labs/smechtoolchain), and the [`.spkg` format and codec](https://github.com/Smech-Labs/spkg).

The default branch is the public SSINCL work in progress. If you want to contribute, start with the piece you want to improve. For build issues, include the commit, the package or tool, and the relevant log excerpt.

## Upstream and license

The original Ur Project was created by **Auke Kok (sofar)** and built with its contributors. This fork keeps upstream notices. See [LICENSE](LICENSE) for GPL-3.0-or-later; individual components may carry other notices. The [previous upstream-oriented README](https://github.com/Smech-Labs/ssincl-ur/blob/eb033dd77fbbfd0af29bdca9f7bd013b508e324d/README.md) is still available in history, but its setup instructions describe Ur and are not an SSINCL quick start.
