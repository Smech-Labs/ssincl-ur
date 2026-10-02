# live-install -- build, install, release.
#
# Cargo builds and tests; this file is for the release chore: stamping a tag,
# rolling a reproducible tarball, and dropping the binary and its auxiliary
# files into a DESTDIR for a package to pick up. `make help` lists the targets.
#
# The version is read from Cargo.toml, the single source of truth, so nothing
# here can drift from it.

NAME    := live-install
VERSION := $(shell sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -1)

PREFIX    ?= /usr
BINDIR    ?= $(PREFIX)/bin
DATADIR   ?= $(PREFIX)/share
APPDIR    ?= $(DATADIR)/applications
POLKITDIR ?= $(DATADIR)/polkit-1/actions
ICONDIR   ?= $(DATADIR)/icons/hicolor/scalable/apps
DOCDIR    ?= $(DATADIR)/doc/$(NAME)

CARGO   ?= cargo
INSTALL ?= install
DISTDIR ?= dist
TARBALL := $(DISTDIR)/$(NAME)-$(VERSION).tar.zst

CARGO_FLAGS ?= --features gui

.PHONY: all build test clippy clean install install-aux dist distcheck \
        tag bump version help

all: build

build:
	$(CARGO) build --release --locked $(CARGO_FLAGS)

test:
	$(CARGO) test --locked $(CARGO_FLAGS)

clippy:
	$(CARGO) clippy --locked --all-targets $(CARGO_FLAGS) -- -D warnings

clean:
	$(CARGO) clean
	rm -rf $(DISTDIR)

# --- install ----------------------------------------------------------------
#
# Split the way the sibling projects split it: `install` is the complete local
# install and depends on `build`; `install-aux` is everything that is not the
# compiled binary and depends on NOTHING, so it is reachable from the packaging
# sandbox where there is no cargo. The recipe stages the binary with the
# rustcrate probe and then calls
#
#     make -C /build install-aux DESTDIR="$$DESTDIR"

install: build install-aux
	$(INSTALL) -D -m 0755 target/release/$(NAME) $(DESTDIR)$(BINDIR)/$(NAME)
	$(INSTALL) -D -m 0755 target/release/$(NAME)-gui $(DESTDIR)$(BINDIR)/$(NAME)-gui
	$(INSTALL) -D -m 0644 COPYING $(DESTDIR)$(DOCDIR)/COPYING

install-aux:
	@for f in desktop/*.desktop; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(APPDIR)/$${f#desktop/} || exit 1; \
	done
	@for f in polkit/*.policy; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(POLKITDIR)/$${f#polkit/} || exit 1; \
	done
	@for f in icons/*.svg; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(ICONDIR)/$${f#icons/} || exit 1; \
	done
	@for f in share/*; do \
		test -e "$$f" || continue; \
		$(INSTALL) -D -m 0644 "$$f" $(DESTDIR)$(DATADIR)/$(NAME)/$${f#share/} || exit 1; \
	done
	@test -f README.md && \
		$(INSTALL) -D -m 0644 README.md $(DESTDIR)$(DOCDIR)/README.md || true

# --- release ----------------------------------------------------------------

version:
	@echo $(VERSION)

# make bump NEW=0.2.0 -- edit the version and commit it, lock included. The
# lock carries the version too, and `--locked` builds refuse to run when the
# two disagree, so bumping only Cargo.toml breaks the release build later.
bump:
	@test -n "$(NEW)" || { echo "usage: make bump NEW=<version>" >&2; exit 1; }
	@git diff --quiet -- Cargo.toml Cargo.lock \
		|| { echo "Cargo.toml or Cargo.lock has uncommitted changes" >&2; exit 1; }
	sed -i 's/^version = "$(VERSION)"$$/version = "$(NEW)"/' Cargo.toml
	@# The sed above has already edited the tree, so anything that fails after
	@# it must put the tree back. Without this a failed re-resolve leaves
	@# Cargo.toml bumped, Cargo.lock behind, and nothing committed -- which is
	@# the half-state the dirty-tree guard at the top exists to prevent.
	@# Not --offline: a dependency change can need the index, and a bump is
	@# exactly when the dependency set has just changed.
	$(CARGO) metadata --format-version 1 >/dev/null \
		|| { git checkout -- Cargo.toml Cargo.lock; \
		     echo "bump: re-resolve failed; tree restored" >&2; exit 1; }
	$(MAKE) --no-print-directory version | grep -qx '$(NEW)' \
		|| { echo "bump did not take; check Cargo.toml" >&2; exit 1; }
	git commit -m "release: $(NEW)" Cargo.toml Cargo.lock
	@echo "now: make test && make tag"

# Tags are the bare version, no `v` prefix. That string is not cosmetic: the
# packaging recipe fetches <forge>/archive/<tag>.tar.gz, so the tag name is
# half the source URL.
tag:
	@git diff --quiet && git diff --cached --quiet \
		|| { echo "working tree is dirty; commit first" >&2; exit 1; }
	@if git rev-parse -q --verify refs/tags/$(VERSION) >/dev/null; then \
		echo "tag $(VERSION) already exists" >&2; exit 1; \
	fi
	git tag -a $(VERSION) -m "release: $(VERSION)"
	@echo "tagged $(VERSION); next: make dist"

dist: $(TARBALL)

# git archive, so the tarball is exactly the committed tree: no target/, no
# stray scratch files, byte-identical for anyone re-rolling it from the same
# commit. It archives HEAD, so uncommitted work is silently absent.
$(TARBALL): FORCE
	@git diff --quiet && git diff --cached --quiet \
		|| echo "warning: tree is dirty; archiving HEAD, not the working tree" >&2
	@mkdir -p $(DISTDIR)
	git archive --format=tar --prefix=$(NAME)-$(VERSION)/ HEAD | zstd -19 -T0 -f -o $@
	cd $(DISTDIR) && sha256sum $(notdir $@) > $(notdir $@).sha256
	@echo "wrote $@"

# Prove the tarball is self-sufficient: unpack it elsewhere and run the suite
# from there. Catches a file that only ever existed untracked.
distcheck: dist
	@tmp=$$(mktemp -d) || exit 1; \
	trap 'rm -rf "$$tmp"' EXIT; \
	tar -C "$$tmp" -xf $(TARBALL) || exit 1; \
	$(MAKE) -C "$$tmp/$(NAME)-$(VERSION)" test || exit 1; \
	echo "distcheck ok: $(TARBALL)"

FORCE:

help:
	@echo "$(NAME) $(VERSION)"
	@echo
	@echo "  build          cargo build --release --locked"
	@echo "  test           cargo test --locked"
	@echo "  clippy         lint, warnings as errors"
	@echo "  install-aux    everything but the binary; no cargo, for packaging"
	@echo "  install        DESTDIR/PREFIX install"
	@echo "  version        print the manifest version"
	@echo "  bump NEW=x.y.z bump the version and commit it, lock included"
	@echo "  tag            annotated tag $(VERSION), clean tree only"
	@echo "  dist           $(TARBALL) + .sha256"
	@echo "  distcheck      unpack the tarball elsewhere and run the suite"
	@echo "  clean          cargo clean, remove $(DISTDIR)/"
