# The Ur Project -- build, install and seed the producer stack.
#
# This Makefile builds the binaries, installs the payload an Ur Project
# machine gets, and seeds the state tree that payload expects.
#
# The default deployment builds its OWN recipes into a Dev repo and
# consumes the layers beneath it -- Base and Common -- as signed bytes
# federated from a peer. Nothing is bootstrapped locally.
#
#     make release                             build
#     sudo make install                        payload to /usr, /etc
#     sudo make init FEDERATION_URL=https://... account, /var tree, keys,
#                                              catalog, dev registry, Dev repo
#     # drop the peer's 1.root.json at each federated trust_root_path, then
#     sudo -u dispatch smech-dispatch base-sync      mirror Base + Common
#     sudo make enable                         preset, then start
#
# `make all` is step one plus a reminder of the rest.
#
# install must precede init twice over: init provisions via
# systemd-sysusers and systemd-tmpfiles, which read the drops install
# puts in /usr/lib, and it drives the INSTALLED binaries rather than
# building any (a sudo target must never invoke cargo). On a
# packaged system the trigger ruleset fires those instead, and
# `dispatch init` mints the keys, so init's job there is corpus seeding
# only.
#
# Bootstrapping locally instead of federating is a separate, optional
# path taken AFTER init -- it converts Fedora RPMs into a stage0 seed:
#
#     make -jN seed          stage0 pkgs from Fedora RPMs (heavy, network)
#     sudo make import-stage0
#     # repoint Dev's buildroot_repo to "stage0" in topology.toml, then
#     make seed-recipes      the stage1 floor recipes + closure
#
# ROOT=<dir> re-roots /etc, /var and /run for staging, the same way the
# binaries' hidden --root does, so the whole flow runs unprivileged
# against a throwaway tree. DESTDIR=<dir> stages an install payload.
#
# Layout contract: docs/design/deployment-layout.md.
# Unit inventory: docs/design/systemd-units.md.
# Bootstrap-asset lifecycle: docs/design/build-assets.md.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.SILENT:

# --- paths -----------------------------------------------------------

REPO        := $(CURDIR)

# Every path below is the deployment layout, the same one deploy-env
# compiles into the binaries: docs/design/deployment-layout.md. There is
# no data root -- recipes, catalog, repo and bootstrap tarballs are all
# state, and state lives under /var/lib/dispatcher.
#
# ROOT re-roots the whole tree for staging, exactly as the binaries'
# hidden `--root` does. Empty (the default) means the real system.
ROOT     ?=
# Where Base and Common are federated from. A fresh deployment builds its
# own recipes into Dev and consumes the lower layers as signed bytes from
# a peer, so this is the one thing most operators need to set. The
# placeholder is the design docs' example host; point it at a real repo
# server (repo-server serves :8082) before `dispatch base-sync`.
FEDERATION_URL ?= https://repo.ur.example

# The service account, and the size of the subordinate id range the build
# sandbox's user namespace needs.
DISPATCH_USER ?= dispatch
SUBID_COUNT   ?= 65536
# `,` separates $(if) arguments, so a literal one needs indirection.
comma    := ,
ROOT_ARG := $(if $(strip $(ROOT)),--root $(strip $(ROOT)),)

STATEDIR   := $(ROOT)/var/lib/dispatcher
CACHEDIR   := $(ROOT)/var/cache/dispatcher
CONFIG     := $(ROOT)/etc/dispatcher

CATALOG     := $(STATEDIR)/catalog
# catalog crate validation requires tuf_root_path to live under trust/.
TRUST       := $(CATALOG)/trust
RECIPES     := $(STATEDIR)/recipes/dev
IMAGES      := $(STATEDIR)/images
COMPOSITIONS := $(STATEDIR)/compositions
STAGE_REPO  := $(STATEDIR)/repo/Dev
STATE       := $(STATEDIR)/state
BOOTSTRAP   := $(STATEDIR)/bootstrap
KEYS        := $(STATEDIR)/keys
STAGE0_REPO := $(STATEDIR)/repo/stage0
DESIGNER    := $(STATEDIR)/designer
CLOSURES    := $(STATEDIR)/closures
# designer rule-export/-import default here: a sibling of the designer
# dir, because bundles are meant to be shared where journals are not.
KNOWLEDGE   := $(STATEDIR)/knowledge
LICENSE_REF := $(STATEDIR)/license/reference
CACHE_ROOT  := $(CACHEDIR)/sources
GPG_CACHE          := $(STATEDIR)/upstream-keys-cache
GPG_BOOTSTRAP_LIST := $(STATEDIR)/upstream-keys-bootstrap.list

BA          := $(REPO)/bootstrap-assets
BA_SCRIPTS  := $(BA)/scripts
BA_RECIPES  := $(BA)/recipes
BA_OUT      := $(BA)/out
BA_LOGS     := $(BA)/.build-logs
BA_HASHES   := $(BA)/hashes.toml
BA_KEYS     := $(BA)/keys

# Where the seeding targets find the binaries they drive. init and
# friends run under sudo, and a sudo target must never invoke cargo:
# that compiles as root and leaves root-owned files in target/ and in
# the cargo registry. So they use the INSTALLED binaries, which step 2
# put there, and never build.
#
# Override for a staged tree, e.g.
#   make install DESTDIR=/tmp/s
#   make init ROOT=/tmp/r BINROOT=/tmp/s/usr/bin
# or point at a plain cargo build: BINROOT=$(REPO)/target/release
# Deferred (`=`, not `:=`) on purpose: BINDIR is defined further down,
# and immediate expansion here silently yielded /dispatch.
BINROOT      ?= $(BINDIR)
DISPATCH_BIN  = $(BINROOT)/smech-dispatch
DESIGNER_BIN  = $(BINROOT)/smech-curate
# Not an installed binary: a cargo example, so it stays a repo path and
# `make build` produces it. import-stage0 checks rather than builds.
IMPORT_BIN   := $(REPO)/target/debug/examples/import_to_stage_repo

# --- install (packaging) --------------------------------------------
#
# `make install` produces exactly what the `dispatch` recipe installs on a
# system. DESTDIR stages it for packaging; the recipe calls
# install-aux from post_install, so that target must never depend on a
# build. Layout contract: docs/design/deployment-layout.md.
PREFIX        ?= /usr
BINDIR        ?= $(PREFIX)/bin
DATADIR       ?= $(PREFIX)/share
SYSCONFDIR    ?= /etc
LOCALSTATEDIR ?= /var
UNITDIR       ?= $(PREFIX)/lib/systemd/system
PRESETDIR     ?= $(PREFIX)/lib/systemd/system-preset
SYSUSERSDIR   ?= $(PREFIX)/lib/sysusers.d
TMPFILESDIR   ?= $(PREFIX)/lib/tmpfiles.d
POLKITDIR     ?= $(DATADIR)/polkit-1/rules.d
FACTORYDIR    ?= $(DATADIR)/factory
DOCDIR        ?= $(DATADIR)/doc/dispatcher

BINS := smech-dispatch smech-dispatch-cli smech-dispatch-tui smech-dispatch-web smech-curate \
        smech-curate-api smech-curate-mcp smech-license-api smech-license-mcp smech-license-opinion smech-cve-api smech-cve-mcp smech-cve-identity-opinion \
        smech-malware-api smech-malware-mcp smech-upstream-resolver-api smech-upstream-resolver-mcp \
        smech-cve-watcher smech-bump-watcher smech-upstream-watcher smech-repo-search

# The units the preset enables -- every unit the stack ships, watchers
# included. A watcher decides its own scope from the topology rather than
# from whether it is running (cve-watcher gates on `watch_cve` per stage
# repo and exits when no repo asks; bump-watcher takes its layers from
# dispatch.toml's release-mode registries), so enabling one on a node that
# names nothing for it costs nothing. Turn one off deliberately with
# `systemctl disable --now <name>`.
UNIT_NAMES  := dispatcher designer-run dispatch-web designer-api license-api \
               malware-api cve-api upstream-resolver-api upstream-watcher \
               cve-watcher bump-watcher

# Designer dispatcher token: long-lived (10y) operator-role token,
# verified by the daemon against the auth pubkey baked into
# dispatch.toml. Re-minting against the same auth seed yields an
# equally valid token, so init mints only when absent.
TOKEN_EXP_SECS := 315360000

# clean-work: `make clean-work DRY_RUN=1` to preview.
GC_FLAGS := $(if $(DRY_RUN),--dry-run,)

# One stamp-file target per recipe so `make -j[N] seed` both
# parallelizes (make's job server) and skips up-to-date recipes
# (make's timestamp check). A stamp is touched only on a successful
# conversion, so failed/changed recipes reconvert on the next run.
SEED_RECIPES := $(sort $(basename $(notdir $(wildcard $(BA_RECIPES)/*.toml))))
SEED_STAMPS  := $(addprefix $(BA_LOGS)/,$(addsuffix .stamp,$(SEED_RECIPES)))

# A recipe reconverts when its .toml or any conversion script changes.
SEED_DEPS := $(BA_SCRIPTS)/build.sh $(BA_SCRIPTS)/convert-rpm.sh \
             $(BA_SCRIPTS)/sign-manifest.sh

# Built once by the `warmup` target; exported here so every per-recipe
# conversion finds it and skips its own cargo build of dump_canonical
# (sign-manifest.sh's UR_DUMP_CANONICAL escape hatch).
export UR_DUMP_CANONICAL := $(REPO)/target/debug/examples/dump_canonical

.PHONY: help all seed warmup stage0-key designer-init prime-recipes \
        seed-recipes seed-suggest init import-stage0 mcp install install-bin install-aux \
        enable restart shutdown build release install-manifest provision require-bins \
        web-auth-token designer-token gpg-cache-bootstrap license-corpus \
        license-corpus-custom export dist clean-work clean \
        version bump test tag

# --- help (default) --------------------------------------------------

help:
	@echo "The Ur Project -- build, install and seed the producer stack."
	@echo
	@echo "state root:  $(STATEDIR)"
	@echo "config:      $(CONFIG)"
	@echo "(ROOT=<dir> re-roots both, for staging)"
	@echo
	@echo "First-time bring-up (ordering matters):"
	@echo "  1. make release       cargo build --release --workspace"
	@echo "  2. sudo make install  binaries to $(BINDIR), units + tmpfiles + factory config"
	@echo "                        (DESTDIR=<dir> stages instead; make install-manifest lists it)"
	@echo "  3. sudo make init FEDERATION_URL=https://<peer>"
	@echo "                        provision (sysusers + tmpfiles: the dispatch account and the"
	@echo "                        /var tree it owns -- needs step 2 to have dropped the configs"
	@echo "                        they read, and the binaries it drives), then seed keys,"
	@echo "                        catalog, trust roots, the dev registry and the Dev repo."
	@echo "                        Base and Common are registered as federated floors."
	@echo "                        Needs root unless ROOT= is set. Never runs cargo."
	@echo "  4. install the peer's 1.root.json at each federated trust_root_path, then"
	@echo "     sudo -u dispatch smech-dispatch base-sync    mirror Base + Common"
	@echo "  5. sudo make enable   start the services (init already reloaded and preset them)"
	@echo
	@echo "  Your recipes go in the 'dev' registry and build into Dev, the only repo"
	@echo "  this node signs. Base and Common are consumed as signed bytes, never built."
	@echo
	@echo "Optional, AFTER init -- bootstrap locally instead of federating:"
	@echo "  make -jN seed         stage0 pkgs from Fedora RPMs (heavy, network)"
	@echo "  sudo make import-stage0"
	@echo "  repoint Dev's buildroot_repo to \"stage0\" in $(STATEDIR)/topology.toml"
	@echo "  make seed-recipes     the stage1 floor recipes + the 'stage1' closure"
	@echo
	@echo "Packaging:"
	@echo "  make install          install-bin + install-aux"
	@echo "  make install-bin      the $(words $(BINS)) binaries, from target/release"
	@echo "  make install-aux      everything else, globbed from */contrib/. No build"
	@echo "                        prerequisite: the recipe calls this from post_install."
	@echo "  make install-manifest print what install-aux would place, without staging it"
	@echo
	@echo "Day-to-day:"
	@echo "  make restart          restart the services"
	@echo "  make shutdown         stop the services"
	@echo "  make seed-suggest     queue the rest of stage1 (toolchain + core userland) as NAME-ONLY"
	@echo "                        seeds in the 'stage1' closure; the upstream-resolver fills in"
	@echo "                        URL/version/sig per name. Idempotent (skips already-present names)."
	@echo "  make prime-recipes    (re)register $(RECIPES) into the cache + registry.toml"
	@echo "  make import-stage0    (re)import bootstrap-assets/out into $(STAGE0_REPO)"
	@echo "  make mcp              write .mcp.json + mint $(KEYS)/designer.token"
	@echo "  make gpg-cache-bootstrap  prime $(GPG_CACHE)/ from upstream-keys-bootstrap.list"
	@echo "                        (per-dev fetch cache for the upstream-resolver; not a trust store)"
	@echo "  make export           tar the curated knowledge (recipes/registries, compositions,"
	@echo "                        catalog.toml, rule bundles, license corpus -- never key material) into"
	@echo "                        ./export-<date>.tar for moving between machines/clones"
	@echo "  make clean-work       GC stale builder work dirs (DRY_RUN=1 to preview)"
	@echo "  make clean            cargo clean + drop .build-logs"
	@echo
	@echo "Release (the tag is the version; nothing is committed):"
	@echo "  make version          the newest version tag"
	@echo "  make bump [NEW=x.y.z] pick and check the next version (default: next patch)"
	@echo "  make test             cargo test --workspace --locked"
	@echo "  make tag              tag HEAD with the version bump picked"
	@echo "  make dist             dist/ur-project-<tag>.tar.gz, version baked in"
	@echo
	@echo "Run automatically as prerequisites (rarely invoked directly):"
	@echo "  build  stage0-key  designer-init  warmup"

# --- full bring-up ---------------------------------------------------
#
# Ordered explicitly via recursive make so -j cannot reorder the
# phases: seed must populate bootstrap-assets/out before init imports
# it into the stage0 repo.

# The one step that does not need root, plus the sequence that follows.
# `seed` is deliberately not here: bootstrapping locally is the optional
# path, and the default deployment federates Base and Common instead.
all: release
	echo
	echo "release done. Next:"
	echo "  sudo make install"
	echo "  sudo make init FEDERATION_URL=https://<peer>"
	echo "  # drop the peer's 1.root.json at each federated trust_root_path"
	echo "  sudo -u dispatch smech-dispatch base-sync"
	echo "  sudo make enable"

# --- build the binaries init + the units depend on ------------------
#
# `build` is the dev/seed build: the dispatch binary (token-mint,
# check-config) and the pkg-format importer example. `release` is what
# install-bin copies from.

build:
	cargo build -p smech-dispatcher --bin smech-dispatch
	cargo build -p smech-pkg-format --example import_to_stage_repo

# Refuse rather than compile. Reached from targets that run under sudo,
# where invoking cargo would build as root.
require-bins:
	missing=
	for b in "$(DISPATCH_BIN)" "$(DESIGNER_BIN)"; do
	    [ -x "$$b" ] || missing="$$missing $$b"
	done
	if [ -n "$$missing" ]; then
	    echo "error: missing binaries:$$missing" >&2
	    echo "  install them first:  make release && sudo make install" >&2
	    echo "  or point elsewhere:  BINROOT=$(REPO)/target/release" >&2
	    exit 1
	fi

release:
	cargo build --release --workspace

# --- stage0-key: ed25519 keypair that signs converted stage0 pkgs --
#
# bootstrap-assets/scripts/build.sh (and sign-manifest.sh) refuse to
# run without keys/id_ed25519{,.pub}. The keypair is gitignored (only
# keys/README.md is tracked), so a fresh clone has none. Generate-if-
# absent, never overwrite: this key is operational, not a trust root,
# and re-signing already-converted content with a fresh key is point-
# less churn. PKCS#8 PEM is mandatory (openssl pkeyutl -sign -rawin
# does not accept the OpenSSH format) -- see bootstrap-assets/keys/
# README.md.

stage0-key:
	if [ ! -f "$(BA_KEYS)/id_ed25519" ] || [ ! -f "$(BA_KEYS)/id_ed25519.pub" ]; then
	    mkdir -p "$(BA_KEYS)"
	    openssl genpkey -algorithm ed25519 -out "$(BA_KEYS)/id_ed25519"
	    openssl pkey -in "$(BA_KEYS)/id_ed25519" -pubout -out "$(BA_KEYS)/id_ed25519.pub"
	    chmod 0600 "$(BA_KEYS)/id_ed25519"
	    echo "  generated stage0 signing keypair under $(BA_KEYS)/"
	fi

# --- seed: bootstrap-assets (was scripts/build-all.sh) --------------
#
# Convert every recipe under bootstrap-assets/recipes/*.toml via
# scripts/build.sh (rpm2cpio + deterministic tar.zst + manifest +
# detached ed25519 sig), then rewrite hashes.toml with one pinned
# entry per successful payload.
#
# Each recipe is a stamp-file target ($(BA_LOGS)/<name>.stamp), so
# `make -jN seed` both parallelizes (make's job server) and skips
# recipes whose stamp is newer than the recipe .toml and the
# conversion scripts -- repeat runs only reconvert what changed or
# what previously failed. `make seed` with no -j is serial; bare `-j`
# is unbounded. To force a full reconvert: `make clean` (drops
# .build-logs) or rm a single .stamp.
#
# `warmup` (an order-only prereq of every conversion, so it completes
# first and exactly once) primes the two shared-state pieces a cold
# parallel run would otherwise race:
#   - target/debug/examples/dump_canonical (cargo build once;
#     UR_DUMP_CANONICAL, exported above, then lets every
#     conversion skip it).
#   - bootstrap-assets/.rpmdb (the private Fedora keyring; imported
#     once, read-only and concurrency-safe thereafter).
# Each conversion fetches/writes uniquely-named files under
# .rpm-cache/ and out/, so the fan-out itself shares nothing.
#
# Does not fail-fast: a failed conversion writes a .failed marker, does
# NOT touch its stamp (so it reconverts next run), and still exits 0 so
# make keeps scheduling the rest; the seed join target reports the
# offenders and exits 1.

warmup: stage0-key
	mkdir -p "$(BA_OUT)" "$(BA_LOGS)"
	cargo build --quiet --manifest-path "$(REPO)/Cargo.toml" -p smech-pkg-format --example dump_canonical
	if [ ! -d "$(BA)/.rpmdb" ]; then
	    mkdir -p "$(BA)/.rpmdb"
	    rpmkeys --dbpath="$(BA)/.rpmdb" --import "$(BA_KEYS)/fedora-43.asc" >/dev/null
	fi

$(SEED_STAMPS): $(BA_LOGS)/%.stamp: $(BA_RECIPES)/%.toml $(SEED_DEPS) | warmup
	if "$(BA_SCRIPTS)/build.sh" "$*" > "$(BA_LOGS)/$*.log" 2>&1; then
	    rm -f "$(BA_LOGS)/$*.failed"
	    touch "$@"
	    echo "  ok   $*"
	else
	    : > "$(BA_LOGS)/$*.failed"
	    echo "  FAIL $*  (see $(BA_LOGS)/$*.log)"
	fi

seed: $(SEED_STAMPS)
	if [ -z "$(strip $(SEED_RECIPES))" ]; then
	    echo "error: no recipes found under $(BA_RECIPES)" >&2
	    exit 1
	fi
	ok=()
	failed=()
	for name in $(SEED_RECIPES); do
	    if [ -e "$(BA_LOGS)/$$name.failed" ]; then failed+=("$$name"); else ok+=("$$name"); fi
	done
	awk_get() {
	    awk -v key="$$1" '
	        $$0 ~ "^" key "[[:space:]]*=" {
	            line = $$0
	            sub(/^[^=]*=[[:space:]]*/, "", line)
	            sub(/^"/, "", line); sub(/".*/, "", line)
	            print line; exit
	        }' "$$2"
	}
	{
	    printf '# Pinned sha256 + size + recipe pointer for each artifact this\n'
	    printf '# component produces. Regenerated wholesale by `make seed`;\n'
	    printf '# do not hand-edit.\n#\n'
	    printf '# Schema lives in ../docs/design/build-assets.md.\n\n'
	    for name in "$${ok[@]}"; do
	        recipe_path="$(BA_RECIPES)/$$name.toml"
	        un=$$(awk_get ur_name "$$recipe_path")
	        uv=$$(awk_get ur_version "$$recipe_path")
	        ur=$$(awk_get ur_release "$$recipe_path")
	        ua=$$(awk_get ur_arch "$$recipe_path")
	        payload="$(BA_OUT)/$$un-$$uv-$$ur.$$ua.tar.zst"
	        if [ ! -f "$$payload" ]; then
	            echo "warning: $$name reported ok but $$payload is missing" >&2
	            continue
	        fi
	        sha=$$(sha256sum "$$payload" | awk '{print $$1}')
	        size=$$(stat -c '%s' "$$payload")
	        printf '[%s]\n' "$$name"
	        printf 'sha256       = "%s"\n' "$$sha"
	        printf 'size_bytes   = %s\n' "$$size"
	        printf 'recipe       = "recipes/%s.toml"\n' "$$name"
	        printf 'generated_by = "scripts/build.sh"\n\n'
	    done
	} > "$(BA_HASHES).tmp"
	mv -- "$(BA_HASHES).tmp" "$(BA_HASHES)"
	echo
	echo "summary: ok=$${#ok[@]} failed=$${#failed[@]} hashes=$(BA_HASHES)"
	if [ $${#failed[@]} -gt 0 ]; then
	    echo
	    echo "failed recipes:"
	    for name in "$${failed[@]}"; do echo "  $$name  (log: $(BA_LOGS)/$$name.log)"; done
	    exit 1
	fi

# --- designer-init: bootstrap the designer data dir -----------------
#
# designer-run.service crash-loops on a fresh tree because `designer
# run` opens its config.toml and pid file before anything creates them.
# `designer init` is the supported bootstrap: it creates the data dir
# and journal and writes config.toml from a template.
#
# That template used to carry RELATIVE defaults (data/state/api.sock and
# friends) resolved against the invoking cwd, so this target rewrote
# them with sed. It no longer does: the template is built from the same
# deploy_env Layout the daemons use, and `designer init --root` reroots
# it, so what it writes is already correct for this tree.

designer-init:
	"$(DESIGNER_BIN)" $(ROOT_ARG) init

# --- license-corpus: seed the full SPDX reference texts -------------
#
# Downloads the official SPDX license-list-data plain texts into
# $(LICENSE_REF)/ (uncommitted assets, ~800 files), from the release tag
# and sha256 pinned in license-mcp/src/reference.rs.
# license-api loads them at startup: every text joins the tier-2
# scanning store (so a verbatim bzip2-1.0.6 / GFDL / FSFAP body
# matches at scan time instead of landing in review) and the
# compare-and-book reference picker (so no eyeball dance against
# spdx.org). Idempotent; re-run to refresh. Restart license-api
# afterwards to pick the texts up.
#
# The work is `license-api seed-reference`, which `dispatch init` also
# runs on a packaged node with no checkout. It writes the checked-in
# `autobuilder-license/licenses-custom/` bodies too: licenses SPDX does
# not publish (nmap's NPSL, ...) under `LicenseRef-<id>`, compiled into
# the binary. They ride the same four consumers as the SPDX texts --
# scan store, review picker, autobuilder-core's license_ref pinning,
# `pkg-cli provenance` -- and are written last so a refreshed SPDX drop
# can never shadow them.

LICENSE_API_BIN       = $(BINROOT)/smech-license-api
LICENSE_CUSTOM_DIR   := autobuilder-license/licenses-custom

license-corpus:
	"$(LICENSE_API_BIN)" seed-reference $(ROOT_ARG)

# Split out so custom texts can be re-seeded without the network fetch.
license-corpus-custom:
	mkdir -p "$(LICENSE_REF)"
	custom=$$(find "$(LICENSE_CUSTOM_DIR)" -name 'LicenseRef-*.txt' | wc -l); \
	if [ "$$custom" -eq 0 ]; then echo "license-corpus: no custom LicenseRef texts" >&2; exit 1; fi; \
	find "$(LICENSE_CUSTOM_DIR)" -name 'LicenseRef-*.txt' \
	    -exec cp -t "$(LICENSE_REF)/" {} +; \
	echo "license-corpus: $$custom custom LicenseRef text(s) from $(LICENSE_CUSTOM_DIR)/"

# --- prime-recipes: (re)register data/recipes/dev into the cache ----
#
# Walk every recipe under data/recipes/dev/recipes/*. The recipe's
# `recipe.toml` is the single declarative file; its `[[source]]`
# block declares whether the source is in-tree (`path = "source"`,
# copied into the build tree directly -- no fetch, no cache) or
# remote (`url = "..."` + `sha256 = "..."`, fetched into the
# content-addressed cache). prime-recipes only fetches; it never
# writes recipe.toml. registry.toml is regenerated from the full
# recipe set. Shared by init and seed-recipes so registration logic
# lives in one place.

prime-recipes:
	mkdir -p "$(RECIPES)/recipes" "$(CACHE_ROOT)"
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	read_toml_field() {
	    awk -F'"' -v key="$$1" \
	        '$$0 ~ "^[[:space:]]*"key"[[:space:]]*=[[:space:]]*\"" { print $$2; exit }' "$$2"
	}
	# Read the url / sha256 from the FIRST [[source]] block in a
	# recipe.toml. The fields only need to match the recipes.md
	# spec well enough for the fetch path; full validation happens
	# in autobuilder-core::parse_recipe at build time.
	read_first_source_field() {
	    local field="$$1"; local file="$$2"
	    awk -F'"' -v field="$$field" '
	        /^\[\[source\]\]/ { if (in_source) exit; in_source=1; next }
	        /^\[/ && in_source { exit }
	        in_source && $$0 ~ "^[[:space:]]*"field"[[:space:]]*=[[:space:]]*\"" { print $$2; exit }
	    ' "$$file"
	}
	registry_recipes=""
	prime_recipe() {
	    local recipe_dir="$$1"
	    local recipe_basename; recipe_basename="$$(basename "$$recipe_dir")"
	    local recipe_toml="$$recipe_dir/recipe.toml"
	    local recipe; recipe="$$(read_toml_field name "$$recipe_toml")"
	    local version; version="$$(read_toml_field version "$$recipe_toml")"
	    if [ -z "$$recipe" ] || [ -z "$$version" ]; then
	        echo "  skip $$recipe_basename: recipe.toml missing name/version"; return
	    fi
	    local src_path; src_path="$$(read_first_source_field path "$$recipe_toml")"
	    local sha; sha="$$(read_first_source_field sha256 "$$recipe_toml")"
	    local url; url="$$(read_first_source_field url "$$recipe_toml")"
	    if [ -n "$$src_path" ]; then
	        # In-tree source: autobuilder-core copies the dir straight
	        # into the build tree (Source::origin = InTree) and derives
	        # the recipe's content identity itself. Nothing to fetch.
	        if [ ! -d "$$recipe_dir/$$src_path" ]; then
	            echo "  skip $$recipe_basename: in-tree source dir $$src_path missing"; return
	        fi
	        echo "  recipe: $$recipe-$$version  (in-tree source $$src_path)"
	    elif [ -n "$$sha" ] && [ -n "$$url" ]; then
	        local shard="$(CACHE_ROOT)/$${sha:0:2}/$${sha:2:2}"
	        local cached="$$shard/$$sha"
	        if [ ! -f "$$cached" ]; then
	            mkdir -p "$$shard"
	            echo "  fetch: $$url"
	            if ! curl -sSfL --retry 2 -o "$$cached.tmp" "$$url"; then
	                rm -f "$$cached.tmp"; echo "  skip $$recipe_basename: fetch failed"; return
	            fi
	            local got; got="$$(sha256sum "$$cached.tmp" | cut -d' ' -f1)"
	            if [ "$$got" != "$$sha" ]; then
	                rm -f "$$cached.tmp"
	                echo "  skip $$recipe_basename: sha mismatch (want $$sha got $$got)"; return
	            fi
	            mv "$$cached.tmp" "$$cached"
	        fi
	        echo "  recipe: $$recipe-$$version  sha256:$${sha:0:12}...  (upstream tarball)"
	    else
	        echo "  skip $$recipe_basename: recipe.toml [[source]] declares neither path nor url+sha256"; return
	    fi
	    registry_recipes="$$registry_recipes
	[[recipe]]
	path = \"recipes/$$recipe_basename\"
	"
	}
	shopt -s nullglob
	for recipe_toml in "$(RECIPES)"/recipes/*/recipe.toml; do
	    prime_recipe "$$(dirname "$$recipe_toml")"
	done
	shopt -u nullglob
	# required_in_closure only when the registry actually carries the
	# named recipe. The gate walks registry-local recipes, so on a
	# federated node -- where filesystem comes from the Base floor and
	# never from the dev registry -- it can only ever fail, and the whole
	# registry then fails to load. Emitting it conditionally is
	# self-correcting: a bootstrap registry gets the gate as soon as
	# `make seed-recipes` lands filesystem, a consumer node never does,
	# and the invariant it protects is satisfied by the floor either way.
	required_line=""
	if [ -f "$(RECIPES)/recipes/filesystem/recipe.toml" ]; then
	    required_line="required_in_closure = \"filesystem\""
	fi
	atomic_write "[registry]
	name = \"ur-dev\"
	description = \"Dev recipe registry\"
	$$required_line
	$$registry_recipes" "$(RECIPES)/registry.toml"

# --- seed-recipes: bootstrap-floor recipes + a designer closure -----
#
# The base floor a fresh install needs before anything can build:
#   - filesystem  -- the build_deps=[] closure root every recipe pulls
#                    in transitively (FHS skeleton + usrmerge symlinks).
#   - os-release  -- distro identity strings.
#   - sysusers    -- the canonical name->uid table; compose-fhs
#                    materializes /etc/passwd from it and pkg-build
#                    mounts it so `install -o foo` resolves. Seeded so
#                    consumers' closures resolve -- not injected; deps
#                    stay declared per-recipe.
# data/recipes/.../recipes is gitignored (recipes live in a separate
# repo), so the three are embedded here as a base64 tar
# (SEED_RECIPE_BLOB, foot of this file) and unpacked into the dev
# registry with --skip-old-files, so a locally edited recipe is never
# clobbered. Then prime-recipes registers them (cache + registry.toml)
# and the `stage1` designer closure is loaded (these recipes are the
# stage1 floor, rebuilt on the stage0 sysroot) so the autonomous
# designer-run loop builds them. Idempotent: re-running keeps
# existing recipes and tolerates an already-loaded closure.

seed-recipes: designer-init
	mkdir -p "$(RECIPES)/recipes"
	printf '%s' '$(SEED_RECIPE_BLOB)' | base64 -d | tar x --skip-old-files -C "$(RECIPES)/recipes"
	echo "  seeded filesystem + os-release + sysusers into $(RECIPES)/recipes (existing recipes kept)"
	$(MAKE) --no-print-directory prime-recipes
	mkdir -p "$(CLOSURES)"
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	atomic_write '[closure]
	name = "stage1"
	description = "stage1 floor rebuilt on the stage0 sysroot: filesystem + os-release + sysusers"
	base_stage = "stage0"
	[[seeds]]
	name = "filesystem"
	upstream = "intree:filesystem"
	recipe_path = "$(RECIPES)/recipes/filesystem"
	[[seeds]]
	name = "os-release"
	upstream = "intree:os-release"
	recipe_path = "$(RECIPES)/recipes/os-release"
	[[seeds]]
	name = "sysusers"
	upstream = "intree:sysusers"
	recipe_path = "$(RECIPES)/recipes/sysusers"
	' "$(CLOSURES)/stage1.toml"
	out="$$("$(BINROOT)/smech-curate" $(ROOT_ARG) load-closure "$(CLOSURES)/stage1.toml" 2>&1)" || true
	printf '%s\n' "$$out" | sed 's/^/  /'
	if printf '%s' "$$out" | grep -q "already exists"; then
	    echo "  closure 'stage1' already loaded -- left as-is"
	elif ! printf '%s' "$$out" | grep -q "load-closure: ok"; then
	    exit 1
	fi

# --- seed-suggest: queue the canonical stage1 set as name-only -----
#     seeds for the upstream-resolver to fill in.
#
# `seed-recipes` only loads the 3-recipe floor (filesystem/os-release/
# sysusers). The rest of stage1 -- the GNU toolchain and core userland
# -- is queued here as NAME-ONLY seeds: no upstream URL, no version, no
# recipe. Each becomes a pending target in the 'stage1' closure with
# upstream "(operator-added; no upstream URL yet)"; the upstream-
# resolver then finds the canonical tarball + signature per name and
# calls seed_attach_upstream. URLs and versions deliberately live
# nowhere in this Makefile: they churn with every upstream release and
# would rot. Seeding the name alone also exercises the full add-seed ->
# resolve -> attach machinery on every run.
#
# Depends on seed-recipes so the 'stage1' closure already exists with
# base_stage=stage0 before any name is attached -- otherwise add-seed
# would create a bare, base-less closure. Idempotent: names already in
# the closure are skipped (insert_target has no name-uniqueness guard,
# so re-running without the skip would duplicate targets).

STAGE1_SEEDS := acl attr bash binutils bison bzip2 coreutils cpp dbus \
                diffutils e2fsprogs elfutils expat file findutils flex gawk gcc \
                gettext glibc gmp grep gzip iana-etc isl kbd kernel-headers \
                kmod libcap libgcc libxcrypt m4 make mpc mpfr ncurses patch \
                perl pkgconf procps-ng readline sed shadow tar texinfo xz \
                zlib zstd

seed-suggest: seed-recipes
	if [ -z "$(strip $(STAGE1_SEEDS))" ]; then
	    echo "error: STAGE1_SEEDS is empty -- nothing to seed" >&2
	    exit 1
	fi
	designer="$(BINROOT)/smech-curate"
	existing=""
	if command -v sqlite3 >/dev/null 2>&1 && [ -f "$(DESIGNER)/journal.sqlite" ]; then
	    existing="$$(sqlite3 "$(DESIGNER)/journal.sqlite" \
	        "SELECT t.name FROM targets t JOIN closures c ON t.closure_id = c.id WHERE c.name = 'stage1';" 2>/dev/null || true)"
	fi
	added=0
	skipped=0
	for name in $(STAGE1_SEEDS); do
	    if printf '%s\n' "$$existing" | grep -qxF "$$name"; then
	        skipped=$$((skipped + 1))
	        continue
	    fi
	    "$$designer" add-seed "$(DESIGNER)" stage1 "$$name" >/dev/null
	    echo "  + $$name"
	    added=$$((added + 1))
	done
	echo
	echo "summary: added=$$added skipped=$$skipped (already present) closure=stage1"

# --- init: seed the state tree --------------------------------------
#
# Writes under /var/lib/dispatcher and /etc/dispatcher, so it needs root
# (or a staging prefix: `make init ROOT=/tmp/stage`). On a packaged
# system the directories and their ownership come from tmpfiles and the
# keys from `dispatch init`; what remains here is corpus seeding --
# catalog, trust roots, the recipe registry, and the stage0 import.

init: require-bins provision designer-init
	mkdir -p \
	    "$(CATALOG)" "$(TRUST)" "$(RECIPES)/recipes" "$(IMAGES)" "$(COMPOSITIONS)" \
	    "$(STAGE_REPO)" "$(STATE)/logs" "$(BOOTSTRAP)" "$(KEYS)" "$(CONFIG)" \
	    "$(CACHE_ROOT)" "$(STATEDIR)/license"
	# Give Dev a repo skeleton, not just a bare directory. Consumers tell a
	# repo from an unrelated directory under repo/ by the presence of
	# metadata/ or pkgs/, so a configured-but-never-published Dev read as
	# "not a repo" and vanished from the repos view entirely -- reported as
	# missing rather than empty, which is a different and more alarming
	# thing. Empty is a state a fresh node is supposed to be in.
	mkdir -p "$(STAGE_REPO)/metadata" "$(STAGE_REPO)/pkgs"
	#
	# helpers ---------------------------------------------------------
	generate_key() {
	    local path="$$1"
	    if [ ! -f "$$path" ]; then
	        openssl genpkey -algorithm ED25519 -out "$$path" >/dev/null
	        chmod 600 "$$path"
	        echo "  generated $$path"
	    fi
	}
	pubkey_hex() { openssl pkey -in "$$1" -pubout -outform DER | tail -c 32 | xxd -p -c 64; }
	seed_hex()   { openssl pkey -in "$$1" -outform DER | tail -c 32 | xxd -p -c 64; }
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	install_default() {
	    if [ ! -f "$$2" ]; then cp "$$1" "$$2"; echo "  installed default $$2"; fi
	}
	read_toml_field() {
	    awk -F'"' -v key="$$1" \
	        '$$0 ~ "^[[:space:]]*"key"[[:space:]]*=[[:space:]]*\"" { print $$2; exit }' "$$2"
	}
	#
	# 1. dev keys -----------------------------------------------------
	generate_key "$(KEYS)/owner-dev.pem"
	generate_key "$(KEYS)/Dev.pem"
	generate_key "$(KEYS)/auth-dev.pem"
	owner_pub_hex="$$(pubkey_hex "$(KEYS)/owner-dev.pem")"
	stage_pub_hex="$$(pubkey_hex "$(KEYS)/Dev.pem")"
	stage_seed_hex="$$(seed_hex "$(KEYS)/Dev.pem")"
	auth_pub_hex="$$(pubkey_hex "$(KEYS)/auth-dev.pem")"
	auth_seed_hex="$$(seed_hex "$(KEYS)/auth-dev.pem")"
	atomic_write "$$owner_pub_hex"$$'\n' "$(KEYS)/owner-dev.pub.hex"
	atomic_write "$$stage_pub_hex"$$'\n' "$(KEYS)/Dev.pub.hex"
	atomic_write "$$auth_pub_hex"$$'\n'  "$(KEYS)/auth-dev.pub.hex"
	atomic_write "$$stage_seed_hex"$$'\n' "$(KEYS)/Dev.seed.hex"
	atomic_write "$$auth_seed_hex"$$'\n'  "$(KEYS)/auth-dev.seed.hex"
	chmod 600 "$(KEYS)/Dev.seed.hex" "$(KEYS)/auth-dev.seed.hex"
	#
	# 2. Dev TUF trust root (parse-only valid) ----------------------
	atomic_write '{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}' "$(TRUST)/Dev.root.json"
	trust_sha="$$(sha256sum "$(TRUST)/Dev.root.json" | cut -d' ' -f1)"
	#
	# 3. catalog.toml -------------------------------------------------
	generated_at="$$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	atomic_write "[catalog]
	name = \"ur-dev\"
	schema = 1
	revision = 1
	generated_at = \"$$generated_at\"
	arches = [\"x86_64\"]

	[catalog.signing]
	owner_key_fingerprint = \"ed25519:$$owner_pub_hex\"

	[[stage_repo]]
	name = \"Dev\"
	tuf_root_path = \"trust/Dev.root.json\"
	tuf_root_sha256 = \"$$trust_sha\"

	[[recipe_registry]]
	name = \"dev\"
	git_url = \"file://$(RECIPES)\"
	ref = \"refs/heads/main\"
	shape = \"local\"
	publishes_to = \"Dev\"
	stage_max = \"stage2\"

	[signing]
	farm_url = \"https://signing.invalid/dev\"
	" "$(CATALOG)/catalog.toml"
	#
	# 4. catalog.toml.sig (detached ed25519 over the bytes) -----------
	sig_bin="$$(mktemp)"
	openssl pkeyutl -sign -inkey "$(KEYS)/owner-dev.pem" -rawin -in "$(CATALOG)/catalog.toml" -out "$$sig_bin"
	atomic_write "$$(xxd -p -c 0 "$$sig_bin")"$$'\n' "$(CATALOG)/catalog.toml.sig"
	rm -f "$$sig_bin"
	#
	# 5. dev recipes: prime cache + write sources/registry ------------
	$(MAKE) --no-print-directory prime-recipes
	#
	# 5b. stage0: registered only if a bootstrap was already imported --
	# Seeding one is a separate, optional step (`make seed` then
	# `make import-stage0`), not part of a first init: the default
	# deployment floors on federated Base/Common rather than on a
	# locally-converted Fedora seed.
	have_stage0=0
	if [ -n "$$(ls -A "$(STAGE0_REPO)/pkgs" 2>/dev/null)" ]; then
	    have_stage0=1
	    echo "  stage0:  existing repo at $(STAGE0_REPO) kept registered"
	    atomic_write '{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}' "$(TRUST)/stage0.root.json"
	fi
	# 6. topology.toml -------------------------------------------------
	# Registries and stage repos, not dispatch.toml: /etc is operator-
	# owned and seeded from the factory copy by tmpfiles, while the
	# topology is machine-written and the layout API rewrites it at
	# runtime. Written only when absent -- the daemon owns the live file.
	#
	# No signing seed here. trust_key_dir is the gated keys dir, so a
	# repo's key is $(KEYS)/<repo>.seed and installing or revoking one is
	# a filesystem act. `dispatch init` mints stage.seed; this links it
	# to the repo name.
	if [ -f "$(STATEDIR)/topology.toml" ]; then
	    echo "  topology: $(STATEDIR)/topology.toml exists -- left untouched"
	    echo "            (daemon-owned; rm + re-run init to regenerate)"
	    if [ "$$have_stage0" = "1" ] && ! grep -q '^name = "stage0"$$' "$(STATEDIR)/topology.toml"; then
	        echo "  warning: stage0 repo at $(STAGE0_REPO) is not registered in the kept"
	        echo "           topology.toml -- add a [[stage_repos]] stage0 block, or rm the"
	        echo "           file and re-run init"
	    fi
	else
	    topology_body="# Machine-written: the layout API rewrites this at runtime, so
	# hand comments do not survive an edit through the API. Seeded by
	# 'make init' when absent.
	#
	# Dev is yours: your recipes build into it and it is the only repo
	# this node signs. Base and Common are federated -- consumed as
	# signed bytes from a peer, TUF-verified against the pinned root,
	# never built here. 'dispatch base-sync' mirrors them into root.
	#
	# Set FEDERATION_URL and drop the peer's 1.root.json at each
	# trust_root_path before the first base-sync.

	[[registries]]
	name = \"dev\"
	git_url = \"file://$(RECIPES)\"
	local_path = \"$(RECIPES)\"
	default_mode = \"release\"

	[[stage_repos]]
	name = \"Dev\"
	root = \"$(STAGE_REPO)\"
	trust_root_path = \"$(TRUST)/Dev.root.json\"
	realizes = \"dev\"
	primary = true
	buildroot_repo = \"Common\"

	[[stage_repos]]
	name = \"Common\"
	root = \"$(STATEDIR)/repo/Common\"
	url = \"$(FEDERATION_URL)/Common/\"
	trust_root_path = \"$(TRUST)/Common.root.json\"
	buildroot_repo = \"Base\"

	[[stage_repos]]
	name = \"Base\"
	root = \"$(STATEDIR)/repo/Base\"
	url = \"$(FEDERATION_URL)/Base/\"
	trust_root_path = \"$(TRUST)/Base.root.json\"
	"
	    if [ "$$have_stage0" = "1" ]; then
	        topology_body="$$topology_body
	# A locally converted Fedora seed. Registered but nothing floors on
	# it: repoint Dev's buildroot_repo here to build against it instead
	# of the federated Common.
	[[stage_repos]]
	name = \"stage0\"
	root = \"$(STAGE0_REPO)\"
	trust_root_path = \"$(TRUST)/stage0.root.json\"
	kind = \"seed\"
	"
	    fi
	    atomic_write "$$topology_body" "$(STATEDIR)/topology.toml"
	    chmod 600 "$(STATEDIR)/topology.toml"
	    echo "  topology: wrote $(STATEDIR)/topology.toml"
	fi
	#
	# 6a. Dev's signing seed, where trust_key_dir looks for it ---------
	if [ ! -f "$(KEYS)/Dev.seed" ]; then
	    atomic_write "$$stage_seed_hex" "$(KEYS)/Dev.seed"
	    chmod 600 "$(KEYS)/Dev.seed"
	    echo "  keys:     wrote $(KEYS)/Dev.seed (Dev's signing seed)"
	fi
	# auth.seed / auth.pub.hex are NOT written here. `dispatch init` owns
	# that pair and derives the public half from the seed on every run.
	# Two writers with skip-if-exists on different filenames used to leave
	# the dir holding halves of two different keypairs, and every minted
	# token then verified as a forgery.
	"$(DISPATCH_BIN)" init $(ROOT_ARG)
	# /etc content is never authored here: it comes from the factory, and
	# on a packaged system tmpfiles does this copy. init repeats it for
	# the staged case (ROOT=, where tmpfiles cannot run) with the same
	# install-once rule -- an existing file is left alone.
	for f in $(REPO)/*/contrib/factory/*.toml; do
	    [ -e "$$f" ] || continue
	    dest="$(CONFIG)/$$(basename "$$f")"
	    if [ ! -f "$$dest" ]; then
	        install -m 0644 "$$f" "$$dest"
	        echo "  factory:  seeded $$dest"
	    fi
	done
	# 6b. probes.toml ---------------------------------------------------
	# Nothing to do: it ships in the factory and tmpfiles copies it to
	# /etc/dispatcher when absent, the same install-once contract
	# dispatch.toml gets. init used to cp it here, which meant a
	# packaged install -- where init never runs -- never got one.
	#
	# 7. validate the daemon accepts the config -----------------------
	if "$(DISPATCH_BIN)" check-config $(ROOT_ARG) >/dev/null 2>&1; then
	    config_check="ok"
	else
	    config_check="FAILED -- rerun: $(DISPATCH_BIN) check-config $(ROOT_ARG)"
	fi
	#
	# 7b. ownership ---------------------------------------------------
	# init runs as root (it writes under /var and /etc) but everything it
	# creates is daemon-owned state, so hand it over. On a staged tree
	# there is no account to hand it to; the mode still matters.
	chmod 0700 "$(KEYS)"
	if [ -z "$(strip $(ROOT))" ] && [ "$$(id -u)" = 0 ]; then
	    if id dispatch >/dev/null 2>&1; then
	        chown -R dispatch:dispatch "$(STATEDIR)" "$(CACHEDIR)"
	        echo "  ownership: $(STATEDIR) and $(CACHEDIR) -> dispatch:dispatch"
	    else
	        echo "  warning: no 'dispatch' account -- run 'sudo make provision' first," >&2
	        echo "           or the daemon will not be able to write $(STATEDIR)" >&2
	    fi
	fi
	#
	# 8. .mcp.json + designer token (see mcp) -------------------------
	$(MAKE) --no-print-directory mcp
	#
	cat <<-EOF

	state tree initialized at: $(STATEDIR)
	  owner fingerprint:      ed25519:$$owner_pub_hex
	  stage signing pubkey:   ed25519:$$stage_pub_hex
	  auth verify pubkey:     ed25519:$$auth_pub_hex
	  Dev trust root:         sha256:$$trust_sha
	  smech-dispatch check-config:  $$config_check
	EOF

# --- import-stage0: re-import bootstrap-assets/out (subset of init) --

import-stage0:
	# The importer is a cargo example, not an installed binary, so this
	# checks rather than builds: it runs under sudo, and cargo must not.
	if [ ! -x "$(IMPORT_BIN)" ]; then
	    echo "error: missing $(IMPORT_BIN)" >&2
	    echo "  build it unprivileged first: make build" >&2
	    exit 1
	fi
	if [ ! -d "$(BA_OUT)" ] || ! ls "$(BA_OUT)"/*.manifest >/dev/null 2>&1; then
	    echo "bootstrap-assets/out/ empty -- run 'make seed' first" >&2; exit 1
	fi
	mkdir -p "$(STAGE0_REPO)"
	$(IMPORT_BIN) "$(BA_OUT)" "$(STAGE0_REPO)" --hardlink

# --- mcp: .mcp.json + designer dispatcher token ---------------------
#
# .mcp.json wires an agent harness that reads that file (Claude Code,
# and others with the same mcpServers shape) to the local MCP server
# binaries: designer, license, cve, malware, upstream-resolver. opencode
# reads designer/contrib/agents/opencode.json instead. They take no
# data-dir argument -- their paths are the deployment layout -- so the
# file is identical across machines apart from ROOT, which only a
# staged tree sets. designer.token is the operator-role PASETO token
# designer presents to the dispatcher; minted only when absent (a fresh
# mint against the same auth seed verifies identically).

mcp: require-bins
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	args='["serve"$(if $(strip $(ROOT)),$(comma) "--root"$(comma) "$(strip $(ROOT))",)]'
	atomic_write '{
	  "mcpServers": {
	    "designer-mcp": {
	      "command": "$(BINROOT)/smech-curate-mcp",
	      "args": '"$$args"'
	    },
	    "license-mcp": {
	      "command": "$(BINROOT)/smech-license-mcp",
	      "args": '"$$args"'
	    },
	    "cve-mcp": {
	      "command": "$(BINROOT)/smech-cve-mcp",
	      "args": '"$$args"'
	    },
	    "malware-mcp": {
	      "command": "$(BINROOT)/smech-malware-mcp",
	      "args": '"$$args"'
	    },
	    "upstream-resolver-mcp": {
	      "command": "$(BINROOT)/smech-upstream-resolver-mcp",
	      "args": '"$$args"'
	    }
	  }
	}
	' "$(REPO)/.mcp.json"
	echo "  wrote $(REPO)/.mcp.json (5 servers, args: $$args)"
	# Mint against the DISPATCHER's auth seed, the same key the dispatcher
	# verifies with -- never auth-dev.seed.hex, which is designer-init's own
	# keypair. Minting from the wrong half of that split is what made a
	# fresh provision hand designer a token the dispatcher answers 401 to,
	# which silently degrades the soname-abi gate to a floorless stage stack
	# and refuses correct recipes. Let token-mint resolve the seed from the
	# keys dir rather than passing one; that is one source of truth.
	if [ ! -f "$(KEYS)/designer.token" ]; then
	    if [ -f "$(KEYS)/auth.seed" ]; then
	        tok="$$("$(DISPATCH_BIN)" token-mint \
	            --role operator --sub designer --exp-secs $(TOKEN_EXP_SECS))"
	        atomic_write "$$tok"$$'\n' "$(KEYS)/designer.token"
	        # Owned by the account that reads it and re-mints it. `make init`
	        # chowns the tree before this runs, so without these the token is
	        # left root-owned and a later `sudo -u dispatch` re-mint cannot
	        # replace it.
	        chmod 0600 "$(KEYS)/designer.token"
	        chown dispatch:dispatch "$(KEYS)/designer.token" 2>/dev/null || :
	        echo "  minted $(KEYS)/designer.token"
	    else
	        echo "  designer.token: skip (no auth seed -- run 'make init' first)"
	    fi
	fi

# --- web approval token ---------------------------------------------
# Mint a per-user PASETO for the dispatch-web Designer approval surface
# and print it on stdout (diagnostics go to stderr, so the token pipes
# cleanly). Paste it into the Designer page's token bar. Defaults to an
# admin token valid for 100 days. Overridable:
#   make web-auth-token WEB_AUTH_ROLE=curator WEB_AUTH_SUB=alice WEB_AUTH_EXP=3600
# Curator covers proposals / suggestions / blocks / curation; admin is
# additionally needed for rule promote / graduate / retire. The seed
# is the prod auth seed if present, else the dev seed -- matching how
# designer-api resolves its verification key.
WEB_AUTH_ROLE ?= admin
WEB_AUTH_SUB  ?= $(USER)
WEB_AUTH_EXP  ?= 8640000
# The human behind the subject. A promotion commit is authored by the
# approver, so a curator token without these cannot approve into a
# git-backed registry. Defaults to this clone's git identity.
WEB_AUTH_NAME  ?= $(shell git config user.name)
WEB_AUTH_EMAIL ?= $(shell git config user.email)

web-auth-token: require-bins
	# The binary resolves the seed from the gated keys dir; this target
	# no longer hunts for it. Its own candidate list had drifted from
	# dispatch_token::keyfile's and preferred a stale auth-dev seed,
	# which minted tokens the verifier rejected as forgeries.
	@sub="$(WEB_AUTH_SUB)"; [ -n "$$sub" ] || sub="$${USER:-dev}"
	set -- --role $(WEB_AUTH_ROLE) --sub "$$sub" --exp-secs $(WEB_AUTH_EXP)
	if [ -n "$(WEB_AUTH_NAME)" ] && [ -n "$(WEB_AUTH_EMAIL)" ]; then
	    set -- "$$@" --name "$(WEB_AUTH_NAME)" --email "$(WEB_AUTH_EMAIL)"
	fi
	tok="$$("$(DISPATCH_BIN)" token-mint "$$@")"
	echo "  minted role=$(WEB_AUTH_ROLE) sub=$$sub exp=$(WEB_AUTH_EXP)s" >&2
	echo "  paste into the dispatch-web Designer token bar (set token):" >&2
	printf '%s\n' "$$tok"

# --- designer runner dispatcher token -------------------------------
# (Re)mint the operator-role token the designer runner presents to the
# dispatcher when submitting scratch builds, and write it to
# data/keys/designer.token. Unlike `make mcp` (which mints only when
# the file is absent), this ALWAYS overwrites -- so an expired token,
# which otherwise surfaces as spurious "dispatcher error" novel_failure
# blocks, is a one-command fix. Long expiry (TOKEN_EXP_SECS, ~10y) so
# it does not rot. Restart designer-run afterwards to pick it up.

designer-token: require-bins
	@tok="$$("$(DISPATCH_BIN)" token-mint --role operator --sub designer --exp-secs $(TOKEN_EXP_SECS))"
	printf '%s\n' "$$tok" > "$(KEYS)/designer.token.tmp"
	mv "$(KEYS)/designer.token.tmp" "$(KEYS)/designer.token"
	chmod 0600 "$(KEYS)/designer.token"
	chown dispatch:dispatch "$(KEYS)/designer.token" 2>/dev/null || :
	echo "  wrote $(KEYS)/designer.token (role=operator sub=designer exp=$(TOKEN_EXP_SECS)s)"
	echo "  restart the runner to pick it up: systemctl restart designer-run.service"

# --- install: the packaging step -------------------------------------
#
# `make install DESTDIR=/tmp/stage` produces, byte for byte, what the
# `dispatch` recipe installs. Two halves on purpose:
#
#   install-bin  the binaries, from target/release
#   install-aux  everything else -- units, sysusers, tmpfiles, preset,
#                factory config, package data, docs
#
# install-aux must have NO build prerequisite: the rustcrate probe stages
# the binaries itself and calls `make install-aux DESTDIR=...` from the
# recipe's post_install, inside a sandbox with no cargo. That split is the
# same one flagger and boot-manager use.

install: install-bin install-aux

install-bin:
	if [ -z "$(strip $(DESTDIR))" ] && [ "$$(id -u)" != 0 ]; then
	    echo "error: installing to / needs root." >&2
	    echo "  run:            sudo make install" >&2
	    echo "  or stage it:    make install DESTDIR=/tmp/stage" >&2
	    exit 1
	fi
	install -d "$(DESTDIR)$(BINDIR)"
	for b in $(BINS); do
	    if [ ! -f "$(REPO)/target/release/$$b" ]; then
	        echo "install-bin: missing target/release/$$b -- run 'make release' first" >&2
	        exit 1
	    fi
	    install -m 0755 "$(REPO)/target/release/$$b" "$(DESTDIR)$(BINDIR)/$$b"
	done
	echo "  installed $(words $(BINS)) binaries in $(DESTDIR)$(BINDIR)"

# Every crate that ships payload has a contrib/ directory, and this
# globs them. That is the point: adding a service touches one crate, not
# a shared workspace-root tree that every agent contends over. systemd
# reads all of sysusers.d/, tmpfiles.d/ and system-preset/, so even the
# enable-policy is per-crate rather than one file listing everyone's
# units. The tradeoff to know about: no single file enumerates the
# payload any more, so `make install-manifest` prints what would land.
CONTRIB := $(wildcard $(REPO)/*/contrib)
AGENT_DOCS := recipes naming systemd-units dependency-kinds

install-aux:
	if [ -z "$(strip $(DESTDIR))" ] && [ "$$(id -u)" != 0 ]; then
	    echo "error: installing to / needs root." >&2
	    echo "  run:            sudo make install" >&2
	    echo "  or stage it:    make install DESTDIR=/tmp/stage" >&2
	    exit 1
	fi
	install -d "$(DESTDIR)$(UNITDIR)" "$(DESTDIR)$(PRESETDIR)" \
	           "$(DESTDIR)$(SYSUSERSDIR)" "$(DESTDIR)$(TMPFILESDIR)" \
	           "$(DESTDIR)$(POLKITDIR)" \
	           "$(DESTDIR)$(FACTORYDIR)/etc/dispatcher" \
	           "$(DESTDIR)$(DATADIR)/dispatcher" "$(DESTDIR)$(DOCDIR)"
	for c in $(CONTRIB); do
	    for f in "$$c"/systemd/system/*.service "$$c"/systemd/system/*.socket \
	             "$$c"/systemd/system/*.timer; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(UNITDIR)/"
	    done
	    for f in "$$c"/systemd/system-preset/*.preset; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(PRESETDIR)/"
	    done
	    for f in "$$c"/sysusers.d/*.conf; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(SYSUSERSDIR)/"
	    done
	    for f in "$$c"/tmpfiles.d/*.conf; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(TMPFILESDIR)/"
	    done
	    for f in "$$c"/polkit-1/rules.d/*.rules; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(POLKITDIR)/"
	    done
	    # Default /etc content ships in factory, never in /etc: tmpfiles
	    # copies it across only when absent, so an upgrade never clobbers
	    # operator edits (`etc-overlay-from-factory`).
	    for f in "$$c"/factory/*.toml; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(FACTORYDIR)/etc/dispatcher/"
	    done
	    # Read-only package data. Anything a crate both compiles in and
	    # ships (probes.toml, recipe-schema.json) lives here once and is
	    # include_str!'d from contrib/ rather than duplicated.
	    for f in "$$c"/*.toml "$$c"/*.json; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(DATADIR)/dispatcher/"
	    done
	    for f in "$$c"/*.md; do
	        [ -e "$$f" ] && install -m 0644 "$$f" "$(DESTDIR)$(DOCDIR)/"
	    done
	    # The agent kit: AGENTS.md, a harness config template and skills,
	    # read in place by an agent's harness (see designer/contrib/agents).
	    if [ -d "$$c/agents" ]; then
	        (cd "$$c/agents" && find . -type f) | while read -r f; do
	            install -Dm644 "$$c/agents/$$f" "$(DESTDIR)$(DATADIR)/dispatcher/agents/$${f#./}"
	        done
	    fi
	done
	install -m 0644 "$(REPO)/docs/design/deployment-layout.md" "$(DESTDIR)$(DOCDIR)/"
	# What a recipe author reads on a host with no checkout.
	for d in $(AGENT_DOCS); do
	    install -m 0644 "$(REPO)/docs/design/$$d.md" "$(DESTDIR)$(DOCDIR)/"
	done
	echo "  installed payload from $(words $(CONTRIB)) contrib dirs"

# Print what install-aux would place, without staging it. The answer to
# "no single file lists the payload".
install-manifest:
	for c in $(CONTRIB); do
	    for f in "$$c"/systemd/system/*.service "$$c"/systemd/system/*.socket \
	             "$$c"/systemd/system/*.timer \
	             "$$c"/systemd/system-preset/*.preset \
	             "$$c"/sysusers.d/*.conf "$$c"/tmpfiles.d/*.conf \
	             "$$c"/polkit-1/rules.d/*.rules \
	             "$$c"/factory/*.toml "$$c"/*.toml "$$c"/*.json "$$c"/*.md; do
	        [ -e "$$f" ] && echo "$${f#$(REPO)/}" || true
	    done
	    [ -d "$$c/agents" ] && find "$$c/agents" -type f | sed 's|^$(REPO)/||' || true
	done | sort

# --- provision: what a package transaction would have done ----------
#
# `make install` is payload only, deliberately: it must produce exactly
# what the recipe installs, nothing more. On a real system the trigger
# ruleset then fires systemd-sysusers and systemd-tmpfiles over the
# dropped files, which is what creates the `dispatch` account and the
# /var tree owned by it.
#
# `make install` is not a package transaction, so no trigger runs and
# none of that happens. This target stands in for the whole ruleset:
# systemd-sysusers, systemd-tmpfiles --create, systemctl daemon-reload,
# systemctl preset. Without it, `sudo make init` mkdir's a root-owned
# tree that the daemon -- running as `dispatch` -- cannot write, and
# systemd has never heard of the units.

provision:
	if [ -n "$(strip $(ROOT))" ]; then
	    echo "  provision: skipped (ROOT= is a staged tree: no account, no /var)"
	    exit 0
	fi
	if [ "$$(id -u)" != 0 ]; then
	    echo "error: this needs root -- it creates the 'dispatch' account and the" >&2
	    echo "       /var tree it owns, via systemd-sysusers and systemd-tmpfiles." >&2
	    echo "  run:            sudo make init" >&2
	    echo "  or unprivileged against a throwaway tree:" >&2
	    echo "                  make init ROOT=/tmp/ur" >&2
	    exit 1
	fi
	systemd-sysusers
	systemd-tmpfiles --create
	systemctl daemon-reload
	# enable-only, matching the trigger: a transaction may turn on what
	# the preset asks for, but must not turn off what an admin enabled
	# by hand.
	systemctl preset --preset-mode=enable-only $(addsuffix .service,$(UNIT_NAMES))
	# Subordinate id ranges for the build sandbox. pkg-build's install
	# phase maps a multi-range user namespace, which needs the dispatch
	# account to own a subuid/subgid range; without one every install
	# phase dies on "could not read /etc/subuid". sysusers.d cannot do
	# this -- subordinate ids are shadow-utils' file, not systemd's --
	# so a package can declare the account but never its ranges.
	#
	# Idempotent: an existing dispatch line is left exactly as it is,
	# and the range is chosen above any that are already claimed rather
	# than assuming the file is empty.
	for f in /etc/subuid /etc/subgid; do
	    [ -e "$$f" ] || : > "$$f"
	    if grep -q "^$(DISPATCH_USER):" "$$f"; then
	        echo "  provision: $$f already grants $(DISPATCH_USER) a range"
	    else
	        next=$$(awk -F: 'NF>=3 {e=$$2+$$3; if (e>m) m=e} END {print (m<100000 ? 100000 : m)}' "$$f")
	        printf '%s:%s:%s\n' "$(DISPATCH_USER)" "$$next" "$(SUBID_COUNT)" >> "$$f"
	        echo "  provision: $$f grants $(DISPATCH_USER) $$next+$(SUBID_COUNT)"
	    fi
	done
	echo "  provision: account, subids, /var tree, daemon-reload, preset"

# --- systemd (system units) ------------------------------------------
#
# These act on an installed tree. `make install` puts the units in place;
# these three are operator convenience over `systemctl`.

enable:
	if [ "$$(id -u)" != 0 ]; then
	    echo "error: this needs root -- it starts the system services." >&2
	    echo "  run: sudo make enable" >&2
	    exit 1
	fi
	# daemon-reload and preset already ran, in provision, where the
	# trigger ruleset would have done them. This just turns them on.
	systemctl start $(UNIT_NAMES)

restart:
	systemctl restart $(UNIT_NAMES)

shutdown:
	systemctl stop $(UNIT_NAMES)

# --- gpg-cache-bootstrap: prime the upstream-resolver's pubkey cache --
#
# The upstream-resolver agent verifies tarballs that ship a detached .sig
# (GNU mirrors etc.) by passing a maintainer pubkey inline to
# seed_attach_upstream(). Each fetch from keys.openpgp.org is slow, and
# the same fingerprint signs many packages, so we keep a per-developer
# fetch cache at data/upstream-keys-cache/<FPR>.asc.
#
# `upstream-keys-bootstrap.list` (per-developer, not tracked) enumerates
# fingerprints worth pre-fetching. The agent appends a line to it whenever
# it resolves a new (fingerprint, package) pair, so the list grows
# monotonically per clone.
#
# This is NOT a trust store. Trust still lives inside each candidate
# recipe's own upstream-key.asc. Deleting the cache only makes the next
# resolver run slower; it never weakens verification.
#
# Idempotent: a cache entry already on disk is left untouched.

gpg-cache-bootstrap:
	if [ ! -f "$(GPG_BOOTSTRAP_LIST)" ]; then
	    echo "error: bootstrap list not found: $(GPG_BOOTSTRAP_LIST)" >&2
	    exit 1
	fi
	mkdir -p "$(GPG_CACHE)"
	cached=0
	fetched=0
	missing=()
	# Keyserver fallback chain. keys.openpgp.org needs the owner to
	# have verified their email; many GNU maintainers haven't, so
	# keyserver.ubuntu.com (SKS-style, accepts unverified uploads) is
	# the documented fallback in the upstream-resolver playbook.
	fetch_fpr() {
	    fpr=$$1
	    out=$$2
	    if curl --silent --show-error --fail --max-time 30 \
	            -o "$$out.tmp" \
	            "https://keys.openpgp.org/vks/v1/by-fingerprint/$$fpr" 2>/dev/null; then
	        mv "$$out.tmp" "$$out"; return 0
	    fi
	    rm -f "$$out.tmp"
	    if curl --silent --show-error --fail --max-time 30 \
	            -o "$$out.tmp" \
	            "https://keyserver.ubuntu.com/pks/lookup?op=get&search=0x$$fpr&options=mr" 2>/dev/null \
	            && grep -q 'BEGIN PGP PUBLIC KEY BLOCK' "$$out.tmp"; then
	        mv "$$out.tmp" "$$out"; return 0
	    fi
	    rm -f "$$out.tmp"
	    return 1
	}
	while IFS= read -r line; do
	    fpr=$$(printf '%s' "$$line" | awk -F'#' '{print $$1}' | tr -d '[:space:]' | tr 'a-f' 'A-F')
	    [ -z "$$fpr" ] && continue
	    if ! printf '%s' "$$fpr" | grep -qE '^[0-9A-F]{40}$$'; then
	        echo "  skip (malformed fingerprint): $$fpr" >&2
	        continue
	    fi
	    out="$(GPG_CACHE)/$$fpr.asc"
	    if [ -s "$$out" ]; then
	        cached=$$((cached + 1))
	        continue
	    fi
	    if fetch_fpr "$$fpr" "$$out"; then
	        fetched=$$((fetched + 1))
	        echo "  fetched $$fpr"
	    else
	        missing+=("$$fpr")
	        echo "  miss    $$fpr  (not on keys.openpgp.org or keyserver.ubuntu.com)"
	    fi
	done < "$(GPG_BOOTSTRAP_LIST)"
	echo
	echo "summary: cached=$$cached fetched=$$fetched missing=$${#missing[@]} cache=$(GPG_CACHE)"
	# Missing keys are expected (some maintainers don't publish to the
	# big keyservers; the agent fetches those from the project's NEWS
	# page on-demand). Don't fail the build -- this is a best-effort
	# prime.
	if [ $${#missing[@]} -gt 0 ]; then
	    echo
	    echo "missing from public keyservers (the upstream-resolver will"
	    echo "fetch these on-demand from project release pages):"
	    for f in "$${missing[@]}"; do echo "  $$f"; done
	fi

# --- export: portable curated-knowledge snapshot ---------------------
#
# Captures the human/agent-curated state worth moving between machines
# or clones: the recipe registries (data/recipes/, including each
# recipe's in-tree upstream-key.asc -- trust-per-recipe is the model),
# catalog.toml, closure specs (data/closures/), the probe policy
# (config/probes.toml), the upstream-watcher curation catalog
# (config/upstream-watch-overrides.toml -- the name remaps, version
# tracks, index fallbacks and exclusions the seeding generator cannot
# derive; the generated upstream-watch.toml is machine-local and
# regenerated via `gen-config`, never carried), the exchange bundles
# (data/knowledge/ --
# rules.toml plus license-scans.toml, both refreshed from the live
# designer journal when one exists; the scan bundle carries the
# auto/resolved verdicts so an importing node skips re-scan and
# re-review for unchanged sources), the license corpus journal, and
# the SPDX reference texts (data/license/reference/ -- byte-identical
# texts on the importing node keep the carried scan verdicts valid;
# also saves the `make license-corpus` network fetch).
# Deliberately excluded: Ur Project key material
# and everything embedding it (data/keys/, config/dispatch.toml,
# catalog.toml.sig, trust/*.root.json, the upstream-keys-cache +
# bootstrap list) and machine state (designer journal, repo/, state/,
# bootstrap/, images/). compositions/ is on the captured side, not the
# excluded one: the descriptors are hand-written curation like recipes,
# and it is images/ -- what they produce -- that is machine state.
# Paths inside the tar are data-root-relative,
# so import is `tar x -C <data-root>`.
# Output: $(EXPORT_TAR); override with EXPORT_TAR=/path/foo.tar.

# --- release: bump, test, tag ------------------------------------
#
# The sibling projects' sequence, but here the tag IS the version: the
# workspace version is a placeholder (0.0.0) and version-stamp reads the tag,
# so there is nothing to edit or commit. `bump` only picks and checks NEW,
# and remembers it in .git/release-next for `tag` to use.
#
#     make bump [NEW=x.y.z]    NEW defaults to the next patch release
#     make test
#     make tag                 NEW= still overrides
#
# Tags are the bare version, no `v` prefix: the packaging recipe fetches
# <forge>/archive/<tag>.tar.gz, so the tag name is half the source URL.

define release_new
last="$$(git tag -l '[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -1)"
next="$$(git rev-parse --git-path release-next)"
new="$(NEW)"
[ -n "$$new" ] || [ "$(1)" != tag ] || new="$$(cat "$$next" 2>/dev/null || true)"
if [ -z "$$new" ]; then
    [ -n "$$last" ] || { echo "no version tag yet; pass NEW=<version>" >&2; exit 1; }
    new="$${last%.*}.$$(( $${last##*.} + 1 ))"
fi
[[ "$$new" =~ ^[0-9]+\.[0-9]+\.[0-9]+$$ ]] \
    || { echo "NEW=$$new is not x.y.z" >&2; exit 1; }
if git rev-parse -q --verify "refs/tags/$$new" >/dev/null; then
    echo "tag $$new already exists" >&2; exit 1
fi
if [ -n "$$last" ] && [ "$$(printf '%s\n' "$$last" "$$new" | sort -V | tail -1)" != "$$new" ]; then
    echo "NEW=$$new is not newer than $$last" >&2; exit 1
fi
floor="$$(grep -oE 'since: Version\([0-9]+, [0-9]+, [0-9]+\)' pkg-format/src/floor.rs \
    | grep -oE '[0-9]+, [0-9]+, [0-9]+' | tr -d ' ' | tr , . | sort -V | tail -1)"
if [ -n "$$floor" ] && [ "$$(printf '%s\n' "$$floor" "$$new" | sort -V | tail -1)" != "$$new" ]; then
    echo "NEW=$$new is below $$floor, the newest release in the client-rule table" >&2
    echo "(pkg-format/src/floor.rs); a release carrying a change is tagged at its since" >&2
    exit 1
fi
git diff --quiet && git diff --cached --quiet \
    || { echo "working tree is dirty; commit first" >&2; exit 1; }
endef

version:
	git tag -l '[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | head -1

bump:
	$(call release_new,bump)
	echo "$$new" > "$$next"
	echo "next version: $$new"
	echo "now: make test && make tag"

test:
	cargo test --workspace --locked

tag:
	$(call release_new,tag)
	if git tag --points-at HEAD | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$$'; then
	    echo "HEAD is already tagged $$(git tag --points-at HEAD | head -1)" >&2; exit 1
	fi
	git tag -a "$$new" -m "release: $$new"
	rm -f "$$next"
	echo "tagged $$new; next: make dist"

# --- dist: release source tarball with the version baked in ------
#
# `git archive` expands $Format:%(describe:tags)$ in version-stamp/src/version.txt
# (see version-stamp/.gitattributes), so the tarball carries its own version as
# source content. version-stamp's build.rs prefers that file over calling git,
# which means a build from the tarball needs no .git and produces the same bytes
# every time -- what the reproducibility gate requires. Every binary in the
# workspace reads the result as version_stamp::VERSION.
#
# Refuses a dirty tree: a released tarball must not claim a version that no
# commit corresponds to.
#
# Output: dist/ur-project-<version>.tar.gz. Override the dir with DIST_DIR=.

DIST_DIR ?= $(CURDIR)/dist

dist:
	@v="$$(git describe --tags --always)"; \
	mkdir -p "$(DIST_DIR)"; \
	out="$(DIST_DIR)/ur-project-$$v.tar.gz"; \
	git archive --format=tar.gz --prefix="ur-project-$$v/" -o "$$out" HEAD; \
	echo "dist: wrote $$out"; \
	echo "dist: baked version = $$(tar -xzOf "$$out" "ur-project-$$v/version-stamp/src/version.txt")"

EXPORT_TAR ?= $(CURDIR)/export-$(shell date +%Y-%m%d).tar

export:
	staging="$$(mktemp -d)"
	trap 'rm -rf "$$staging"' EXIT
	captured=()
	if [ -d "$(STATEDIR)/recipes" ]; then
	    mkdir -p "$$staging/recipes"
	    cp -a "$(STATEDIR)/recipes/." "$$staging/recipes/"
	    n_recipes="$$(find "$$staging/recipes" -name recipe.toml | wc -l)"
	    captured+=("recipes: $$n_recipes recipe(s)")
	fi
	if [ -d "$(COMPOSITIONS)" ] && [ -n "$$(ls -A "$(COMPOSITIONS)" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/compositions"
	    cp -a "$(COMPOSITIONS)/." "$$staging/compositions/"
	    n_comps="$$(find "$$staging/compositions" -name composition.toml | wc -l)"
	    captured+=("compositions: $$n_comps descriptor(s)")
	fi
	if [ -f "$(CATALOG)/catalog.toml" ]; then
	    mkdir -p "$$staging/catalog"
	    cp "$(CATALOG)/catalog.toml" "$$staging/catalog/"
	    captured+=("catalog: catalog.toml")
	fi
	if [ -d "$(CLOSURES)" ] && [ -n "$$(ls -A "$(CLOSURES)" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/closures"
	    cp -a "$(CLOSURES)/." "$$staging/closures/"
	    n_closures="$$(find "$$staging/closures" -name '*.toml' | wc -l)"
	    captured+=("closures: $$n_closures spec(s)")
	fi
	if [ -f "$(CONFIG)/probes.toml" ]; then
	    mkdir -p "$$staging/config"
	    cp "$(CONFIG)/probes.toml" "$$staging/config/"
	    captured+=("config: probes.toml (probe policy; dispatch.toml excluded -- embeds keys)")
	fi
	if [ -f "$(STATE)/upstream-watcher/upstreams.db" ]; then
	    cargo build --quiet -p smech-upstream-watcher --bin smech-upstream-watcher
	    if "$(BINROOT)/smech-upstream-watcher" export-curation --state-root "$(STATE)/upstream-watcher" -o "$(CONFIG)/upstream-watch-overrides.toml" >/dev/null 2>&1; then
	        echo "  refreshed $(CONFIG)/upstream-watch-overrides.toml from the watch DB"
	    else
	        echo "  export-curation skipped (no curation in the watch DB)"
	    fi
	fi
	if [ -f "$(CONFIG)/upstream-watch-overrides.toml" ]; then
	    mkdir -p "$$staging/config"
	    cp "$(CONFIG)/upstream-watch-overrides.toml" "$$staging/config/"
	    captured+=("config: upstream-watch-overrides.toml (watch curation, exported from the watch DB; reconcile + import-curation reapplies it)")
	fi
	if [ -f "$(DESIGNER)/journal.sqlite" ]; then
	    cargo build --quiet -p smech-curate --bin smech-curate
	    if "$(BINROOT)/smech-curate" rule-export "$(DESIGNER)" >/dev/null 2>&1; then
	        echo "  refreshed $(KNOWLEDGE)/rules.toml from the designer journal"
	    else
	        echo "  rule-export skipped (journal has no exportable rules)"
	    fi
	    if "$(BINROOT)/smech-curate" license-export "$(DESIGNER)" >/dev/null 2>&1; then
	        echo "  refreshed $(KNOWLEDGE)/license-scans.toml from the designer journal"
	    else
	        echo "  license-export skipped (journal has no exportable license scans)"
	    fi
	fi
	if [ -d "$(KNOWLEDGE)" ] && [ -n "$$(ls -A "$(KNOWLEDGE)" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/knowledge"
	    cp -a "$(KNOWLEDGE)/." "$$staging/knowledge/"
	    n_bundles="$$(find "$$staging/knowledge" -name '*.toml' | wc -l)"
	    captured+=("knowledge: $$n_bundles bundle(s)")
	fi
	if [ -f "$(STATEDIR)/license/journal.sqlite" ]; then
	    mkdir -p "$$staging/license"
	    # .backup snapshots a consistent copy even with a live server
	    # mid-WAL; plain cp would tear.
	    sqlite3 "$(STATEDIR)/license/journal.sqlite" ".backup '$$staging/license/journal.sqlite'"
	    n_patterns="$$(sqlite3 "$$staging/license/journal.sqlite" 'SELECT COUNT(*) FROM patterns;' 2>/dev/null || echo '?')"
	    captured+=("license: corpus journal ($$n_patterns pattern(s))")
	fi
	if [ -d "$(LICENSE_REF)" ] && [ -n "$$(ls -A "$(LICENSE_REF)" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/license/reference"
	    cp -a "$(LICENSE_REF)/." "$$staging/license/reference/"
	    n_texts="$$(find "$$staging/license/reference" -name '*.txt' | wc -l)"
	    captured+=("license: $$n_texts reference text(s)")
	fi
	if [ "$${#captured[@]}" -eq 0 ]; then
	    echo "error: nothing to export under $(STATEDIR) (no recipes/, catalog.toml," >&2
	    echo "       knowledge/, or license journal) -- wrong data root?" >&2
	    exit 1
	fi
	# Belt-and-braces: the staging tree must carry no key material.
	if find "$$staging" \( -name '*.pem' -o -name '*.seed.hex' -o -name '*.pub.hex' \
	        -o -name '*id_ed25519*' -o -name '*.token' -o -name '*.sig' \) | grep -q .; then
	    echo "error: key-shaped file in the export staging tree -- refusing:" >&2
	    find "$$staging" \( -name '*.pem' -o -name '*.seed.hex' -o -name '*.pub.hex' \
	        -o -name '*id_ed25519*' -o -name '*.token' -o -name '*.sig' \) >&2
	    exit 1
	fi
	tar --format=ustar --sort=name --owner=0 --group=0 --numeric-owner \
	    -C "$$staging" -cf "$(EXPORT_TAR).tmp" .
	mv "$(EXPORT_TAR).tmp" "$(EXPORT_TAR)"
	echo
	for c in "$${captured[@]}"; do echo "  $$c"; done
	echo "  wrote $(EXPORT_TAR) ($$(stat -c %s "$(EXPORT_TAR)") bytes, paths data-root-relative)"

# --- hygiene ---------------------------------------------------------

clean-work:
	"$(DISPATCH_BIN)" gc $(ROOT_ARG) $(GC_FLAGS)

clean:
	cargo clean
	rm -rf "$(BA_LOGS)"

# --- embedded seed recipes -----------------------------------------
# Base64 of a deterministic tar of the filesystem + os-release +
# sysusers recipe dirs: a single MERGED recipe.toml each plus
# source/. Unpacked by seed-recipes with --skip-old-files.
#
# In the dev registry each recipe is split across recipe.toml +
# sources.toml + overrides.toml (+ a no-op patches/series). The seed
# carries ONE self-contained recipe.toml per recipe -- [recipe] and
# [build_deps] from recipe.toml, [[source]] from sources.toml, and
# [classify] from overrides.toml, folded into a single file -- with
# version + release RESET to the 0.1.0 / 1 baseline (the dev registry
# release numbers churn during bring-up and must not leak into a
# fresh install's floor). To refresh:
#
#   1. For each of filesystem / os-release / sysusers, merge
#      data/recipes/dev/recipes/<r>/{recipe.toml,sources.toml,
#      overrides.toml} into a single recipe.toml (drop the per-file
#      "# <r> overrides." title line), reset version="0.1.0" and
#      release=1, and stage it next to a copy of <r>/source/ in a
#      scratch tree (recipe.toml + source/ ONLY -- no sources.toml,
#      overrides.toml, or patches/).
#   2. From the scratch tree root:
#        find filesystem os-release sysusers -mindepth 1 -print0 | \
#          LC_ALL=C sort -z | \
#          tar --format=ustar --sort=name --owner=0 --group=0 \
#              --numeric-owner --mtime='2026-05-30 00:00:00 UTC' \
#              --no-recursion --null -T - -c | base64 -w0
#
# and paste the output as the new SEED_RECIPE_BLOB value.
SEED_RECIPE_BLOB := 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c2l2ZSBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIChkZWZpbmVkIGJlbG93KSB1cG9uIHRoZSBjcmVhdG9yCmFuZCBzdWJzZXF1ZW50IG93bmVyKHMpIChlYWNoIGFuZCBhbGwsIGFuICJvd25lciIpIG9mIGFuIG9yaWdpbmFsIHdvcmsgb2YKYXV0aG9yc2hpcCBhbmQvb3IgYSBkYXRhYmFzZSAoZWFjaCwgYSAiV29yayIpLgoKQ2VydGFpbiBvd25lcnMgd2lzaCB0byBwZXJtYW5lbnRseSByZWxpbnF1aXNoIHRob3NlIHJpZ2h0cyB0byBhIFdvcmsgZm9yCnRoZSBwdXJwb3NlIG9mIGNvbnRyaWJ1dGluZyB0byBhIGNvbW1vbnMgb2YgY3JlYXRpdmUsIGN1bHR1cmFsIGFuZApzY2llbnRpZmljIHdvcmtzICgiQ29tbW9ucyIpIHRoYXQgdGhlIHB1YmxpYyBjYW4gcmVsaWFibHkgYW5kIHdpdGhvdXQgZmVhcgpvZiBsYXRlciBjbGFpbXMgb2YgaW5mcmluZ2VtZW50IGJ1aWxkIHVwb24sIG1vZGlmeSwgaW5jb3Jwb3JhdGUgaW4gb3RoZXIKd29ya3MsIHJldXNlIGFuZCByZWRpc3RyaWJ1dGUgYXMgZnJlZWx5IGFzIHBvc3NpYmxlIGluIGFueSBmb3JtIHdoYXRzb2V2ZXIKYW5kIGZvciBhbnkgcHVycG9zZXMsIGluY2x1ZGluZyB3aXRob3V0IGxpbWl0YXRpb24gY29tbWVyY2lhbCBwdXJwb3Nlcy4KVGhlc2Ugb3duZXJzIG1heSBjb250cmlidXRlIHRvIHRoZSBDb21tb25zIHRvIHByb21vdGUgdGhlIGlkZWFsIG9mIGEgZnJlZQpjdWx0dXJlIGFuZCB0aGUgZnVydGhlciBwcm9kdWN0aW9uIG9mIGNyZWF0aXZlLCBjdWx0dXJhbCBhbmQgc2NpZW50aWZpYwp3b3Jrcywgb3IgdG8gZ2FpbiByZXB1dGF0aW9uIG9yIGdyZWF0ZXIgZGlzdHJpYnV0aW9uIGZvciB0aGVpciBXb3JrIGluCnBhcnQgdGhyb3VnaCB0aGUgdXNlIGFuZCBlZmZvcnRzIG9mIG90aGVycy4KCkZvciB0aGVzZSBhbmQvb3Igb3RoZXIgcHVycG9zZXMgYW5kIG1vdGl2YXRpb25zLCBhbmQgd2l0aG91dCBhbnkKZXhwZWN0YXRpb24gb2YgYWRkaXRpb25hbCBjb25zaWRlcmF0aW9uIG9yIGNvbXBlbnNhdGlvbiwgdGhlIHBlcnNvbgphc3NvY2lhdGluZyBDQzAgd2l0aCBhIFdvcmsgKHRoZSAiQWZmaXJtZXIiKSwgdG8gdGhlIGV4dGVudCB0aGF0IGhlIG9yIHNoZQppcyBhbiBvd25lciBvZiBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIGluIHRoZSBXb3JrLCB2b2x1bnRhcmlseQplbGVjdHMgdG8gYXBwbHkgQ0MwIHRvIHRoZSBXb3JrIGFuZCBwdWJsaWNseSBkaXN0cmlidXRlIHRoZSBXb3JrIHVuZGVyIGl0cwp0ZXJtcywgd2l0aCBrbm93bGVkZ2Ugb2YgaGlzIG9yIGhlciBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIGluIHRoZQpXb3JrIGFuZCB0aGUgbWVhbmluZyBhbmQgaW50ZW5kZWQgbGVnYWwgZWZmZWN0IG9mIENDMCBvbiB0aG9zZSByaWdodHMuCgoxLiBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzLiBBIFdvcmsgbWFkZSBhdmFpbGFibGUgdW5kZXIgQ0MwIG1heSBiZQpwcm90ZWN0ZWQgYnkgY29weXJpZ2h0IGFuZCByZWxhdGVkIG9yIG5laWdoYm9yaW5nIHJpZ2h0cyAoIkNvcHlyaWdodCBhbmQKUmVsYXRlZCBSaWdodHMiKS4gQ29weXJpZ2h0IGFuZCBSZWxhdGVkIFJpZ2h0cyBpbmNsdWRlLCBidXQgYXJlIG5vdApsaW1pdGVkIHRvLCB0aGUgZm9sbG93aW5nOgoKICBpLiB0aGUgcmlnaHQgdG8gcmVwcm9kdWNlLCBhZGFwdCwgZGlzdHJpYnV0ZSwgcGVyZm9ybSwgZGlzcGxheSwKICAgICBjb21tdW5pY2F0ZSwgYW5kIHRyYW5zbGF0ZSBhIFdvcms7CiBpaS4gbW9yYWwgcmlnaHRzIHJldGFpbmVkIGJ5IHRoZSBvcmlnaW5hbCBhdXRob3IocykgYW5kL29yIHBlcmZvcm1lcihzKTsKaWlpLiBwdWJsaWNpdHkgYW5kIHByaXZhY3kgcmlnaHRzIHBlcnRhaW5pbmcgdG8gYSBwZXJzb24ncyBpbWFnZSBvcgogICAgIGxpa2VuZXNzIGRlcGljdGVkIGluIGEgV29yazsKIGl2LiByaWdodHMgcHJvdGVjdGluZyBhZ2FpbnN0IHVuZmFpciBjb21wZXRpdGlvbiBpbiByZWdhcmRzIHRvIGEgV29yaywKICAgICBzdWJqZWN0IHRvIHRoZSBsaW1pdGF0aW9ucyBpbiBwYXJhZ3JhcGggNChhKSwgYmVsb3c7CiAgdi4gcmlnaHRzIHByb3RlY3RpbmcgdGhlIGV4dHJhY3Rpb24sIGRpc3NlbWluYXRpb24sIHVzZSBhbmQgcmV1c2Ugb2YgZGF0YQogICAgIGluIGEgV29yazsKIHZpLiBkYXRhYmFzZSByaWdodHMgKHN1Y2ggYXMgdGhvc2UgYXJpc2luZyB1bmRlciBEaXJlY3RpdmUgOTYvOS9FQyBvZiB0aGUKICAgICBFdXJvcGVhbiBQYXJsaWFtZW50IGFuZCBvZiB0aGUgQ291bmNpbCBvZiAxMSBNYXJjaCAxOTk2IG9uIHRoZSBsZWdhbAogICAgIHByb3RlY3Rpb24gb2YgZGF0YWJhc2VzLCBhbmQgdW5kZXIgYW55IG5hdGlvbmFsIGltcGxlbWVudGF0aW9uCiAgICAgdGhlcmVvZiwgaW5jbHVkaW5nIGFueSBhbWVuZGVkIG9yIHN1Y2Nlc3NvciB2ZXJzaW9uIG9mIHN1Y2gKICAgICBkaXJlY3RpdmUpOyBhbmQKdmlpLiBvdGhlciBzaW1pbGFyLCBlcXVpdmFsZW50IG9yIGNvcnJlc3BvbmRpbmcgcmlnaHRzIHRocm91Z2hvdXQgdGhlCiAgICAgd29ybGQgYmFzZWQgb24gYXBwbGljYWJsZSBsYXcgb3IgdHJlYXR5LCBhbmQgYW55IG5hdGlvbmFsCiAgICAgaW1wbGVtZW50YXRpb25zIHRoZXJlb2YuCgoyLiBXYWl2ZXIuIFRvIHRoZSBncmVhdGVzdCBleHRlbnQgcGVybWl0dGVkIGJ5LCBidXQgbm90IGluIGNvbnRyYXZlbnRpb24Kb2YsIGFwcGxpY2FibGUgbGF3LCBBZmZpcm1lciBoZXJlYnkgb3ZlcnRseSwgZnVsbHksIHBlcm1hbmVudGx5LAppcnJldm9jYWJseSBhbmQgdW5jb25kaXRpb25hbGx5IHdhaXZlcywgYWJhbmRvbnMsIGFuZCBzdXJyZW5kZXJzIGFsbCBvZgpBZmZpcm1lcidzIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMgYW5kIGFzc29jaWF0ZWQgY2xhaW1zIGFuZCBjYXVzZXMKb2YgYWN0aW9uLCB3aGV0aGVyIG5vdyBrbm93biBvciB1bmtub3duIChpbmNsdWRpbmcgZXhpc3RpbmcgYXMgd2VsbCBhcwpmdXR1cmUgY2xhaW1zIGFuZCBjYXVzZXMgb2YgYWN0aW9uKSwgaW4gdGhlIFdvcmsgKGkpIGluIGFsbCB0ZXJyaXRvcmllcwp3b3JsZHdpZGUsIChpaSkgZm9yIHRoZSBtYXhpbXVtIGR1cmF0aW9uIHByb3ZpZGVkIGJ5IGFwcGxpY2FibGUgbGF3IG9yCnRyZWF0eSAoaW5jbHVkaW5nIGZ1dHVyZSB0aW1lIGV4dGVuc2lvbnMpLCAoaWlpKSBpbiBhbnkgY3VycmVudCBvciBmdXR1cmUKbWVkaXVtIGFuZCBmb3IgYW55IG51bWJlciBvZiBjb3BpZXMsIGFuZCAoaXYpIGZvciBhbnkgcHVycG9zZSB3aGF0c29ldmVyLAppbmNsdWRpbmcgd2l0aG91dCBsaW1pdGF0aW9uIGNvbW1lcmNpYWwsIGFkdmVydGlzaW5nIG9yIHByb21vdGlvbmFsCnB1cnBvc2VzICh0aGUgIldhaXZlciIpLiBBZmZpcm1lciBtYWtlcyB0aGUgV2FpdmVyIGZvciB0aGUgYmVuZWZpdCBvZiBlYWNoCm1lbWJlciBvZiB0aGUgcHVibGljIGF0IGxhcmdlIGFuZCB0byB0aGUgZGV0cmltZW50IG9mIEFmZmlybWVyJ3MgaGVpcnMgYW5kCnN1Y2Nlc3NvcnMsIGZ1bGx5IGludGVuZGluZyB0aGF0IHN1Y2ggV2FpdmVyIHNoYWxsIG5vdCBiZSBzdWJqZWN0IHRvCnJldm9jYXRpb24sIHJlc2Npc3Npb24sIGNhbmNlbGxhdGlvbiwgdGVybWluYXRpb24sIG9yIGFueSBvdGhlciBsZWdhbCBvcgplcXVpdGFibGUgYWN0aW9uIHRvIGRpc3J1cHQgdGhlIHF1aWV0IGVuam95bWVudCBvZiB0aGUgV29yayBieSB0aGUgcHVibGljCmFzIGNvbnRlbXBsYXRlZCBieSBBZmZpcm1lcidzIGV4cHJlc3MgU3RhdGVtZW50IG9mIFB1cnBvc2UuCgozLiBQdWJsaWMgTGljZW5zZSBGYWxsYmFjay4gU2hvdWxkIGFueSBwYXJ0IG9mIHRoZSBXYWl2ZXIgZm9yIGFueSByZWFzb24KYmUganVkZ2VkIGxlZ2FsbHkgaW52YWxpZCBvciBpbmVmZmVjdGl2ZSB1bmRlciBhcHBsaWNhYmxlIGxhdywgdGhlbiB0aGUKV2FpdmVyIHNoYWxsIGJlIHByZXNlcnZlZCB0byB0aGUgbWF4aW11bSBleHRlbnQgcGVybWl0dGVkIHRha2luZyBpbnRvCmFjY291bnQgQWZmaXJtZXIncyBleHByZXNzIFN0YXRlbWVudCBvZiBQdXJwb3NlLiBJbiBhZGRpdGlvbiwgdG8gdGhlCmV4dGVudCB0aGUgV2FpdmVyIGlzIHNvIGp1ZGdlZCBBZmZpcm1lciBoZXJlYnkgZ3JhbnRzIHRvIGVhY2ggYWZmZWN0ZWQKcGVyc29uIGEgcm95YWx0eS1mcmVlLCBub24gdHJhbnNmZXJhYmxlLCBub24gc3VibGljZW5zYWJsZSwgbm9uIGV4Y2x1c2l2ZSwKaXJyZXZvY2FibGUgYW5kIHVuY29uZGl0aW9uYWwgbGljZW5zZSB0byBleGVyY2lzZSBBZmZpcm1lcidzIENvcHlyaWdodCBhbmQKUmVsYXRlZCBSaWdodHMgaW4gdGhlIFdvcmsgKGkpIGluIGFsbCB0ZXJyaXRvcmllcyB3b3JsZHdpZGUsIChpaSkgZm9yIHRoZQptYXhpbXVtIGR1cmF0aW9uIHByb3ZpZGVkIGJ5IGFwcGxpY2FibGUgbGF3IG9yIHRyZWF0eSAoaW5jbHVkaW5nIGZ1dHVyZQp0aW1lIGV4dGVuc2lvbnMpLCAoaWlpKSBpbiBhbnkgY3VycmVudCBvciBmdXR1cmUgbWVkaXVtIGFuZCBmb3IgYW55IG51bWJlcgpvZiBjb3BpZXMsIGFuZCAoaXYpIGZvciBhbnkgcHVycG9zZSB3aGF0c29ldmVyLCBpbmNsdWRpbmcgd2l0aG91dApsaW1pdGF0aW9uIGNvbW1lcmNpYWwsIGFkdmVydGlzaW5nIG9yIHByb21vdGlvbmFsIHB1cnBvc2VzICh0aGUKIkxpY2Vuc2UiKS4gVGhlIExpY2Vuc2Ugc2hhbGwgYmUgZGVlbWVkIGVmZmVjdGl2ZSBhcyBvZiB0aGUgZGF0ZSBDQzAgd2FzCmFwcGxpZWQgYnkgQWZmaXJtZXIgdG8gdGhlIFdvcmsuIFNob3VsZCBhbnkgcGFydCBvZiB0aGUgTGljZW5zZSBmb3IgYW55CnJlYXNvbiBiZSBqdWRnZWQgbGVnYWxseSBpbnZhbGlkIG9yIGluZWZmZWN0aXZlIHVuZGVyIGFwcGxpY2FibGUgbGF3LCBzdWNoCnBhcnRpYWwgaW52YWxpZGl0eSBvciBpbmVmZmVjdGl2ZW5lc3Mgc2hhbGwgbm90IGludmFsaWRhdGUgdGhlIHJlbWFpbmRlcgpvZiB0aGUgTGljZW5zZSwgYW5kIGluIHN1Y2ggY2FzZSBBZmZpcm1lciBoZXJlYnkgYWZmaXJtcyB0aGF0IGhlIG9yIHNoZQp3aWxsIG5vdCAoaSkgZXhlcmNpc2UgYW55IG9mIGhpcyBvciBoZXIgcmVtYWluaW5nIENvcHlyaWdodCBhbmQgUmVsYXRlZApSaWdodHMgaW4gdGhlIFdvcmsgb3IgKGlpKSBhc3NlcnQgYW55IGFzc29jaWF0ZWQgY2xhaW1zIGFuZCBjYXVzZXMgb2YKYWN0aW9uIHdpdGggcmVzcGVjdCB0byB0aGUgV29yaywgaW4gZWl0aGVyIGNhc2UgY29udHJhcnkgdG8gQWZmaXJtZXIncwpleHByZXNzIFN0YXRlbWVudCBvZiBQdXJwb3NlLgoKNC4gTGltaXRhdGlvbnMgYW5kIERpc2NsYWltZXJzLgoKIGEuIE5vIHRyYWRlbWFyayBvciBwYXRlbnQgcmlnaHRzIGhlbGQgYnkgQWZmaXJtZXIgYXJlIHdhaXZlZCwgYWJhbmRvbmVkLAogICAgc3VycmVuZGVyZWQsIGxpY2Vuc2VkIG9yIG90aGVyd2lzZSBhZmZlY3RlZCBieSB0aGlzIGRvY3VtZW50LgogYi4gQWZmaXJtZXIgb2ZmZXJzIHRoZSBXb3JrIGFzLWlzIGFuZCBtYWtlcyBubyByZXByZXNlbnRhdGlvbnMgb3IKICAgIHdhcnJhbnRpZXMgb2YgYW55IGtpbmQgY29uY2VybmluZyB0aGUgV29yaywgZXhwcmVzcywgaW1wbGllZCwKICAgIHN0YXR1dG9yeSBvciBvdGhlcndpc2UsIGluY2x1ZGluZyB3aXRob3V0IGxpbWl0YXRpb24gd2FycmFudGllcyBvZgogICAgdGl0bGUsIG1lcmNoYW50YWJpbGl0eSwgZml0bmVzcyBmb3IgYSBwYXJ0aWN1bGFyIHB1cnBvc2UsIG5vbgogICAgaW5mcmluZ2VtZW50LCBvciB0aGUgYWJzZW5jZSBvZiBsYXRlbnQgb3Igb3RoZXIgZGVmZWN0cywgYWNjdXJhY3ksIG9yCiAgICB0aGUgcHJlc2VudCBvciBhYnNlbmNlIG9mIGVycm9ycywgd2hldGhlciBvciBub3QgZGlzY292ZXJhYmxlLCBhbGwgdG8KICAgIHRoZSBncmVhdGVzdCBleHRlbnQgcGVybWlzc2libGUgdW5kZXIgYXBwbGljYWJsZSBsYXcuCiBjLiBBZmZpcm1lciBkaXNjbGFpbXMgcmVzcG9uc2liaWxpdHkgZm9yIGNsZWFyaW5nIHJpZ2h0cyBvZiBvdGhlciBwZXJzb25zCiAgICB0aGF0IG1heSBhcHBseSB0byB0aGUgV29yayBvciBhbnkgdXNlIHRoZXJlb2YsIGluY2x1ZGluZyB3aXRob3V0CiAgICBsaW1pdGF0aW9uIGFueSBwZXJzb24ncyBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIGluIHRoZSBXb3JrLgogICAgRnVydGhlciwgQWZmaXJtZXIgZGlzY2xhaW1zIHJlc3BvbnNpYmlsaXR5IGZvciBvYnRhaW5pbmcgYW55IG5lY2Vzc2FyeQogICAgY29uc2VudHMsIHBlcm1pc3Npb25zIG9yIG90aGVyIHJpZ2h0cyByZXF1aXJlZCBmb3IgYW55IHVzZSBvZiB0aGUKICAgIFdvcmsuCiBkLiBBZmZpcm1lciB1bmRlcnN0YW5kcyBhbmQgYWNrbm93bGVkZ2VzIHRoYXQgQ3JlYXRpdmUgQ29tbW9ucyBpcyBub3QgYQogICAgcGFydHkgdG8gdGhpcyBkb2N1bWVudCBhbmQgaGFzIG5vIGR1dHkgb3Igb2JsaWdhdGlvbiB3aXRoIHJlc3BlY3QgdG8KICAgIHRoaXMgQ0MwIG9yIHVzZSBvZiB0aGUgV29yay4KAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAZmlsZXN5c3RlbS9zb3VyY2UvTWFrZWZpbGUAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDA2NDQAMDAwMDAwMAAwMDAwMDAwADAwMDAwMDA1MzE0ADE1MjA2NDI0MjAwADAxMzEyNgAgMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB1c3RhcgAwMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAjIFNQRFgtTGljZW5zZS1JZGVudGlmaWVyOiBDQzAtMS4wCiMgdXJsaW51eCBmaWxlc3lzdGVtIHNrZWxldG9uIC0tIEZIUyBkaXJzLCB1c3JtZXJnZSBzeW1saW5rcy4KIwojIE5vIGNvbXBpbGUgc3RlcC4gVGhlIGluc3RhbGwgdGFyZ2V0IGxheXMgZG93biB0aGUgY2Fub25pY2FsCiMgZGlyZWN0b3J5IHRyZWUgYW5kIHRoZSBzbWFsbCBzZXQgb2Ygcm9vdC1sZXZlbCBzeW1saW5rcyB0aGF0CiMgZGVmaW5lIHVybGludXgncyBsYXlvdXQgY2hvaWNlcyAodXNybWVyZ2VkLCBsaWJkaXI9bGliNjQsCiMgdHJhZGl0aW9uYWwgL2V0Yywgc3RpY2t5IC90bXApLiBTZWUgZGF0YS9yZWNpcGVzL0RFU0lHTi5tZAojIGZvciB0aGUgZGVjaXNpb25zIGVuY29kZWQgaGVyZS4KCkRFU1RESVIgPz0KCmFsbDoKCmluc3RhbGw6CgkjIFJvb3QtbGV2ZWwgZGlycyAobW9kZSArIG93bmVyc2hpcCBhdCB0aGUgRkhTIHJvb3QpLgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvYm9vdAoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvZGV2CglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS9ldGMKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL2hvbWUKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL21lZGlhCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS9tbnQKCWluc3RhbGwgLWQgLW0gMDU1NSAkKERFU1RESVIpL3Byb2MKCWluc3RhbGwgLWQgLW0gMDcwMCAkKERFU1RESVIpL3Jvb3QKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3J1bgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvcnVuL2xvY2sKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3NydgoJaW5zdGFsbCAtZCAtbSAwNTU1ICQoREVTVERJUikvc3lzCglpbnN0YWxsIC1kIC1tIDE3NzcgJChERVNURElSKS90bXAKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3VzcgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdmFyCgoJIyAvdXNyIHN1YnN0cnVjdHVyZS4gRXZlcnl0aGluZyBzaGlwcyB1bmRlciAvdXNyOyAvYmluLCAvc2JpbiwKCSMgL2xpYiwgL2xpYjY0IGFyZSBzeW1saW5rcyBwb2ludGluZyBpbnRvIGhlcmUgKHNlZSBiZWxvdykuCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvYmluCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3Ivc2JpbgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2luY2x1ZGUKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9saWIKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9saWI2NAoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xpYmV4ZWMKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9sb2NhbAoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xvY2FsL2JpbgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xvY2FsL2xpYgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xvY2FsL3NoYXJlCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3Ivc2hhcmUKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zaGFyZS9kb2MKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zaGFyZS9tYW4KCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zaGFyZS9pbmZvCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3Ivc3JjCgoJIyAvdmFyIHN1YnN0cnVjdHVyZS4KCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9jYWNoZQoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdmFyL2VtcHR5CglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS92YXIvbGliCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS92YXIvbG9nCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS92YXIvc3Bvb2wKCWluc3RhbGwgLWQgLW0gMTc3NyAkKERFU1RESVIpL3Zhci90bXAKCgkjIHVzcm1lcmdlIHN5bWxpbmtzLiBsaWJkaXIgPSBsaWI2NCAocmVhbCBkaXIgZm9yIDY0LWJpdCBFTEZzKTsKCSMgL3Vzci9saWIgaXMgYWxzbyBhIHJlYWwgZGlyIGZvciBhcmNoLWluZGVwZW5kZW50IHBheWxvYWRzCgkjIChQeXRob24gc2l0ZWxpYiwgZm9udHMsIHN5c3RlbWQgdW5pdHMpLiBSb290IC9iaW4sIC9zYmluLCAvbGliLAoJIyAvbGliNjQgYXJlIHN5bWxpbmtzIGludG8gL3VzciBtYXRjaGluZyB0aGVpciAvdXNyLyogdGFyZ2V0cy4KCSMgL3Vzci9zYmluIGlzIGEgcmVhbCBkaXJlY3RvcnkgLS0gc2JpbiBpcyBOT1QgbWVyZ2VkIGludG8gYmluLgoJbG4gLXMgdXNyL2JpbiAgICAkKERFU1RESVIpL2JpbgoJbG4gLXMgdXNyL3NiaW4gICAkKERFU1RESVIpL3NiaW4KCWxuIC1zIHVzci9saWIgICAgJChERVNURElSKS9saWIKCWxuIC1zIHVzci9saWI2NCAgJChERVNURElSKS9saWI2NAoKCSMgL3Zhci9ydW4gYW5kIC92YXIvbG9jayBhcmUgdGhlIHJ1bnRpbWUgdG1wZnMgbG9jYXRpb25zLiBUaGUKCSMgY2Fub25pY2FsIHBhdGhzIGFyZSAvcnVuIGFuZCAvcnVuL2xvY2s7IGtlZXAgdGhlc2UgYXMKCSMgYmFjay1jb21wYXQgc3ltbGlua3MgZm9yIHNvZnR3YXJlIHRoYXQgaGFyZGNvZGVzIC92YXIvLi4uCglsbiAtcyAuLi9ydW4gICAgICAkKERFU1RESVIpL3Zhci9ydW4KCWxuIC1zIC4uL3J1bi9sb2NrICQoREVTVERJUikvdmFyL2xvY2sKCi5QSE9OWTogYWxsIGluc3RhbGwKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABvcy1yZWxlYXNlL3JlY2lwZS50b21sAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMDAwMDY0NAAwMDAwMDAwADAwMDAwMDAAMDAwMDAwMDAzMjUAMTUyMDY0MjQyMDAAMDEyMjAyACAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHVzdGFyADAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAFtyZWNpcGVdCm5hbWUgPSAib3MtcmVsZWFzZSIKdmVyc2lvbiA9ICIwLjEuMCIKcmVsZWFzZSA9IDEKZGVzY3JpcHRpb24gPSAiRGlzdHJvIGlkZW50aXR5IHN0cmluZ3MgKG9zLXJlbGVhc2UoNSkpIgpsaWNlbnNlX2hpbnQgPSAiQ0MwLTEuMCIKCltbc291cmNlXV0KcGF0aCA9ICJzb3VyY2UiCgpbYnVpbGRfZGVwc10KbmVlZGVkID0gWwogICAgImZpbGVzeXN0ZW0iLApdCgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAb3MtcmVsZWFzZS9zb3VyY2UvAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDA3NTUAMDAwMDAwMAAwMDAwMDAwADAwMDAwMDAwMDAwADE1MjA2NDI0MjAwADAxMTMzNgAgNQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB1c3RhcgAwMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAABvcy1yZWxlYXNlL3NvdXJjZS9DT1BZSU5HAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAMDAwMDY0NAAwMDAwMDAwADAwMDAwMDAAMDAwMDAwMTU2MTAAMTUyMDY0MjQyMDAAMDEyMzc0ACAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHVzdGFyADAwAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAENyZWF0aXZlIENvbW1vbnMgTGVnYWwgQ29kZQoKQ0MwIDEuMCBVbml2ZXJzYWwKCiAgICBDUkVBVElWRSBDT01NT05TIENPUlBPUkFUSU9OIElTIE5PVCBBIExBVyBGSVJNIEFORCBET0VTIE5PVCBQUk9WSURFCiAgICBMRUdBTCBTRVJWSUNFUy4gRElTVFJJQlVUSU9OIE9GIFRISVMgRE9DVU1FTlQgRE9FUyBOT1QgQ1JFQVRFIEFOCiAgICBBVFRPUk5FWS1DTElFTlQgUkVMQVRJT05TSElQLiBDUkVBVElWRSBDT01NT05TIFBST1ZJREVTIFRISVMKICAgIElORk9STUFUSU9OIE9OIEFOICJBUy1JUyIgQkFTSVMuIENSRUFUSVZFIENPTU1PTlMgTUFLRVMgTk8gV0FSUkFOVElFUwogICAgUkVHQVJESU5HIFRIRSBVU0UgT0YgVEhJUyBET0NVTUVOVCBPUiBUSEUgSU5GT1JNQVRJT04gT1IgV09SS1MKICAgIFBST1ZJREVEIEhFUkVVTkRFUiwgQU5EIERJU0NMQUlNUyBMSUFCSUxJVFkgRk9SIERBTUFHRVMgUkVTVUxUSU5HIEZST00KICAgIFRIRSBVU0UgT0YgVEhJUyBET0NVTUVOVCBPUiBUSEUgSU5GT1JNQVRJT04gT1IgV09SS1MgUFJPVklERUQKICAgIEhFUkVVTkRFUi4KClN0YXRlbWVudCBvZiBQdXJwb3NlCgpUaGUgbGF3cyBvZiBtb3N0IGp1cmlzZGljdGlvbnMgdGhyb3VnaG91dCB0aGUgd29ybGQgYXV0b21hdGljYWxseSBjb25mZXIKZXhjbHVzaXZlIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMgKGRlZmluZWQgYmVsb3cpIHVwb24gdGhlIGNyZWF0b3IKYW5kIHN1YnNlcXVlbnQgb3duZXIocykgKGVhY2ggYW5kIGFsbCwgYW4gIm93bmVyIikgb2YgYW4gb3JpZ2luYWwgd29yayBvZgphdXRob3JzaGlwIGFuZC9vciBhIGRhdGFiYXNlIChlYWNoLCBhICJXb3JrIikuCgpDZXJ0YWluIG93bmVycyB3aXNoIHRvIHBlcm1hbmVudGx5IHJlbGlucXVpc2ggdGhvc2UgcmlnaHRzIHRvIGEgV29yayBmb3IKdGhlIHB1cnBvc2Ugb2YgY29udHJpYnV0aW5nIHRvIGEgY29tbW9ucyBvZiBjcmVhdGl2ZSwgY3VsdHVyYWwgYW5kCnNjaWVudGlmaWMgd29ya3MgKCJDb21tb25zIikgdGhhdCB0aGUgcHVibGljIGNhbiByZWxpYWJseSBhbmQgd2l0aG91dCBmZWFyCm9mIGxhdGVyIGNsYWltcyBvZiBpbmZyaW5nZW1lbnQgYnVpbGQgdXBvbiwgbW9kaWZ5LCBpbmNvcnBvcmF0ZSBpbiBvdGhlcgp3b3JrcywgcmV1c2UgYW5kIHJlZGlzdHJpYnV0ZSBhcyBmcmVlbHkgYXMgcG9zc2libGUgaW4gYW55IGZvcm0gd2hhdHNvZXZlcgphbmQgZm9yIGFueSBwdXJwb3NlcywgaW5jbHVkaW5nIHdpdGhvdXQgbGltaXRhdGlvbiBjb21tZXJjaWFsIHB1cnBvc2VzLgpUaGVzZSBvd25lcnMgbWF5IGNvbnRyaWJ1dGUgdG8gdGhlIENvbW1vbnMgdG8gcHJvbW90ZSB0aGUgaWRlYWwgb2YgYSBmcmVlCmN1bHR1cmUgYW5kIHRoZSBmdXJ0aGVyIHByb2R1Y3Rpb24gb2YgY3JlYXRpdmUsIGN1bHR1cmFsIGFuZCBzY2llbnRpZmljCndvcmtzLCBvciB0byBnYWluIHJlcHV0YXRpb24gb3IgZ3JlYXRlciBkaXN0cmlidXRpb24gZm9yIHRoZWlyIFdvcmsgaW4KcGFydCB0aHJvdWdoIHRoZSB1c2UgYW5kIGVmZm9ydHMgb2Ygb3RoZXJzLgoKRm9yIHRoZXNlIGFuZC9vciBvdGhlciBwdXJwb3NlcyBhbmQgbW90aXZhdGlvbnMsIGFuZCB3aXRob3V0IGFueQpleHBlY3RhdGlvbiBvZiBhZGRpdGlvbmFsIGNvbnNpZGVyYXRpb24gb3IgY29tcGVuc2F0aW9uLCB0aGUgcGVyc29uCmFzc29jaWF0aW5nIENDMCB3aXRoIGEgV29yayAodGhlICJBZmZpcm1lciIpLCB0byB0aGUgZXh0ZW50IHRoYXQgaGUgb3Igc2hlCmlzIGFuIG93bmVyIG9mIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMgaW4gdGhlIFdvcmssIHZvbHVudGFyaWx5CmVsZWN0cyB0byBhcHBseSBDQzAgdG8gdGhlIFdvcmsgYW5kIHB1YmxpY2x5IGRpc3RyaWJ1dGUgdGhlIFdvcmsgdW5kZXIgaXRzCnRlcm1zLCB3aXRoIGtub3dsZWRnZSBvZiBoaXMgb3IgaGVyIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMgaW4gdGhlCldvcmsgYW5kIHRoZSBtZWFuaW5nIGFuZCBpbnRlbmRlZCBsZWdhbCBlZmZlY3Qgb2YgQ0MwIG9uIHRob3NlIHJpZ2h0cy4KCjEuIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMuIEEgV29yayBtYWRlIGF2YWlsYWJsZSB1bmRlciBDQzAgbWF5IGJlCnByb3RlY3RlZCBieSBjb3B5cmlnaHQgYW5kIHJlbGF0ZWQgb3IgbmVpZ2hib3JpbmcgcmlnaHRzICgiQ29weXJpZ2h0IGFuZApSZWxhdGVkIFJpZ2h0cyIpLiBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIGluY2x1ZGUsIGJ1dCBhcmUgbm90CmxpbWl0ZWQgdG8sIHRoZSBmb2xsb3dpbmc6CgogIGkuIHRoZSByaWdodCB0byByZXByb2R1Y2UsIGFkYXB0LCBkaXN0cmlidXRlLCBwZXJmb3JtLCBkaXNwbGF5LAogICAgIGNvbW11bmljYXRlLCBhbmQgdHJhbnNsYXRlIGEgV29yazsKIGlpLiBtb3JhbCByaWdodHMgcmV0YWluZWQgYnkgdGhlIG9yaWdpbmFsIGF1dGhvcihzKSBhbmQvb3IgcGVyZm9ybWVyKHMpOwppaWkuIHB1YmxpY2l0eSBhbmQgcHJpdmFjeSByaWdodHMgcGVydGFpbmluZyB0byBhIHBlcnNvbidzIGltYWdlIG9yCiAgICAgbGlrZW5lc3MgZGVwaWN0ZWQgaW4gYSBXb3JrOwogaXYuIHJpZ2h0cyBwcm90ZWN0aW5nIGFnYWluc3QgdW5mYWlyIGNvbXBldGl0aW9uIGluIHJlZ2FyZHMgdG8gYSBXb3JrLAogICAgIHN1YmplY3QgdG8gdGhlIGxpbWl0YXRpb25zIGluIHBhcmFncmFwaCA0KGEpLCBiZWxvdzsKICB2LiByaWdodHMgcHJvdGVjdGluZyB0aGUgZXh0cmFjdGlvbiwgZGlzc2VtaW5hdGlvbiwgdXNlIGFuZCByZXVzZSBvZiBkYXRhCiAgICAgaW4gYSBXb3JrOwogdmkuIGRhdGFiYXNlIHJpZ2h0cyAoc3VjaCBhcyB0aG9zZSBhcmlzaW5nIHVuZGVyIERpcmVjdGl2ZSA5Ni85L0VDIG9mIHRoZQogICAgIEV1cm9wZWFuIFBhcmxpYW1lbnQgYW5kIG9mIHRoZSBDb3VuY2lsIG9mIDExIE1hcmNoIDE5OTYgb24gdGhlIGxlZ2FsCiAgICAgcHJvdGVjdGlvbiBvZiBkYXRhYmFzZXMsIGFuZCB1bmRlciBhbnkgbmF0aW9uYWwgaW1wbGVtZW50YXRpb24KICAgICB0aGVyZW9mLCBpbmNsdWRpbmcgYW55IGFtZW5kZWQgb3Igc3VjY2Vzc29yIHZlcnNpb24gb2Ygc3VjaAogICAgIGRpcmVjdGl2ZSk7IGFuZAp2aWkuIG90aGVyIHNpbWlsYXIsIGVxdWl2YWxlbnQgb3IgY29ycmVzcG9uZGluZyByaWdodHMgdGhyb3VnaG91dCB0aGUKICAgICB3b3JsZCBiYXNlZCBvbiBhcHBsaWNhYmxlIGxhdyBvciB0cmVhdHksIGFuZCBhbnkgbmF0aW9uYWwKICAgICBpbXBsZW1lbnRhdGlvbnMgdGhlcmVvZi4KCjIuIFdhaXZlci4gVG8gdGhlIGdyZWF0ZXN0IGV4dGVudCBwZXJtaXR0ZWQgYnksIGJ1dCBub3QgaW4gY29udHJhdmVudGlvbgpvZiwgYXBwbGljYWJsZSBsYXcsIEFmZmlybWVyIGhlcmVieSBvdmVydGx5LCBmdWxseSwgcGVybWFuZW50bHksCmlycmV2b2NhYmx5IGFuZCB1bmNvbmRpdGlvbmFsbHkgd2FpdmVzLCBhYmFuZG9ucywgYW5kIHN1cnJlbmRlcnMgYWxsIG9mCkFmZmlybWVyJ3MgQ29weXJpZ2h0IGFuZCBSZWxhdGVkIFJpZ2h0cyBhbmQgYXNzb2NpYXRlZCBjbGFpbXMgYW5kIGNhdXNlcwpvZiBhY3Rpb24sIHdoZXRoZXIgbm93IGtub3duIG9yIHVua25vd24gKGluY2x1ZGluZyBleGlzdGluZyBhcyB3ZWxsIGFzCmZ1dHVyZSBjbGFpbXMgYW5kIGNhdXNlcyBvZiBhY3Rpb24pLCBpbiB0aGUgV29yayAoaSkgaW4gYWxsIHRlcnJpdG9yaWVzCndvcmxkd2lkZSwgKGlpKSBmb3IgdGhlIG1heGltdW0gZHVyYXRpb24gcHJvdmlkZWQgYnkgYXBwbGljYWJsZSBsYXcgb3IKdHJlYXR5IChpbmNsdWRpbmcgZnV0dXJlIHRpbWUgZXh0ZW5zaW9ucyksIChpaWkpIGluIGFueSBjdXJyZW50IG9yIGZ1dHVyZQptZWRpdW0gYW5kIGZvciBhbnkgbnVtYmVyIG9mIGNvcGllcywgYW5kIChpdikgZm9yIGFueSBwdXJwb3NlIHdoYXRzb2V2ZXIsCmluY2x1ZGluZyB3aXRob3V0IGxpbWl0YXRpb24gY29tbWVyY2lhbCwgYWR2ZXJ0aXNpbmcgb3IgcHJvbW90aW9uYWwKcHVycG9zZXMgKHRoZSAiV2FpdmVyIikuIEFmZmlybWVyIG1ha2VzIHRoZSBXYWl2ZXIgZm9yIHRoZSBiZW5lZml0IG9mIGVhY2gKbWVtYmVyIG9mIHRoZSBwdWJsaWMgYXQgbGFyZ2UgYW5kIHRvIHRoZSBkZXRyaW1lbnQgb2YgQWZmaXJtZXIncyBoZWlycyBhbmQKc3VjY2Vzc29ycywgZnVsbHkgaW50ZW5kaW5nIHRoYXQgc3VjaCBXYWl2ZXIgc2hhbGwgbm90IGJlIHN1YmplY3QgdG8KcmV2b2NhdGlvbiwgcmVzY2lzc2lvbiwgY2FuY2VsbGF0aW9uLCB0ZXJtaW5hdGlvbiwgb3IgYW55IG90aGVyIGxlZ2FsIG9yCmVxdWl0YWJsZSBhY3Rpb24gdG8gZGlzcnVwdCB0aGUgcXVpZXQgZW5qb3ltZW50IG9mIHRoZSBXb3JrIGJ5IHRoZSBwdWJsaWMKYXMgY29udGVtcGxhdGVkIGJ5IEFmZmlybWVyJ3MgZXhwcmVzcyBTdGF0ZW1lbnQgb2YgUHVycG9zZS4KCjMuIFB1YmxpYyBMaWNlbnNlIEZhbGxiYWNrLiBTaG91bGQgYW55IHBhcnQgb2YgdGhlIFdhaXZlciBmb3IgYW55IHJlYXNvbgpiZSBqdWRnZWQgbGVnYWxseSBpbnZhbGlkIG9yIGluZWZmZWN0aXZlIHVuZGVyIGFwcGxpY2FibGUgbGF3LCB0aGVuIHRoZQpXYWl2ZXIgc2hhbGwgYmUgcHJlc2VydmVkIHRvIHRoZSBtYXhpbXVtIGV4dGVudCBwZXJtaXR0ZWQgdGFraW5nIGludG8KYWNjb3VudCBBZmZpcm1lcidzIGV4cHJlc3MgU3RhdGVtZW50IG9mIFB1cnBvc2UuIEluIGFkZGl0aW9uLCB0byB0aGUKZXh0ZW50IHRoZSBXYWl2ZXIgaXMgc28ganVkZ2VkIEFmZmlybWVyIGhlcmVieSBncmFudHMgdG8gZWFjaCBhZmZlY3RlZApwZXJzb24gYSByb3lhbHR5LWZyZWUsIG5vbiB0cmFuc2ZlcmFibGUsIG5vbiBzdWJsaWNlbnNhYmxlLCBub24gZXhjbHVzaXZlLAppcnJldm9jYWJsZSBhbmQgdW5jb25kaXRpb25hbCBsaWNlbnNlIHRvIGV4ZXJjaXNlIEFmZmlybWVyJ3MgQ29weXJpZ2h0IGFuZApSZWxhdGVkIFJpZ2h0cyBpbiB0aGUgV29yayAoaSkgaW4gYWxsIHRlcnJpdG9yaWVzIHdvcmxkd2lkZSwgKGlpKSBmb3IgdGhlCm1heGltdW0gZHVyYXRpb24gcHJvdmlkZWQgYnkgYXBwbGljYWJsZSBsYXcgb3IgdHJlYXR5IChpbmNsdWRpbmcgZnV0dXJlCnRpbWUgZXh0ZW5zaW9ucyksIChpaWkpIGluIGFueSBjdXJyZW50IG9yIGZ1dHVyZSBtZWRpdW0gYW5kIGZvciBhbnkgbnVtYmVyCm9mIGNvcGllcywgYW5kIChpdikgZm9yIGFueSBwdXJwb3NlIHdoYXRzb2V2ZXIsIGluY2x1ZGluZyB3aXRob3V0CmxpbWl0YXRpb24gY29tbWVyY2lhbCwgYWR2ZXJ0aXNpbmcgb3IgcHJvbW90aW9uYWwgcHVycG9zZXMgKHRoZQoiTGljZW5zZSIpLiBUaGUgTGljZW5zZSBzaGFsbCBiZSBkZWVtZWQgZWZmZWN0aXZlIGFzIG9mIHRoZSBkYXRlIENDMCB3YXMKYXBwbGllZCBieSBBZmZpcm1lciB0byB0aGUgV29yay4gU2hvdWxkIGFueSBwYXJ0IG9mIHRoZSBMaWNlbnNlIGZvciBhbnkKcmVhc29uIGJlIGp1ZGdlZCBsZWdhbGx5IGludmFsaWQgb3IgaW5lZmZlY3RpdmUgdW5kZXIgYXBwbGljYWJsZSBsYXcsIHN1Y2gKcGFydGlhbCBpbnZhbGlkaXR5IG9yIGluZWZmZWN0aXZlbmVzcyBzaGFsbCBub3QgaW52YWxpZGF0ZSB0aGUgcmVtYWluZGVyCm9mIHRoZSBMaWNlbnNlLCBhbmQgaW4gc3VjaCBjYXNlIEFmZmlybWVyIGhlcmVieSBhZmZpcm1zIHRoYXQgaGUgb3Igc2hlCndpbGwgbm90IChpKSBleGVyY2lzZSBhbnkgb2YgaGlzIG9yIGhlciByZW1haW5pbmcgQ29weXJpZ2h0IGFuZCBSZWxhdGVkClJpZ2h0cyBpbiB0aGUgV29yayBvciAoaWkpIGFzc2VydCBhbnkgYXNzb2NpYXRlZCBjbGFpbXMgYW5kIGNhdXNlcyBvZgphY3Rpb24gd2l0aCByZXNwZWN0IHRvIHRoZSBXb3JrLCBpbiBlaXRoZXIgY2FzZSBjb250cmFyeSB0byBBZmZpcm1lcidzCmV4cHJlc3MgU3RhdGVtZW50IG9mIFB1cnBvc2UuCgo0LiBMaW1pdGF0aW9ucyBhbmQgRGlzY2xhaW1lcnMuCgogYS4gTm8gdHJhZGVtYXJrIG9yIHBhdGVudCByaWdodHMgaGVsZCBieSBBZmZpcm1lciBhcmUgd2FpdmVkLCBhYmFuZG9uZWQsCiAgICBzdXJyZW5kZXJlZCwgbGljZW5zZWQgb3Igb3RoZXJ3aXNlIGFmZmVjdGVkIGJ5IHRoaXMgZG9jdW1lbnQuCiBiLiBBZmZpcm1lciBvZmZlcnMgdGhlIFdvcmsgYXMtaXMgYW5kIG1ha2VzIG5vIHJlcHJlc2VudGF0aW9ucyBvcgogICAgd2FycmFudGllcyBvZiBhbnkga2luZCBjb25jZXJuaW5nIHRoZSBXb3JrLCBleHByZXNzLCBpbXBsaWVkLAogICAgc3RhdHV0b3J5IG9yIG90aGVyd2lzZSwgaW5jbHVkaW5nIHdpdGhvdXQgbGltaXRhdGlvbiB3YXJyYW50aWVzIG9mCiAgICB0aXRsZSwgbWVyY2hhbnRhYmlsaXR5LCBmaXRuZXNzIGZvciBhIHBhcnRpY3VsYXIgcHVycG9zZSwgbm9uCiAgICBpbmZyaW5nZW1lbnQsIG9yIHRoZSBhYnNlbmNlIG9mIGxhdGVudCBvciBvdGhlciBkZWZlY3RzLCBhY2N1cmFjeSwgb3IKICAgIHRoZSBwcmVzZW50IG9yIGFic2VuY2Ugb2YgZXJyb3JzLCB3aGV0aGVyIG9yIG5vdCBkaXNjb3ZlcmFibGUsIGFsbCB0bwogICAgdGhlIGdyZWF0ZXN0IGV4dGVudCBwZXJtaXNzaWJsZSB1bmRlciBhcHBsaWNhYmxlIGxhdy4KIGMuIEFmZmlybWVyIGRpc2NsYWltcyByZXNwb25zaWJpbGl0eSBmb3IgY2xlYXJpbmcgcmlnaHRzIG9mIG90aGVyIHBlcnNvbnMKICAgIHRoYXQgbWF5IGFwcGx5IHRvIHRoZSBXb3JrIG9yIGFueSB1c2UgdGhlcmVvZiwgaW5jbHVkaW5nIHdpdGhvdXQKICAgIGxpbWl0YXRpb24gYW55IHBlcnNvbidzIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMgaW4gdGhlIFdvcmsuCiAgICBGdXJ0aGVyLCBBZmZpcm1lciBkaXNjbGFpbXMgcmVzcG9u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Rk9STUFUSU9OIE9SIFdPUktTCiAgICBQUk9WSURFRCBIRVJFVU5ERVIsIEFORCBESVNDTEFJTVMgTElBQklMSVRZIEZPUiBEQU1BR0VTIFJFU1VMVElORyBGUk9NCiAgICBUSEUgVVNFIE9GIFRISVMgRE9DVU1FTlQgT1IgVEhFIElORk9STUFUSU9OIE9SIFdPUktTIFBST1ZJREVECiAgICBIRVJFVU5ERVIuCgpTdGF0ZW1lbnQgb2YgUHVycG9zZQoKVGhlIGxhd3Mgb2YgbW9zdCBqdXJpc2RpY3Rpb25zIHRocm91Z2hvdXQgdGhlIHdvcmxkIGF1dG9tYXRpY2FsbHkgY29uZmVyCmV4Y2x1c2l2ZSBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIChkZWZpbmVkIGJlbG93KSB1cG9uIHRoZSBjcmVhdG9yCmFuZCBzdWJzZXF1ZW50IG93bmVyKHMpIChlYWNoIGFuZCBhbGwsIGFuICJvd25lciIpIG9mIGFuIG9yaWdpbmFsIHdvcmsgb2YKYXV0aG9yc2hpcCBhbmQvb3IgYSBkYXRhYmFzZSAoZWFjaCwgYSAiV29yayIpLgoKQ2VydGFpbiBvd25lcnMgd2lzaCB0byBwZXJtYW5lbnRseSByZWxpbnF1aXNoIHRob3NlIHJpZ2h0cyB0byBhIFdvcmsgZm9yCnRoZSBwdXJwb3NlIG9mIGNvbnRyaWJ1dGluZyB0byBhIGNvbW1vbnMgb2YgY3JlYXRpdmUsIGN1bHR1cmFsIGFuZApzY2llbnRpZmljIHdvcmtzICgiQ29tbW9ucyIpIHRoYXQgdGhlIHB1YmxpYyBjYW4gcmVsaWFibHkgYW5kIHdpdGhvdXQgZmVhcgpvZiBsYXRlciBjbGFpbXMgb2YgaW5mcmluZ2VtZW50IGJ1aWxkIHVwb24sIG1vZGlmeSwgaW5jb3Jwb3JhdGUgaW4gb3RoZXIKd29ya3MsIHJldXNlIGFuZCByZWRpc3RyaWJ1dGUgYXMgZnJlZWx5IGFzIHBvc3NpYmxlIGluIGFueSBmb3JtIHdoYXRzb2V2ZXIKYW5kIGZvciBhbnkgcHVycG9zZXMsIGluY2x1ZGluZyB3aXRob3V0IGxpbWl0YXRpb24gY29tbWVyY2lhbCBwdXJwb3Nlcy4KVGhlc2Ugb3duZXJzIG1heSBjb250cmlidXRlIHRvIHRoZSBDb21tb25zIHRvIHByb21vdGUgdGhlIGlkZWFsIG9mIGEgZnJlZQpjdWx0dXJlIGFuZCB0aGUgZnVydGhlciBwcm9kdWN0aW9uIG9mIGNyZWF0aXZlLCBjdWx0dXJhbCBhbmQgc2NpZW50aWZpYwp3b3Jrcywgb3IgdG8gZ2FpbiByZXB1dGF0aW9uIG9yIGdyZWF0ZXIgZGlzdHJpYnV0aW9uIGZvciB0aGVpciBXb3JrIGluCnBhcnQgdGhyb3VnaCB0aGUgdXNlIGFuZCBlZmZvcnRzIG9mIG90aGVycy4KCkZvciB0aGVzZSBhbmQvb3Igb3RoZXIgcHVycG9zZXMgYW5kIG1vdGl2YXRpb25zLCBhbmQgd2l0aG91dCBhbnkKZXhwZWN0YXRpb24gb2YgYWRkaXRpb25hbCBjb25zaWRlcmF0aW9uIG9yIGNvbXBlbnNhdGlvbiwgdGhlIHBlcnNvbgphc3NvY2lhdGluZyBDQzAgd2l0aCBhIFdvcmsgKHRoZSAiQWZmaXJtZXIiKSwgdG8gdGhlIGV4dGVudCB0aGF0IGhlIG9yIHNoZQppcyBhbiBvd25lciBvZiBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIGluIHRoZSBXb3JrLCB2b2x1bnRhcmlseQplbGVjdHMgdG8gYXBwbHkgQ0MwIHRvIHRoZSBXb3JrIGFuZCBwdWJsaWNseSBkaXN0cmlidXRlIHRoZSBXb3JrIHVuZGVyIGl0cwp0ZXJtcywgd2l0aCBrbm93bGVkZ2Ugb2YgaGlzIG9yIGhlciBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzIGluIHRoZQpXb3JrIGFuZCB0aGUgbWVhbmluZyBhbmQgaW50ZW5kZWQgbGVnYWwgZWZmZWN0IG9mIENDMCBvbiB0aG9zZSByaWdodHMuCgoxLiBDb3B5cmlnaHQgYW5kIFJlbGF0ZWQgUmlnaHRzLiBBIFdvcmsgbWFkZSBhdmFpbGFibGUgdW5kZXIgQ0MwIG1heSBiZQpwcm90ZWN0ZWQgYnkgY29weXJpZ2h0IGFuZCByZWxhdGVkIG9yIG5laWdoYm9yaW5nIHJpZ2h0cyAoIkNvcHlyaWdodCBhbmQKUmVsYXRlZCBSaWdodHMiKS4gQ29weXJpZ2h0IGFuZCBSZWxhdGVkIFJpZ2h0cyBpbmNsdWRlLCBidXQgYXJlIG5vdApsaW1pdGVkIHRvLCB0aGUgZm9sbG93aW5nOgoKICBpLiB0aGUgcmlnaHQgdG8gcmVwcm9kdWNlLCBhZGFwdCwgZGlzdHJpYnV0ZSwgcGVyZm9ybSwgZGlzcGxheSwKICAgICBjb21tdW5pY2F0ZSwgYW5kIHRyYW5zbGF0ZSBhIFdvcms7CiBpaS4gbW9yYWwgcmlnaHRzIHJldGFpbmVkIGJ5IHRoZSBvcmlnaW5hbCBhdXRob3IocykgYW5kL29yIHBlcmZvcm1lcihzKTsKaWlpLiBwdWJsaWNpdHkgYW5kIHByaXZhY3kgcmlnaHRzIHBlcnRhaW5pbmcgdG8gYSBwZXJzb24ncyBpbWFnZSBvcgogICAgIGxpa2VuZXNzIGRlcGljdGVkIGluIGEgV29yazsKIGl2LiByaWdodHMgcHJvdGVjdGluZyBhZ2FpbnN0IHVuZmFpciBjb21wZXRpdGlvbiBpbiByZWdhcmRzIHRvIGEgV29yaywKICAgICBzdWJqZWN0IHRvIHRoZSBsaW1pdGF0aW9ucyBpbiBwYXJhZ3JhcGggNChhKSwgYmVsb3c7CiAgdi4gcmlnaHRzIHByb3RlY3RpbmcgdGhlIGV4dHJhY3Rpb24sIGRpc3NlbWluYXRpb24sIHVzZSBhbmQgcmV1c2Ugb2YgZGF0YQogICAgIGluIGEgV29yazsKIHZpLiBkYXRhYmFzZSByaWdodHMgKHN1Y2ggYXMgdGhvc2UgYXJpc2luZyB1bmRlciBEaXJlY3RpdmUgOTYvOS9FQyBvZiB0aGUKICAgICBFdXJvcGVhbiBQYXJsaWFtZW50IGFuZCBvZiB0aGUgQ291bmNpbCBvZiAxMSBNYXJjaCAxOTk2IG9uIHRoZSBsZWdhbAogICAgIHByb3RlY3Rpb24gb2YgZGF0YWJhc2VzLCBhbmQgdW5kZXIgYW55IG5hdGlvbmFsIGltcGxlbWVudGF0aW9uCiAgICAgdGhlcmVvZiwgaW5jbHVkaW5nIGFueSBhbWVuZGVkIG9yIHN1Y2Nlc3NvciB2ZXJzaW9uIG9mIHN1Y2gKICAgICBkaXJlY3RpdmUpOyBhbmQKdmlpLiBvdGhlciBzaW1pbGFyLCBlcXVpdmFsZW50IG9yIGNvcnJlc3BvbmRpbmcgcmlnaHRzIHRocm91Z2hvdXQgdGhlCiAgICAgd29ybGQgYmFzZWQgb24gYXBwbGljYWJsZSBsYXcgb3IgdHJlYXR5LCBhbmQgYW55IG5hdGlvbmFsCiAgICAgaW1wbGVtZW50YXRpb25zIHRoZXJlb2YuCgoyLiBXYWl2ZXIuIFRvIHRoZSBncmVhdGVzdCBleHRlbnQgcGVybWl0dGVkIGJ5LCBidXQgbm90IGluIGNvbnRyYXZlbnRpb24Kb2YsIGFwcGxpY2FibGUgbGF3LCBBZmZpcm1lciBoZXJlYnkgb3ZlcnRseSwgZnVsbHksIHBlcm1hbmVudGx5LAppcnJldm9jYWJseSBhbmQgdW5jb25kaXRpb25hbGx5IHdhaXZlcywgYWJhbmRvbnMsIGFuZCBzdXJyZW5kZXJzIGFsbCBvZgpBZmZpcm1lcidzIENvcHlyaWdodCBhbmQgUmVsYXRlZCBSaWdodHMgYW5kIGFzc29jaWF0ZWQgY2xhaW1zIGFuZCBjYXVzZXMKb2YgYWN0aW9uLCB3aGV0aGVyIG5vdyBrbm93biBvciB1bmtub3duIChpbmNsdWRpbmcgZXhpc3RpbmcgYXMgd2VsbCBhcwpmdXR1cmUgY2xhaW1zIGFuZCBjYXVzZXMgb2YgYWN0aW9uKSwgaW4gdGhlIFdvcmsgKGkpIGluIGFsbCB0ZXJyaXRvcmllcwp3b3JsZHdpZGUsIChpaSkgZm9yIHRoZSBtYXhpbXVtIGR1cmF0aW9uIHByb3ZpZGVkIGJ5IGFwcGxpY2FibGUgbGF3IG9yCnRyZWF0eSAoaW5jbHVkaW5nIGZ1dHVyZSB0aW1lIGV4dGVuc2lvbnMpLCAoaWlpKSBpbiBhbnkgY3VycmVudCBvciBmdXR1cmUKbWVkaXVtIGFuZCBmb3IgYW55IG51bWJlciBvZiBjb3BpZXMsIGFuZCAoaXYpIGZvciBhbnkgcHVycG9zZSB3aGF0c29ldmVyLAppbmNsdWRpbmcgd2l0aG91dCBsaW1pdGF0aW9uIGNvbW1lcmNpYWwsIGFkdmVydGlzaW5nIG9yIHByb21vdGlvbmFsCnB1cnBvc2VzICh0aGUgIldhaXZlciIpLiBBZmZpcm1lciBtYWtlcyB0aGUgV2FpdmVyIGZvciB0aGUgYmVuZWZpdCBvZiBlYWNoCm1lbWJlciBvZiB0aGUgcHVibGljIGF0IGxhcmdlIGFuZCB0byB0aGUgZGV0cmltZW50IG9mIEFmZmlybWVyJ3MgaGVpcnMgYW5kCnN1Y2Nlc3NvcnMsIGZ1bGx5IGludGVuZGluZyB0aGF0IHN1Y2ggV2FpdmVyIHNoYWxsIG5vdCBiZSBzdWJqZWN0IHRvCnJldm9jYXRpb24sIHJlc2Npc3Npb24sIGNhbmNlbGxhdGlvbiwgdGVybWluYXRpb24sIG9yIGFueSBvdGhlciBsZWdhbCBvcgplcXVpdGFibGUgYWN0aW9uIHRvIGRpc3J1cHQgdGhlIHF1aWV0IGVuam95bWVudCBvZiB0aGUgV29yayBieSB0aGUgcHVibGljCmFzIGNvbnRlbXBsYXRlZCBieSBBZmZpcm1lcidzIGV4cHJlc3MgU3RhdGVtZW50IG9mIFB1cnBvc2UuCgozLiBQdWJsaWMgTGljZW5zZSBGYWxsYmFjay4gU2hvdWxkIGFueSBwYXJ0IG9mIHRoZSBXYWl2ZXIgZm9yIGFueSByZWFzb24KYmUganVkZ2VkIGxlZ2FsbHkgaW52YWxpZCBvciBpbmVmZmVjdGl2ZSB1bmRlciBhcHBsaWNhYmxlIGxhdywgdGhlbiB0aGUKV2FpdmVyIHNoYWxsIGJlIHByZXNlcnZlZCB0byB0aGUgbWF4aW11bSBleHRlbnQgcGVybWl0dGVkIHRha2luZyBpbnRvCmFjY291bnQgQWZmaXJtZXIncyBleHByZXNzIFN0YXRlbWVudCBvZiBQdXJwb3NlLiBJbiBhZGRpdGlvbiwgdG8gdGhlCmV4dGVudCB0aGUgV2FpdmVyIGlzIHNvIGp1ZGdlZCBBZmZpcm1lciBoZXJlYnkgZ3JhbnRzIHRvIGVhY2ggYWZmZWN0ZWQKcGVyc29uIGEgcm95YWx0eS1mcmVlLCBub24gdHJhbnNmZXJhYmxlLCBub24gc3VibGljZW5zYWJsZSwgbm9uIGV4Y2x1c2l2ZSwKaXJyZXZvY2FibGUgYW5kIHVuY29uZGl0aW9uYWwgbGljZW5zZSB0byBleGVyY2lzZSBBZmZpcm1lcidzIENvcHlyaWdodCBhbmQKUmVsYXRlZCBSaWdodHMgaW4gdGhlIFdvcmsgKGkpIGluIGFsbCB0ZXJyaXRvcmllcyB3b3JsZHdpZGUsIChpaSkgZm9yIHRoZQptYXhpbXVtIGR1cmF0aW9uIHByb3ZpZGVkIGJ5IGFwcGxpY2FibGUgbGF3IG9yIHRyZWF0eSAoaW5jbHVkaW5nIGZ1dHVyZQp0aW1lIGV4dGVuc2lvbnMpLCAoaWlpKSBpbiBhbnkgY3VycmVudCBvciBmdXR1cmUgbWVkaXVtIGFuZCBmb3IgYW55IG51bWJlcgpvZiBjb3BpZXMsIGFuZCAoaXYpIGZvciBhbnkgcHVycG9zZSB3aGF0c29ldmVyLCBpbmNsdWRpbmcgd2l0aG91dApsaW1pdGF0aW9uIGNvbW1lcmNpYWwsIGFkdmVydGlzaW5nIG9yIHByb21vdGlvbmFsIHB1cnBvc2VzICh0aGUKIkxpY2Vuc2UiKS4gVGhlIExpY2Vuc2Ugc2hhbGwgYmUgZGVlbWVkIGVmZmVjdGl2ZSBhcyBvZiB0aGUgZGF0ZSBDQzAgd2FzCmFwcGxpZWQgYnkgQWZmaXJtZXIgdG8gdGhlIFdvcmsuIFNob3VsZCBhbnkgcGFydCBvZiB0aGUgTGljZW5zZSBmb3IgYW55CnJlYXNvbiBiZSBqdWRnZWQgbGVnYWxseSBpbnZhbGlkIG9yIGluZWZmZWN0aXZlIHVuZGVyIGFwcGxpY2FibGUgbGF3LCBzdWNoCnBhcnRpYWwgaW52YWxpZGl0eSBvciBpbmVmZmVjdGl2ZW5lc3Mgc2hhbGwgbm90IGludmFsaWRhdGUgdGhlIHJlbWFpbmRlcgpvZiB0aGUgTGljZW5zZSwgYW5kIGluIHN1Y2ggY2FzZSBBZmZpcm1lciBoZXJlYnkgYWZmaXJtcyB0aGF0IGhlIG9yIHNoZQp3aWxsIG5vdCAoaSkgZXhlcmNpc2UgYW55IG9mIGhpcyBvciBoZXIgcmVtYWluaW5nIENvcHlyaWdodCBhbmQgUmVsYXRlZApSaWdodHMgaW4gdGhlIFdvcmsgb3IgKGlpKSBhc3NlcnQgYW55IGFzc29jaWF0ZWQgY2xhaW1zIGFuZCBjYXVzZXMgb2YKYWN0aW9uIHdpdGggcmVzcGVjdCB0byB0aGUgV29yaywgaW4gZWl0aGVyIGNhc2UgY29udHJhcnkgdG8gQWZmaXJtZXIncwpleHByZXNzIFN0YXRlbWVudCBvZiBQdXJwb3NlLgoKNC4gTGltaXRhdGlvbnMgYW5kIERpc2NsYWltZXJzLgoKIGEuIE5vIHRyYWRlbWFyayBvciBwYXRlbnQgcmlnaHRzIGhlbGQgYnkgQWZmaXJtZXIgYXJlIHdhaXZlZCwgYWJhbmRvbmVkLAogICAgc3VycmVuZGVyZWQsIGxpY2Vuc2VkIG9yIG90aGVyd2lzZSBhZmZlY3RlZCBieSB0aGlzIGRvY3VtZW50LgogYi4gQWZmaXJtZXIgb2ZmZXJzIHRoZSBXb3JrIGFzLWlzIGFuZCBtYWtlcyBubyByZXByZXNlbnRhdGlvbnMgb3IKICAgIHdhcnJhbnRpZXMgb2YgYW55IGtpbmQgY29uY2VybmluZyB0aGUgV29yaywgZXhwcmVzcywgaW1wbGllZCwKICAgIHN0YXR1dG9yeSBvciBvdGhlcndpc2UsIGluY2x1ZGluZyB3aXRob3V0IGxpbWl0YXRpb24gd2FycmFudGllcyBvZgogICAgdGl0bGUsIG1lcmNoYW50YWJpbGl0eSwgZml0bmVzcyBmb3IgYSBwYXJ0aWN1bGFyIHB1cnBvc2UsIG5vbgogICAgaW5mcmluZ2VtZW50LCBvciB0aGUgYWJzZW5jZSBvZiBsYXRlbnQgb3Igb3RoZXIgZGVmZWN0cywgYWNjdXJhY3ksIG9yCiAgICB0aGUgcHJlc2VudCBvciBhYnNlbmNlIG9mIGVycm9ycywgd2hldGhlciBvciBub3QgZGlzY292ZXJhYmxlLCBhbGwgdG8KICAgIHRoZSBncmVhdGVzdCBleHRlbnQgcGVybWlzc2libGUgdW5kZXIgYXBwbGljYWJsZSBsYXcuCiBjLiBBZmZpcm1lciBkaXNjbGFpbXMgcmVzcG9uc2liaWxpdHkgZm9yIGNsZWFyaW5nIHJpZ2h0cyBvZiBvdGhlciBwZXJzb25zCiAgICB0aGF0IG1heSBhcHBseSB0byB0aGUgV29yayBvciBhbnkgdXNlIHRoZXJlb2YsIGluY2x1ZGluZyB3aXRob3V0CiAgICBsaW1pdGF0aW9uIGFueSBwZXJzb24ncyBDb3B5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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==
