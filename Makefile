# urlinux -- deployment entry point.
#
# This Makefile is the single starting point for standing up a dev
# deployment of the urlinux autobuilder stack. It subsumes the logic
# that used to live in data/setup.sh and bootstrap-assets/scripts/
# build-all.sh, plus the systemd-unit install/enable/restart dance.
#
# Quick start (full bring-up from a clean clone):
#
#     make all          # seed -> init -> install-units
#
# Or step by step:
#
#     make seed         # convert upstream Fedora RPMs -> bootstrap-assets/out
#     make init         # initialize data/ (keys, catalog, config, stage0 import)
#     make install-units; make enable   # systemd user units
#
# Everything is idempotent: keys are generated once and reused; the
# catalog, trust roots, and recipe cache are regenerated/re-primed
# from the current keys and current shape; dispatch.toml, probes.toml,
# and the designer token are written only when absent (operator-owned
# thereafter).
#
# Layout and intent for the data tree: data/README.md.
# Bootstrap-asset lifecycle: docs/design/build-assets.md.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.SILENT:

# --- paths -----------------------------------------------------------

REPO        := $(CURDIR)

# The deployed-root contract shared with the systemd units and every
# CLI binary (deploy-env crate): ~/.config/urlinux/deploy.env carries
# URLINUX_DATA_ROOT. install-units writes it from DATA_ROOT; the
# Makefile reads it back here so every helper target operates on the
# deployed tree by default. Precedence mirrors the CLIs:
#   make DATA_ROOT=... > URLINUX_DATA_ROOT (environment) >
#   deploy.env > in-repo data/.
DEPLOY_ENV  := $(HOME)/.config/urlinux/deploy.env
DEPLOY_ENV_ROOT := $(shell sed -n 's/^URLINUX_DATA_ROOT=//p' '$(DEPLOY_ENV)' 2>/dev/null | tail -n1 | sed 's/^"\(.*\)"$$/\1/')

ifeq ($(origin DATA_ROOT),command line)
DATA_ROOT_SOURCE := command line
else ifneq ($(URLINUX_DATA_ROOT),)
DATA_ROOT := $(URLINUX_DATA_ROOT)
DATA_ROOT_SOURCE := URLINUX_DATA_ROOT (environment)
else ifneq ($(DEPLOY_ENV_ROOT),)
DATA_ROOT := $(DEPLOY_ENV_ROOT)
DATA_ROOT_SOURCE := $(DEPLOY_ENV)
else
DATA_ROOT := $(REPO)/data
DATA_ROOT_SOURCE := in-repo default
endif
# A `make init DATA_ROOT=...` override propagates into every derived
# path below AND into the configs init generates (catalog git_url,
# dispatch socket/state, designer config.toml). Absolutize so a
# relative override can't embed cwd-dependent paths.
override DATA_ROOT := $(abspath $(DATA_ROOT))
CATALOG     := $(DATA_ROOT)/catalog
# catalog crate validation requires tuf_root_path to live under trust/.
TRUST       := $(CATALOG)/trust
RECIPES     := $(DATA_ROOT)/recipes/dev
IMAGES      := $(DATA_ROOT)/images
STAGE_REPO  := $(DATA_ROOT)/repo/stage-dev
STATE       := $(DATA_ROOT)/state
BOOTSTRAP   := $(DATA_ROOT)/bootstrap
KEYS        := $(DATA_ROOT)/keys
CONFIG      := $(DATA_ROOT)/config
CACHE_ROOT  := $(STATE)/cache
STAGE0_REPO := $(DATA_ROOT)/repo/stage0
DESIGNER    := $(DATA_ROOT)/designer
GPG_CACHE          := $(DATA_ROOT)/upstream-keys-cache
GPG_BOOTSTRAP_LIST := $(DATA_ROOT)/upstream-keys-bootstrap.list

BA          := $(REPO)/bootstrap-assets
BA_SCRIPTS  := $(BA)/scripts
BA_RECIPES  := $(BA)/recipes
BA_OUT      := $(BA)/out
BA_LOGS     := $(BA)/.build-logs
BA_HASHES   := $(BA)/hashes.toml
BA_KEYS     := $(BA)/keys

DISPATCH_BIN := $(REPO)/target/debug/dispatch
IMPORT_BIN   := $(REPO)/target/debug/examples/import_to_stage_repo

UNIT_SRC    := $(REPO)/systemd
UNIT_DST    := $(HOME)/.config/systemd/user
UNITS       := dispatcher.service designer-run.service dispatch-web.service designer-api.service license-api.service upstream-resolver-api.service
UNIT_NAMES  := dispatcher designer-run dispatch-web designer-api license-api upstream-resolver-api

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
# (sign-manifest.sh's URLINUX_DUMP_CANONICAL escape hatch).
export URLINUX_DUMP_CANONICAL := $(REPO)/target/debug/examples/dump_canonical

.PHONY: help all seed warmup stage0-key designer-init prime-recipes \
        seed-recipes seed-suggest init import-stage0 mcp install-units enable restart shutdown build \
        web-auth-token designer-token gpg-cache-bootstrap license-corpus export clean-work clean

# --- help (default) --------------------------------------------------

help:
	@echo "urlinux -- deployment Makefile."
	@echo
	@echo "data root: $(DATA_ROOT)  (from: $(DATA_ROOT_SOURCE))"
	@echo
	@echo "First-time bring-up, in this order (ordering matters):"
	@echo "  1. make -jN seed      build stage0 pkgs from Fedora RPMs -> bootstrap-assets/out"
	@echo "                        (heavy, network; parallel + incremental; must precede init"
	@echo "                         so init can import stage0)"
	@echo "  2. make init          initialize data/ (keys, catalog, config, token, designer,"
	@echo "                         and import the stage0 pkgs that step 1 produced)"
	@echo "  3. make seed-recipes  install the stage1 floor recipes (filesystem/os-release/"
	@echo "                         sysusers) and load the 'stage1' designer closure"
	@echo "  4. make install-units install the systemd user units"
	@echo "  5. make enable        enable + start all user units (dispatcher, designer-run,"
	@echo "                        dispatch-web, designer-api, license-api, upstream-resolver-api)"
	@echo "                        (designer-run then builds the closure from step 3)"
	@echo
	@echo "  make all              shortcut for steps 1 + 2 + 4 (seed, init, install-units)."
	@echo "                        Run 'make seed-recipes' and 'make enable' after it."
	@echo
	@echo "Day-to-day:"
	@echo "  make restart          restart all user units"
	@echo "  make shutdown         stop all user units"
	@echo "  make seed-suggest     queue the rest of stage1 (toolchain + core userland) as NAME-ONLY"
	@echo "                        seeds in the 'stage1' closure; the upstream-resolver fills in"
	@echo "                        URL/version/sig per name. Idempotent (skips already-present names)."
	@echo "  make prime-recipes    (re)register data/recipes/dev into the cache + registry.toml"
	@echo "  make import-stage0    (re)import bootstrap-assets/out into data/repo/stage0"
	@echo "  make mcp              write .mcp.json + mint data/keys/designer.token"
	@echo "  make gpg-cache-bootstrap  prime data/upstream-keys-cache/ from upstream-keys-bootstrap.list"
	@echo "                        (per-dev fetch cache for the upstream-resolver; not a trust store)"
	@echo "  make export           tar the curated knowledge (recipes/registries, catalog.toml,"
	@echo "                        rule bundles, license corpus -- never key material) into"
	@echo "                        ./export-<date>.tar for moving between machines/clones"
	@echo "  make clean-work       GC stale builder work dirs (DRY_RUN=1 to preview)"
	@echo "  make clean            cargo clean + drop .build-logs"
	@echo
	@echo "Run automatically as prerequisites (rarely invoked directly):"
	@echo "  build  stage0-key  designer-init  warmup"

# --- full bring-up ---------------------------------------------------
#
# Ordered explicitly via recursive make so -j cannot reorder the
# phases: seed must populate bootstrap-assets/out before init imports
# it into the stage0 repo.

all:
	$(MAKE) seed
	$(MAKE) init
	$(MAKE) install-units

# --- build the binaries init + the units depend on ------------------
#
# The units run via `cargo run`, but init needs the dispatch binary
# (token-mint, check-config) and the pkg-format importer example up
# front. Built on demand; not a full-workspace build.

build:
	cargo build -p dispatcher --bin dispatch
	cargo build -p pkg-format --example import_to_stage_repo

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
#     URLINUX_DUMP_CANONICAL, exported above, then lets every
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
	cargo build --quiet --manifest-path "$(REPO)/Cargo.toml" -p pkg-format --example dump_canonical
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
	        un=$$(awk_get urlinux_name "$$recipe_path")
	        uv=$$(awk_get urlinux_version "$$recipe_path")
	        ur=$$(awk_get urlinux_release "$$recipe_path")
	        ua=$$(awk_get urlinux_arch "$$recipe_path")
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
# run` opens data/designer/{designer.pid,config.toml} before anything
# creates them. `designer init` is the supported bootstrap: it runs
# init_data_dir (the dir + subdirs), creates the journal, and writes
# config.toml from a template whose defaults are RELATIVE paths
# (dispatcher_socket=data/state/api.sock, token=data/keys/designer.token,
# canonical_recipes_root=data/recipes/dev) resolved against the
# invoking cwd -- correct only for the default DATA_ROOT under the
# unit's WorkingDirectory. The sed below rewrites exactly those
# pristine template defaults to this tree's absolute paths, so a
# DATA_ROOT override gets a working config. Idempotent twice over:
# `designer init` writes config.toml only if absent, and the sed
# anchors match only untouched template lines -- a hand-edited
# config survives re-runs byte-for-byte.

designer-init:
	cargo build --quiet -p designer --bin designer
	"$(REPO)/target/debug/designer" init "$(DESIGNER)"
	cfg="$(DESIGNER)/config.toml"
	sed \
	    -e 's|^dispatcher_socket = "data/state/api.sock"$$|dispatcher_socket = "$(STATE)/api.sock"|' \
	    -e 's|^canonical_recipes_root = "data/recipes/dev"$$|canonical_recipes_root = "$(RECIPES)"|' \
	    -e 's|^path = "data/keys/designer.token"$$|path = "$(KEYS)/designer.token"|' \
	    -e 's|^# scratch_stage_repo_root = "data/repo/stage-dev"$$|# scratch_stage_repo_root = "$(STAGE_REPO)"|' \
	    "$$cfg" > "$$cfg.tmp"
	mv "$$cfg.tmp" "$$cfg"

# --- license-corpus: seed the full SPDX reference texts -------------
#
# Downloads the official SPDX license-list-data plain texts into
# $(DATA_ROOT)/license/reference/ (uncommitted assets, ~700 files).
# license-api loads them at startup: every text joins the tier-2
# scanning store (so a verbatim bzip2-1.0.6 / GFDL / FSFAP body
# matches at scan time instead of landing in review) and the
# compare-and-book reference picker (so no eyeball dance against
# spdx.org). Idempotent; re-run to refresh. Restart license-api
# afterwards to pick the texts up.

LICENSE_LIST_TARBALL := https://github.com/spdx/license-list-data/archive/refs/heads/main.tar.gz

license-corpus:
	mkdir -p "$(DATA_ROOT)/license/reference"
	tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	echo "fetching SPDX license-list-data..."; \
	curl -fsSL "$(LICENSE_LIST_TARBALL)" -o "$$tmp/spdx.tar.gz"; \
	tar -C "$$tmp" -xzf "$$tmp/spdx.tar.gz" --wildcards '*/text/*.txt'; \
	count=$$(find "$$tmp" -path '*/text/*.txt' | wc -l); \
	if [ "$$count" -eq 0 ]; then echo "license-corpus: no texts extracted" >&2; exit 1; fi; \
	find "$$tmp" -path '*/text/*.txt' -exec cp -t "$(DATA_ROOT)/license/reference/" {} +; \
	echo "license-corpus: $$count reference texts in $(DATA_ROOT)/license/reference/"; \
	echo "restart license-api to load them: systemctl --user restart license-api.service"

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
	atomic_write "[registry]
	name = \"urlinux-dev\"
	description = \"Dev recipe registry\"
	seed = \"bootstrap-assets@dev-stub\"
	stage_max = \"stage2\"
	required_in_closure = \"filesystem\"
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
	mkdir -p "$(DATA_ROOT)/closures"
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
	' "$(DATA_ROOT)/closures/stage1.toml"
	out="$$("$(REPO)/target/debug/designer" load-closure "$(DESIGNER)" "$(DATA_ROOT)/closures/stage1.toml" 2>&1)" || true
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
	designer="$(REPO)/target/debug/designer"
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

# --- init: data/ tree (was data/setup.sh) ---------------------------

init: build designer-init
	mkdir -p \
	    "$(CATALOG)" "$(TRUST)" "$(RECIPES)/recipes" "$(IMAGES)" \
	    "$(STAGE_REPO)" "$(STATE)/logs" "$(BOOTSTRAP)" "$(KEYS)" "$(CONFIG)" \
	    "$(CACHE_ROOT)" "$(DATA_ROOT)/license"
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
	generate_key "$(KEYS)/stage-dev.pem"
	generate_key "$(KEYS)/auth-dev.pem"
	owner_pub_hex="$$(pubkey_hex "$(KEYS)/owner-dev.pem")"
	stage_pub_hex="$$(pubkey_hex "$(KEYS)/stage-dev.pem")"
	stage_seed_hex="$$(seed_hex "$(KEYS)/stage-dev.pem")"
	auth_pub_hex="$$(pubkey_hex "$(KEYS)/auth-dev.pem")"
	auth_seed_hex="$$(seed_hex "$(KEYS)/auth-dev.pem")"
	atomic_write "$$owner_pub_hex"$$'\n' "$(KEYS)/owner-dev.pub.hex"
	atomic_write "$$stage_pub_hex"$$'\n' "$(KEYS)/stage-dev.pub.hex"
	atomic_write "$$auth_pub_hex"$$'\n'  "$(KEYS)/auth-dev.pub.hex"
	atomic_write "$$stage_seed_hex"$$'\n' "$(KEYS)/stage-dev.seed.hex"
	atomic_write "$$auth_seed_hex"$$'\n'  "$(KEYS)/auth-dev.seed.hex"
	chmod 600 "$(KEYS)/stage-dev.seed.hex" "$(KEYS)/auth-dev.seed.hex"
	#
	# 2. stage-dev TUF trust root (parse-only valid) ------------------
	atomic_write '{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}' "$(TRUST)/stage-dev.root.json"
	trust_sha="$$(sha256sum "$(TRUST)/stage-dev.root.json" | cut -d' ' -f1)"
	#
	# 3. catalog.toml -------------------------------------------------
	generated_at="$$(date -u +%Y-%m-%dT%H:%M:%SZ)"
	atomic_write "[catalog]
	name = \"urlinux-dev\"
	schema = 1
	revision = 1
	generated_at = \"$$generated_at\"
	arches = [\"x86_64\"]

	[catalog.signing]
	owner_key_fingerprint = \"ed25519:$$owner_pub_hex\"

	[[stage_repo]]
	name = \"stage-dev\"
	tuf_root_path = \"trust/stage-dev.root.json\"
	tuf_root_sha256 = \"$$trust_sha\"

	[[recipe_registry]]
	name = \"dev\"
	git_url = \"file://$(RECIPES)\"
	ref = \"refs/heads/main\"
	shape = \"local\"
	publishes_to = \"stage-dev\"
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
	# 5b. stage0 import (delegated; see import-stage0) ----------------
	have_stage0=0
	if [ -d "$(BA_OUT)" ] && ls "$(BA_OUT)"/*.manifest >/dev/null 2>&1; then
	    mkdir -p "$(STAGE0_REPO)"
	    out="$$($(IMPORT_BIN) "$(BA_OUT)" "$(STAGE0_REPO)" --hardlink 2>&1)"
	    n_manifests="$$(printf '%s\n' "$$out" | awk '/^manifests found:/ {print $$3}')"
	    n_errors="$$(printf '%s\n' "$$out" | awk '/^errors:/ {print $$2}')"
	    if [ "$$n_errors" = "0" ]; then
	        echo "  stage0:  imported $$n_manifests pkg-meta + payload pairs"
	        have_stage0=1
	    else
	        echo "  stage0:  import had $$n_errors errors -- skipping registration"
	        printf '%s\n' "$$out" | tail -5 | sed 's/^/    /'
	    fi
	else
	    echo "  stage0:  skip (bootstrap-assets/out/ empty -- run 'make seed' first)"
	fi
	# Idempotence: an already-imported stage0 repo keeps its
	# [[stage_repos]] block even when bootstrap-assets/out is gone or
	# the re-import failed -- regenerating dispatch.toml must never
	# disconnect a populated repo the dispatcher is serving from.
	if [ "$$have_stage0" = "0" ] && [ -n "$$(ls -A "$(STAGE0_REPO)/pkgs" 2>/dev/null)" ]; then
	    have_stage0=1
	    echo "  stage0:  existing repo at $(STAGE0_REPO) kept registered"
	fi
	if [ "$$have_stage0" = "1" ]; then
	    atomic_write '{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}' "$(TRUST)/stage0.root.json"
	fi
	#
	# 6. dispatch.toml ------------------------------------------------
	# Written only when absent: the operator owns the live file (hand
	# edits like max_parallel_builds or extra registries must survive
	# re-runs), same install-once contract as probes.toml. To
	# regenerate from the template: rm the file and re-run init. Step 7
	# still validates whichever config is in place. A kept config that
	# lacks a stage0 block while the repo exists on disk gets a
	# warning (regeneration used to add the block automatically).
	if [ -f "$(CONFIG)/dispatch.toml" ]; then
	    echo "  dispatch: $(CONFIG)/dispatch.toml exists -- left untouched"
	    echo "            (operator-owned after first init; rm + re-run init to regenerate)"
	    if [ "$$have_stage0" = "1" ] && ! grep -q '^name = "stage0"$$' "$(CONFIG)/dispatch.toml"; then
	        echo "  warning: stage0 repo at $(STAGE0_REPO) is not registered in the kept"
	        echo "           dispatch.toml -- add a [[stage_repos]] stage0 block, or rm the"
	        echo "           file and re-run init"
	    fi
	else
	    dispatch_body="# Dev dispatcher config. Written by 'make init' when absent;
	# operator-owned thereafter (init never overwrites it; rm + re-run
	# init to regenerate from the template). max_parallel_builds is
	# deliberately not pinned: the dispatcher defaults to
	# available_parallelism/2, which scales per machine.
	socket_path = \"$(STATE)/api.sock\"
	state_dir   = \"$(STATE)\"
	worker_mode = \"subprocess\"
	worker_run_pipeline = true
	license_reference_dir = \"$(DATA_ROOT)/license/reference\"
	auth_verify_key_hex = \"$$auth_pub_hex\"

	[[registries]]
	name = \"dev\"
	git_url = \"file://$(RECIPES)\"
	local_path = \"$(RECIPES)\"
	default_stage_repo = \"stage-dev\"
	default_mode = \"release\"

	[[stage_repos]]
	name = \"stage-dev\"
	root = \"$(STAGE_REPO)\"
	trust_root_path = \"$(TRUST)/stage-dev.root.json\"
	signing_key_seed_hex = \"$$stage_seed_hex\"
	"
	    if [ "$$have_stage0" = "1" ]; then
	        dispatch_body="$$dispatch_body
	[[stage_repos]]
	name = \"stage0\"
	root = \"$(STAGE0_REPO)\"
	trust_root_path = \"$(TRUST)/stage0.root.json\"
	"
	    fi
	    atomic_write "$$dispatch_body" "$(CONFIG)/dispatch.toml"
	    chmod 600 "$(CONFIG)/dispatch.toml"
	    echo "  dispatch: wrote $(CONFIG)/dispatch.toml"
	fi
	#
	# 6b. probes.toml: per-distro build-flag policy (install-once) -----
	# The distro owns this file after first install; setup never
	# clobbers it (same contract as dispatch.toml above). The
	# default is autobuilder-core's compiled-in reference policy, so a
	# fresh install matches builtin behaviour byte-for-byte. The
	# dispatcher loads it (sibling of dispatch.toml) at startup; absent
	# means builtin. See docs/design/probe-config.md.
	install_default "$(REPO)/autobuilder-core/src/default_probes.toml" "$(CONFIG)/probes.toml"
	#
	# 7. validate the daemon accepts the config -----------------------
	if "$(DISPATCH_BIN)" check-config "$(CONFIG)/dispatch.toml" >/dev/null 2>&1; then
	    config_check="ok"
	else
	    config_check="FAILED -- rerun: $(DISPATCH_BIN) check-config $(CONFIG)/dispatch.toml"
	fi
	#
	# 8. .mcp.json + designer token (see mcp) -------------------------
	$(MAKE) --no-print-directory mcp
	#
	cat <<-EOF

	data tree initialized at: $(DATA_ROOT)
	  owner fingerprint:      ed25519:$$owner_pub_hex
	  stage signing pubkey:   ed25519:$$stage_pub_hex
	  auth verify pubkey:     ed25519:$$auth_pub_hex
	  stage-dev trust root:   sha256:$$trust_sha
	  dispatch check-config:  $$config_check
	EOF

# --- import-stage0: re-import bootstrap-assets/out (subset of init) --

import-stage0: build
	if [ ! -d "$(BA_OUT)" ] || ! ls "$(BA_OUT)"/*.manifest >/dev/null 2>&1; then
	    echo "bootstrap-assets/out/ empty -- run 'make seed' first" >&2; exit 1
	fi
	mkdir -p "$(STAGE0_REPO)"
	$(IMPORT_BIN) "$(BA_OUT)" "$(STAGE0_REPO)" --hardlink

# --- mcp: .mcp.json + designer dispatcher token ---------------------
#
# .mcp.json wires Claude to the local MCP server binaries:
# designer-mcp, license-mcp, upstream-resolver-mcp. When DATA_ROOT is
# the deployed root (deploy.env agrees), the entries carry no data-dir
# argument -- the binaries resolve it from deploy.env themselves, so
# the file is identical across machines. A custom DATA_ROOT that
# deploy.env does not name gets explicit per-server paths instead.
# designer.token is the operator-role PASETO token designer presents
# to the dispatcher; minted only when absent (a fresh mint against
# the same auth seed verifies identically).

mcp: build
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	if [ -n "$(DEPLOY_ENV_ROOT)" ] && [ "$(DATA_ROOT)" = "$(abspath $(DEPLOY_ENV_ROOT))" ]; then
	    d_args='["serve"]'
	    l_args='["serve"]'
	    u_args='["serve"]'
	else
	    d_args='["serve", "$(DESIGNER)"]'
	    l_args='["serve", "$(DATA_ROOT)/license"]'
	    u_args='["serve", "$(DATA_ROOT)"]'
	fi
	atomic_write '{
	  "mcpServers": {
	    "designer-mcp": {
	      "command": "$(REPO)/target/debug/designer-mcp",
	      "args": '"$$d_args"'
	    },
	    "license-mcp": {
	      "command": "$(REPO)/target/debug/license-mcp",
	      "args": '"$$l_args"'
	    },
	    "upstream-resolver-mcp": {
	      "command": "$(REPO)/target/debug/upstream-resolver-mcp",
	      "args": '"$$u_args"'
	    }
	  }
	}
	' "$(REPO)/.mcp.json"
	echo "  wrote $(REPO)/.mcp.json (3 servers, args: $$d_args)"
	if [ ! -f "$(KEYS)/designer.token" ]; then
	    if [ -f "$(KEYS)/auth-dev.seed.hex" ]; then
	        seed="$$(cat "$(KEYS)/auth-dev.seed.hex")"
	        tok="$$("$(DISPATCH_BIN)" token-mint --auth-key-hex "$$seed" \
	            --role operator --sub designer --exp-secs $(TOKEN_EXP_SECS))"
	        atomic_write "$$tok"$$'\n' "$(KEYS)/designer.token"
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

web-auth-token: build
	@seed=""
	for s in "$(KEYS)/auth.seed.hex" "$(KEYS)/auth-dev.seed.hex"; do
	    [ -f "$$s" ] && { seed="$$s"; break; }
	done
	if [ -z "$$seed" ]; then
	    echo "web-auth-token: no auth seed ($(KEYS)/auth.seed.hex or auth-dev.seed.hex) -- run 'make init' first" >&2
	    exit 1
	fi
	sub="$(WEB_AUTH_SUB)"; [ -n "$$sub" ] || sub="$${USER:-dev}"
	tok="$$("$(DISPATCH_BIN)" token-mint --auth-key-hex "$$(cat "$$seed")" \
	    --role $(WEB_AUTH_ROLE) --sub "$$sub" --exp-secs $(WEB_AUTH_EXP))"
	echo "  minted role=$(WEB_AUTH_ROLE) sub=$$sub exp=$(WEB_AUTH_EXP)s seed=$$(basename "$$seed")" >&2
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

designer-token: build
	@seed=""
	for s in "$(KEYS)/auth.seed.hex" "$(KEYS)/auth-dev.seed.hex"; do
	    [ -f "$$s" ] && { seed="$$s"; break; }
	done
	if [ -z "$$seed" ]; then
	    echo "designer-token: no auth seed ($(KEYS)/auth.seed.hex or auth-dev.seed.hex) -- run 'make init' first" >&2
	    exit 1
	fi
	tok="$$("$(DISPATCH_BIN)" token-mint --auth-key-hex "$$(cat "$$seed")" \
	    --role operator --sub designer --exp-secs $(TOKEN_EXP_SECS))"
	printf '%s\n' "$$tok" > "$(KEYS)/designer.token.tmp"
	mv "$(KEYS)/designer.token.tmp" "$(KEYS)/designer.token"
	echo "  wrote $(KEYS)/designer.token (role=operator sub=designer exp=$(TOKEN_EXP_SECS)s seed=$$(basename "$$seed"))"
	echo "  restart the runner to pick it up: systemctl --user restart designer-run.service"

# --- systemd user units ---------------------------------------------
#
# Every unit defaults URLINUX_DATA_ROOT to the in-repo data/ and reads
# $(DEPLOY_ENV) as an override (EnvironmentFile beats Environment=).
# install-units (re)writes that file from DATA_ROOT, so
# `make init install-units enable DATA_ROOT=/srv/foo` deploys against
# a custom tree end to end -- units, configs, and helper targets all
# agree on one root. ($(DEPLOY_ENV) is defined at the top of this
# file, where DATA_ROOT reads it back as its default.)

install-units:
	mkdir -p "$(UNIT_DST)" "$(dir $(DEPLOY_ENV))"
	printf 'URLINUX_DATA_ROOT=%s\n' "$(DATA_ROOT)" > "$(DEPLOY_ENV).tmp"
	mv "$(DEPLOY_ENV).tmp" "$(DEPLOY_ENV)"
	echo "  wrote $(DEPLOY_ENV) (URLINUX_DATA_ROOT=$(DATA_ROOT))"
	for u in $(UNITS); do
	    install -m 0644 "$(UNIT_SRC)/$$u" "$(UNIT_DST)/$$u"
	    echo "  installed $(UNIT_DST)/$$u"
	done
	systemctl --user daemon-reload

enable: install-units
	systemctl --user enable --now $(UNIT_NAMES)

restart:
	systemctl --user restart $(UNIT_NAMES)

shutdown:
	systemctl --user stop $(UNIT_NAMES)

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
# (config/probes.toml), the exchange bundles (data/knowledge/ --
# rules.toml plus license-scans.toml, both refreshed from the live
# designer journal when one exists; the scan bundle carries the
# auto/resolved verdicts so an importing node skips re-scan and
# re-review for unchanged sources), the license corpus journal, and
# the SPDX reference texts (data/license/reference/ -- byte-identical
# texts on the importing node keep the carried scan verdicts valid;
# also saves the `make license-corpus` network fetch).
# Deliberately excluded: urlinux key material
# and everything embedding it (data/keys/, config/dispatch.toml,
# catalog.toml.sig, trust/*.root.json, the upstream-keys-cache +
# bootstrap list) and machine state (designer journal, repo/, state/,
# bootstrap/, images/). Paths inside the tar are data-root-relative,
# so import is `tar x -C <data-root>`.
# Output: $(EXPORT_TAR); override with EXPORT_TAR=/path/foo.tar.

EXPORT_TAR ?= $(CURDIR)/export-$(shell date +%Y-%m%d).tar

export:
	staging="$$(mktemp -d)"
	trap 'rm -rf "$$staging"' EXIT
	captured=()
	if [ -d "$(DATA_ROOT)/recipes" ]; then
	    mkdir -p "$$staging/recipes"
	    cp -a "$(DATA_ROOT)/recipes/." "$$staging/recipes/"
	    n_recipes="$$(find "$$staging/recipes" -name recipe.toml | wc -l)"
	    captured+=("recipes: $$n_recipes recipe(s)")
	fi
	if [ -f "$(CATALOG)/catalog.toml" ]; then
	    mkdir -p "$$staging/catalog"
	    cp "$(CATALOG)/catalog.toml" "$$staging/catalog/"
	    captured+=("catalog: catalog.toml")
	fi
	if [ -d "$(DATA_ROOT)/closures" ] && [ -n "$$(ls -A "$(DATA_ROOT)/closures" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/closures"
	    cp -a "$(DATA_ROOT)/closures/." "$$staging/closures/"
	    n_closures="$$(find "$$staging/closures" -name '*.toml' | wc -l)"
	    captured+=("closures: $$n_closures spec(s)")
	fi
	if [ -f "$(CONFIG)/probes.toml" ]; then
	    mkdir -p "$$staging/config"
	    cp "$(CONFIG)/probes.toml" "$$staging/config/"
	    captured+=("config: probes.toml (probe policy; dispatch.toml excluded -- embeds keys)")
	fi
	if [ -f "$(DESIGNER)/journal.sqlite" ]; then
	    cargo build --quiet -p designer --bin designer
	    if "$(REPO)/target/debug/designer" rule-export "$(DESIGNER)" >/dev/null 2>&1; then
	        echo "  refreshed $(DATA_ROOT)/knowledge/rules.toml from the designer journal"
	    else
	        echo "  rule-export skipped (journal has no exportable rules)"
	    fi
	    if "$(REPO)/target/debug/designer" license-export "$(DESIGNER)" >/dev/null 2>&1; then
	        echo "  refreshed $(DATA_ROOT)/knowledge/license-scans.toml from the designer journal"
	    else
	        echo "  license-export skipped (journal has no exportable license scans)"
	    fi
	fi
	if [ -d "$(DATA_ROOT)/knowledge" ] && [ -n "$$(ls -A "$(DATA_ROOT)/knowledge" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/knowledge"
	    cp -a "$(DATA_ROOT)/knowledge/." "$$staging/knowledge/"
	    n_bundles="$$(find "$$staging/knowledge" -name '*.toml' | wc -l)"
	    captured+=("knowledge: $$n_bundles bundle(s)")
	fi
	if [ -f "$(DATA_ROOT)/license/journal.sqlite" ]; then
	    mkdir -p "$$staging/license"
	    # .backup snapshots a consistent copy even with a live server
	    # mid-WAL; plain cp would tear.
	    sqlite3 "$(DATA_ROOT)/license/journal.sqlite" ".backup '$$staging/license/journal.sqlite'"
	    n_patterns="$$(sqlite3 "$$staging/license/journal.sqlite" 'SELECT COUNT(*) FROM patterns;' 2>/dev/null || echo '?')"
	    captured+=("license: corpus journal ($$n_patterns pattern(s))")
	fi
	if [ -d "$(DATA_ROOT)/license/reference" ] && [ -n "$$(ls -A "$(DATA_ROOT)/license/reference" 2>/dev/null)" ]; then
	    mkdir -p "$$staging/license/reference"
	    cp -a "$(DATA_ROOT)/license/reference/." "$$staging/license/reference/"
	    n_texts="$$(find "$$staging/license/reference" -name '*.txt' | wc -l)"
	    captured+=("license: $$n_texts reference text(s)")
	fi
	if [ "$${#captured[@]}" -eq 0 ]; then
	    echo "error: nothing to export under $(DATA_ROOT) (no recipes/, catalog.toml," >&2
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
	"$(DISPATCH_BIN)" gc --config "$(CONFIG)/dispatch.toml" $(GC_FLAGS)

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
SEED_RECIPE_BLOB := ZmlsZXN5c3RlbS9yZWNpcGUudG9tbAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAADAwMDA2NDQAMDAwMDAwMAAwMDAwMDAwADAwMDAwMDAyNTA1ADE1MjA2NDI0MjAwADAxMjMzMQAgMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAB1c3RhcgAwMAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAjIFJvb3QgZmlsZXN5c3RlbSBza2VsZXRvbiBmb3IgdXJsaW51eC4KIwojIFRoaXMgcmVjaXBlIGlzIHRoZSByb290IG9mIGV2ZXJ5IEJ1aWxkUmVxdWlyZXMgY2hhaW46IGl0IHNoaXBzIHRoZQojIEZIUyBkaXJzICh3aXRoIHRoZWlyIG1vZGVzKSwgdGhlIHVzcm1lcmdlIHN5bWxpbmtzLCBhbmQgLS0gYnkKIyB2aXJ0dWUgb2Ygd2hpY2ggZGlycyBpdCBzaGlwcyAtLSB0aGUgbGliZGlyIGNvbnZlbnRpb24gKGBsaWI2NGApLgojIFNlZSBgZGF0YS9yZWNpcGVzL0RFU0lHTi5tZGAgZm9yIHRoZSBhcmNoaXRlY3R1cmUgYW5kIHRoZSBwbGFubmVkCiMgc3BsaXQgd2l0aCBgc3lzdXNlcnNgIC8gYG9zLXJlbGVhc2VgIC8gYHNrZWxgLgojCiMgYGJ1aWxkX2RlcHMgPSBbXWAgaXMgdGhlIHNlZWQgbWFya2VyLiBUaGUgYm9vdHN0cmFwIHNlZWQgc3lzcm9vdAojIHByb3ZpZGVzIGBtYWtlYCArIGBpbnN0YWxsYCArIGBsbmAgKyBgbWtkaXJgIChjb3JldXRpbHMpLiBFdmVyeXRoaW5nCiMgZWxzZSBpbiB0aGUgcmVjaXBlIHRyZWUgd2lsbCBldmVudHVhbGx5IGBuZWVkZWQgPSBbImZpbGVzeXN0ZW0iLCAuLi5dYAojIHRvIGJyaW5nIHRoaXMgc2tlbGV0b24gaW50byBpdHMgYnVpbGQgc2FuZGJveDsgZmlsZXN5c3RlbSBpdHNlbGYKIyBjYW4ndCBkZXBlbmQgb24gZmlsZXN5c3RlbSwgaGVuY2UgdGhlIHNlZWQuCgpbcmVjaXBlXQpuYW1lICAgICAgICA9ICJmaWxlc3lzdGVtIgp2ZXJzaW9uICAgICA9ICIwLjEuMCIKcmVsZWFzZSAgICAgPSAxCmRlc2NyaXB0aW9uID0gIkZIUyBza2VsZXRvbiBkaXJzIGFuZCB1c3JtZXJnZSBzeW1saW5rcyBmb3IgdXJsaW51eCIKbGljZW5zZV9oaW50ID0gIkFwYWNoZS0yLjAiCgpbW3NvdXJjZV1dCnBhdGggPSAic291cmNlIgoKW2J1aWxkX2RlcHNdCm5lZWRlZCA9IFtdCgojIGZpbGVzeXN0ZW0gc2hpcHMgT05MWSBkaXJzICsgdXNybWVyZ2Ugc3ltbGlua3MgLS0gdGhlcmUncyBubwojIG1lYW5pbmdmdWwgImRldmVsIiBvciAiZG9jIiBzcGxpdC4gVGhlIGRlZmF1bHQgY2xhc3NpZmllciB3b3VsZAojIHJvdXRlIGAvdXNyL2luY2x1ZGVgIHRvIGEgZGV2ZWwgc3VicGFja2FnZSBhbmQgYC91c3Ivc2hhcmUvZG9jYAojIHRvIGEgZG9jIHN1YnBhY2thZ2UsIGJvdGggb2Ygd2hpY2ggd291bGQgYmUgZW1wdHkgd3JhcHBlcnMKIyBhcm91bmQgYSBzaW5nbGUgb3duZWQgZGlyZWN0b3J5LiBPdmVycmlkZTogcm91dGUgZXZlcnl0aGluZyB0bwojIGBtYWluYCBzbyBmaWxlc3lzdGVtIHNoaXBzIGFzIG9uZSBmbGF0IHBhY2thZ2UuCltjbGFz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L2V0YwoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvaG9tZQoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvbWVkaWEKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL21udAoJaW5zdGFsbCAtZCAtbSAwNTU1ICQoREVTVERJUikvcHJvYwoJaW5zdGFsbCAtZCAtbSAwNzAwICQoREVTVERJUikvcm9vdAoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvcnVuCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS9ydW4vbG9jawoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvc3J2CglpbnN0YWxsIC1kIC1tIDA1NTUgJChERVNURElSKS9zeXMKCWluc3RhbGwgLWQgLW0gMTc3NyAkKERFU1RESVIpL3RtcAoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS92YXIKCgkjIC91c3Igc3Vic3RydWN0dXJlLiBFdmVyeXRoaW5nIHNoaXBzIHVuZGVyIC91c3I7IC9iaW4sIC9zYmluLAoJIyAvbGliLCAvbGliNjQgYXJlIHN5bWxpbmtzIHBvaW50aW5nIGludG8gaGVyZSAoc2VlIGJlbG93KS4KCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9iaW4KCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zYmluCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvaW5jbHVkZQoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xpYgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xpYjY0CglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbGliZXhlYwoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xvY2FsCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbG9jYWwvYmluCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbG9jYWwvbGliCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbG9jYWwvc2hhcmUKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zaGFyZQoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL3NoYXJlL2RvYwoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL3NoYXJlL21hbgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL3NoYXJlL2luZm8KCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zcmMKCgkjIC92YXIgc3Vic3RydWN0dXJlLgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdmFyL2NhY2hlCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS92YXIvZW1wdHkKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9saWIKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9sb2cKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9zcG9vbAoJaW5zdGFsbCAtZCAtbSAxNzc3ICQoREVTVERJUikvdmFyL3RtcAoKCSMgdXNybWVyZ2Ugc3ltbGlua3MuIGxpYmRpciA9IGxpYjY0IChyZWFsIGRpciBmb3IgNjQtYml0IEVMRnMpOwoJIyAvdXNyL2xpYiBpcyBhbHNvIGEgcmVhbCBkaXIgZm9yIGFyY2gtaW5kZXBlbmRlbnQgcGF5bG9hZHMKCSMgKFB5dGhvbiBzaXRlbGliLCBmb250cywgc3lzdGVtZCB1bml0cykuIFJvb3QgL2JpbiwgL3NiaW4sIC9saWIsCgkjIC9saWI2NCBhcmUgc3ltbGlua3MgaW50byAvdXNyIG1hdGNoaW5nIHRoZWlyIC91c3IvKiB0YXJnZXRzLgoJIyAvdXNyL3NiaW4gaXMgYSByZWFsIGRpcmVjdG9yeSAtLSBzYmluIGlzIE5PVCBtZXJnZWQgaW50byBiaW4uCglsbiAtcyB1c3IvYmlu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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACMgQ2Fub25pY2FsIHVybGludXggc3lzdGVtIHVzZXIgdGFibGUuCiMKIyBTaGlwcyBgL3Vzci9saWIvc3lzdXNlcnMuZC8wMC11cmxpbnV4LWJhc2UuY29uZmAgZGVjbGFyaW5nIHRoZQojIGJhc2VsaW5lIHN5c3RlbSB1c2VycyAocm9vdCwgbm9ib2R5LCBtYWlsIHRvIHN0YXJ0KS4gc3lzdGVtZC0KIyBzeXN1c2VycyByZWFkcyB0aGlzIGFuZCBtYXRlcmlhbGl6ZXMgL2V0Yy9wYXNzd2QgLyAvZXRjL2dyb3VwIC8KIyAvZXRjL3NoYWRvdyBhdCBmaXJzdCBib290LiBjb21wb3NlLWZocyBhbmQgcGtnLWJ1aWxkIGFsc28KIyBjb25zdW1lIHRoZSBzYW1lIGZpbGUgYXMgdGhlIGNhbm9uaWNhbCBuYW1lIC0+IHVpZCByZWdpc3RyeSAtLQojIHBrZy1idWlsZCB0byBwb3B1bGF0ZSBgaW5zdGFsbCAtbyBmb29gIHJlc29sdXRpb24gaW4gdGhlCiMgc2FuZGJveCwgY29tcG9zZS1maHMgdG8gbWF0ZXJpYWxpemUgdGhlIHBhc3N3ZCBmaWxlcy4KIwojIEFkZGluZyBhIHN5c3RlbSB1c2VyIGlzIGEgcmVjaXBlIGVkaXQ6IHBpY2sgdGhlIG5leHQKIyB1bmFsbG9jYXRlZCB1aWQgaW4gMDAtdXJsaW51eC1iYXNlLmNvbmYsIGJ1bXAgdGhpcyByZWNpcGUncwojIHJlbGVhc2UuIFBlciBwcm9qZWN0IHBvbGljeSwgb25jZSBhbGxvY2F0ZWQgYSB1aWQgaXMKIyBwZXJwZXR1YWwgLS0gbmV2ZXIgcmV1c2UuCiMKIyBEZXBlbmRzIG9uIGBmaWxlc3lzdGVtYDogdGhlIGNvbmYgZmlsZSBpbnN0YWxscyBpbnRvCiMgYC91c3IvbGliL3N5c3VzZXJzLmQvYCB3aGljaCB0aGUgRkhTIHNrZWxldG9uIHByb3ZpZGVzLgoKW3JlY2lwZV0KbmFtZSAgICAgICAgPSAic3lzdXNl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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
