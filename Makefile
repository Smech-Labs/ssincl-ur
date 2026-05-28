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
# catalog, trust roots, config, recipe cache, and designer token are
# regenerated/re-primed from the current keys and current shape.
#
# Layout and intent for the data tree: data/README.md.
# Bootstrap-asset lifecycle: docs/design/build-assets.md.

SHELL := /bin/bash
.SHELLFLAGS := -eu -o pipefail -c
.ONESHELL:
.SILENT:

# --- paths -----------------------------------------------------------

REPO        := $(CURDIR)

DATA_ROOT   := $(REPO)/data
CATALOG     := $(DATA_ROOT)/catalog
TRUST       := $(CATALOG)/trust-roots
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
UNITS       := dispatcher.service designer-run.service dispatch-web.service designer-api.service
UNIT_NAMES  := dispatcher designer-run dispatch-web designer-api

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
        seed-recipes seed-suggest init import-stage0 mcp install-units enable restart build \
        web-auth-token designer-token gpg-cache-bootstrap clean-work clean

# --- help (default) --------------------------------------------------

help:
	@echo "urlinux -- deployment Makefile."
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
	@echo "  5. make enable        enable + start dispatcher, designer-run, dispatch-web"
	@echo "                        (designer-run then builds the closure from step 3)"
	@echo
	@echo "  make all              shortcut for steps 1 + 2 + 4 (seed, init, install-units)."
	@echo "                        Run 'make seed-recipes' and 'make enable' after it."
	@echo
	@echo "Day-to-day:"
	@echo "  make restart          restart the three user units"
	@echo "  make seed-suggest     queue the rest of stage1 (toolchain + core userland) as NAME-ONLY"
	@echo "                        seeds in the 'stage1' closure; the upstream-resolver fills in"
	@echo "                        URL/version/sig per name. Idempotent (skips already-present names)."
	@echo "  make prime-recipes    (re)register data/recipes/dev into the cache + registry.toml"
	@echo "  make import-stage0    (re)import bootstrap-assets/out into data/repo/stage0"
	@echo "  make mcp              write .mcp.json + mint data/keys/designer.token"
	@echo "  make gpg-cache-bootstrap  prime data/upstream-keys-cache/ from upstream-keys-bootstrap.list"
	@echo "                        (per-dev fetch cache for the upstream-resolver; not a trust store)"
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
# config.toml from a template whose defaults already match this tree
# (dispatcher_socket=data/state/api.sock, token=data/keys/designer.token,
# scratch_stage_repo=stage-dev, all relative to the unit's
# WorkingDirectory). Idempotent: config.toml is written only if absent,
# so a hand-edited config survives re-runs.

designer-init:
	cargo build --quiet -p designer --bin designer
	"$(REPO)/target/debug/designer" init "$(DESIGNER)"

# --- prime-recipes: (re)register data/recipes/dev into the cache ----
#
# Walk every recipe under data/recipes/dev/recipes/*, build a
# deterministic tar.zst from its source/ (or fetch the pinned upstream
# tarball), prime the content-addressed cache, write each sources.toml,
# and regenerate registry.toml from the full set. Shared by init and
# seed-recipes so registration logic lives in one place.

prime-recipes:
	mkdir -p "$(RECIPES)/recipes" "$(CACHE_ROOT)"
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	read_toml_field() {
	    awk -F'"' -v key="$$1" \
	        '$$0 ~ "^[[:space:]]*"key"[[:space:]]*=[[:space:]]*\"" { print $$2; exit }' "$$2"
	}
	registry_recipes=""
	prime_recipe() {
	    local recipe_dir="$$1"
	    local recipe_basename; recipe_basename="$$(basename "$$recipe_dir")"
	    local recipe_toml="$$recipe_dir/recipe.toml"
	    local src_dir="$$recipe_dir/source"
	    local sources_toml="$$recipe_dir/sources.toml"
	    local recipe; recipe="$$(read_toml_field name "$$recipe_toml")"
	    local version; version="$$(read_toml_field version "$$recipe_toml")"
	    if [ -z "$$recipe" ] || [ -z "$$version" ]; then
	        echo "  skip $$recipe_basename: recipe.toml missing name/version"; return
	    fi
	    local sha
	    if [ -d "$$src_dir" ]; then
	        local stage; stage="$$(mktemp -d)"
	        local top="$$recipe-$$version"
	        mkdir "$$stage/$$top"
	        cp -a "$$src_dir/." "$$stage/$$top/"
	        (cd "$$stage" && tar --sort=name --owner=0 --group=0 --numeric-owner \
	            --mtime='@0' --format=ustar -cf "$$stage/payload.tar" "$$top/")
	        zstd -q -f -19 "$$stage/payload.tar" -o "$$stage/payload.tar.zst"
	        sha="$$(sha256sum "$$stage/payload.tar.zst" | cut -d' ' -f1)"
	        local shard="$(CACHE_ROOT)/$${sha:0:2}/$${sha:2:2}"
	        mkdir -p "$$shard"
	        cp "$$stage/payload.tar.zst" "$$shard/$$sha"
	        rm -rf "$$stage"
	        atomic_write "[[source]]
	name = \"main\"
	url = \"https://example.invalid/$$recipe-$$version.tar.zst\"
	sha256 = \"$$sha\"
	unpack_to = \".\"
	" "$$sources_toml"
	        echo "  recipe: $$recipe-$$version  sha256:$${sha:0:12}...  (in-tree source)"
	    elif [ -f "$$sources_toml" ]; then
	        sha="$$(read_toml_field sha256 "$$sources_toml")"
	        local url; url="$$(read_toml_field url "$$sources_toml")"
	        if [ -z "$$sha" ] || [ -z "$$url" ]; then
	            echo "  skip $$recipe_basename: sources.toml missing url/sha256"; return
	        fi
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
	        echo "  skip $$recipe_basename: no source/ dir and no sources.toml"; return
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
# clobbered. Then prime-recipes registers them (cache + sources.toml +
# registry.toml) and the `stage1` designer closure is loaded (these
# recipes are the stage1 floor, rebuilt on the stage0 sysroot) so the
# autonomous designer-run loop builds them. Idempotent: re-running
# keeps existing recipes and tolerates an already-loaded closure.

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
	upstream = "https://example.invalid/filesystem-0.1.0.tar.zst"
	recipe_path = "$(RECIPES)/recipes/filesystem"
	[[seeds]]
	name = "os-release"
	upstream = "https://example.invalid/os-release-0.1.0.tar.zst"
	recipe_path = "$(RECIPES)/recipes/os-release"
	[[seeds]]
	name = "sysusers"
	upstream = "https://example.invalid/sysusers-0.1.0.tar.zst"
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
                diffutils e2fsprogs expat file findutils flex gawk gcc \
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
	    "$(CACHE_ROOT)"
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
	tuf_root_path = \"trust-roots/stage-dev.root.json\"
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
	if [ "$$have_stage0" = "1" ]; then
	    atomic_write '{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}' "$(TRUST)/stage0.root.json"
	fi
	#
	# 6. dispatch.toml ------------------------------------------------
	dispatch_body="# Dev dispatcher config. Regenerated on each 'make init' run.
	socket_path = \"$(STATE)/api.sock\"
	state_dir   = \"$(STATE)\"
	worker_mode = \"subprocess\"
	max_parallel_builds = 3
	worker_run_pipeline = true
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
# .mcp.json wires Claude to the local designer-mcp binary against the
# designer data dir. designer.token is the operator-role PASETO token
# designer presents to the dispatcher; minted only when absent (a
# fresh mint against the same auth seed verifies identically).

mcp: build
	atomic_write() { printf '%s' "$$1" > "$$2.tmp"; mv "$$2.tmp" "$$2"; }
	atomic_write '{
	  "mcpServers": {
	    "designer-mcp": {
	      "command": "$(REPO)/target/debug/designer-mcp",
	      "args": ["serve", "$(DESIGNER)"]
	    }
	  }
	}
	' "$(REPO)/.mcp.json"
	echo "  wrote $(REPO)/.mcp.json"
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
# cleanly). Paste it into the Designer page's token bar. Overridable:
#   make web-auth-token WEB_AUTH_ROLE=admin WEB_AUTH_SUB=alice WEB_AUTH_EXP=3600
# Curator covers proposals / suggestions / blocks / curation; admin is
# additionally needed for rule promote / graduate / retire. The seed
# is the prod auth seed if present, else the dev seed -- matching how
# designer-api resolves its verification key.
WEB_AUTH_ROLE ?= curator
WEB_AUTH_SUB  ?= $(USER)
WEB_AUTH_EXP  ?= 86400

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

install-units:
	mkdir -p "$(UNIT_DST)"
	for u in $(UNITS); do
	    install -m 0644 "$(UNIT_SRC)/$$u" "$(UNIT_DST)/$$u"
	    echo "  installed $(UNIT_DST)/$$u"
	done
	systemctl --user daemon-reload

enable: install-units
	systemctl --user enable --now $(UNIT_NAMES)

restart:
	systemctl --user restart $(UNIT_NAMES)

# --- gpg-cache-bootstrap: prime the upstream-resolver's pubkey cache --
#
# The upstream-resolver agent verifies tarballs that ship a detached .sig
# (GNU mirrors etc.) by passing a maintainer pubkey inline to
# seed_attach_upstream(). Each fetch from keys.openpgp.org is slow, and
# the same fingerprint signs many packages, so we keep a per-developer
# fetch cache at data/upstream-keys-cache/<FPR>.asc.
#
# `upstream-keys-bootstrap.list` (TRACKED -- shared seed across clones)
# enumerates fingerprints worth pre-fetching. The agent appends a line
# to it whenever it resolves a new (fingerprint, package) pair, so the
# list grows monotonically.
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

# --- hygiene ---------------------------------------------------------

clean-work:
	"$(DISPATCH_BIN)" gc --config "$(CONFIG)/dispatch.toml" $(GC_FLAGS)

clean:
	cargo clean
	rm -rf "$(BA_LOGS)"

# --- embedded seed recipes -----------------------------------------
# Base64 of a deterministic tar of the filesystem + os-release +
# sysusers recipe dirs (recipe.toml + overrides.toml + source/;
# sources.toml excluded,
# regenerated by prime-recipes). Unpacked by seed-recipes with
# --skip-old-files. To refresh: re-run the tar|base64 from
# data/recipes/dev/recipes over the two dirs.
SEED_RECIPE_BLOB := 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c2hpcCBhdCB0aGUgRkhTIHJvb3QpLgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvYm9vdAoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvZGV2CglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS9ldGMKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL2hvbWUKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL21lZGlhCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS9tbnQKCWluc3RhbGwgLWQgLW0gMDU1NSAkKERFU1RESVIpL3Byb2MKCWluc3RhbGwgLWQgLW0gMDcwMCAkKERFU1RESVIpL3Jvb3QKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3J1bgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvcnVuL2xvY2sKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3NydgoJaW5zdGFsbCAtZCAtbSAwNTU1ICQoREVTVERJUikvc3lzCglpbnN0YWxsIC1kIC1tIDE3NzcgJChERVNURElSKS90bXAKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3VzcgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdmFyCgoJIyAvdXNyIHN1YnN0cnVjdHVyZS4gRXZlcnl0aGluZyBzaGlwcyB1bmRlciAvdXNyOyAvYmluLCAvc2JpbiwKCSMgL2xpYiwgL2xpYjY0IGFyZSBzeW1saW5rcyBwb2ludGluZyBpbnRvIGhlcmUgKHNlZSBiZWxvdykuCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvYmluCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvaW5jbHVkZQoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xpYgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xpYjY0CglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbGliZXhlYwoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL2xvY2FsCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbG9jYWwvYmluCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbG9jYWwvbGliCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS91c3IvbG9jYWwvc2hhcmUKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zaGFyZQoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL3NoYXJlL2RvYwoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL3NoYXJlL21hbgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdXNyL3NoYXJlL2luZm8KCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Vzci9zcmMKCgkjIC92YXIgc3Vic3RydWN0dXJlLgoJaW5zdGFsbCAtZCAtbSAwNzU1ICQoREVTVERJUikvdmFyL2NhY2hlCglpbnN0YWxsIC1kIC1tIDA3NTUgJChERVNURElSKS92YXIvZW1wdHkKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9saWIKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9sb2cKCWluc3RhbGwgLWQgLW0gMDc1NSAkKERFU1RESVIpL3Zhci9zcG9vbAoJaW5zdGFsbCAtZCAtbSAxNzc3ICQoREVTVERJUikvdmFyL3RtcAoKCSMgdXNybWVyZ2Ugc3ltbGlua3MuIGxpYmRpciA9IGxpYjY0IChyZWFsIGRpciBmb3IgNjQtYml0IEVMRnMpOwoJIyAvdXNyL2xpYiBpcyBhbHNvIGEgcmVhbCBkaXIgZm9yIGFyY2gtaW5kZXBlbmRlbnQgcGF5bG9hZHMKCSMgKFB5dGhvbiBzaXRlbGliLCBmb250cywgc3lzdGVtZCB1bml0cykuIFJvb3QgL2xpYiBhbmQgL2xpYjY0CgkjIGFyZSBzeW1saW5rcyBpbnRvIC91c3IgbWF0Y2hpbmcgdGhlaXIgL3Vzci9saWJ7LDY0fSB0YXJnZXRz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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIyB1cmxpbnV4IG9zLXJlbGVhc2UuCiMKIyBTaGlwcyBgL3Vzci9saWIvb3MtcmVsZWFzZWAgKGNhbm9uaWNhbCBsb2NhdGlvbiBwZXIgb3MtcmVsZWFzZSg1KSkKIyBhbmQgdGhlIHRyYWRpdGlvbmFsIGAvZXRjL29zLXJlbGVhc2VgIHN5bWxpbmsgZm9yIGxlZ2FjeSBzb2Z0d2FyZQojIHRoYXQgaGFyZGNvZGVzIHRoZSAvZXRjIHBhdGguCiMKIyBEZWNvdXBsZWQgZnJvbSBgZmlsZXN5c3RlbWAgc28gZGlzdHJvIHJlYnJhbmQgLyBwZXItcmVsZWFzZQojIFZFUlNJT04gYnVtcHMgZG9uJ3QgY2FzY2FkZSB0aHJvdWdoIGV2ZXJ5IHBhY2thZ2UgZG93bnN0cmVhbSBvZgojIGZpbGVzeXN0ZW0uIE9ubHkgY29uc3VtZXJzIHRoYXQgZ2VudWluZWx5IHJlYWQgb3MtcmVsZWFzZQojIChsb2dpbiBiYW5uZXJzLCBwYWNrYWdlIG1hbmFnZXJzLCB0ZWxlbWV0cnkpIGRlcGVuZCBvbiB0aGlzCiMgcmVjaXBlLgojCiMgQWRkaW5nIGEgcmVsZWFzZTogYnVtcCB2ZXJzaW9uICsgVkVSU0lPTl9JRCArIEJVSUxEX0lEIGluCiMgc291cmNlL29zLXJlbGVhc2UsIGluY3JlbWVudCByZWxlYXNlIGluIHRoaXMgZmlsZS4KCltyZWNpcGVdCm5hbWUgICAgICAgID0gIm9zLXJlbGVhc2UiCnZlcnNpb24gICAgID0gIjAuMS4wIgpyZWxlYXNlICAgICA9IDIKZGVzY3JpcHRpb24gPSAiRGlzdHJvIGlkZW50aXR5IHN0cmluZ3Mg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AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAIyBDYW5vbmljYWwgdXJsaW51eCBzeXN0ZW0gdXNlciB0YWJsZS4KIwojIFNoaXBzIGAvdXNyL2xpYi9zeXN1c2Vycy5kLzAwLXVybGludXgtYmFzZS5jb25mYCBkZWNsYXJpbmcgdGhlCiMgYmFzZWxpbmUgc3lzdGVtIHVzZXJzIChyb290LCBub2JvZHksIG1haWwgdG8gc3RhcnQpLiBzeXN0ZW1kLQojIHN5c3VzZXJzIHJlYWRzIHRoaXMgYW5kIG1hdGVyaWFsaXplcyAvZXRjL3Bhc3N3ZCAvIC9ldGMvZ3JvdXAgLwojIC9ldGMvc2hhZG93IGF0IGZpcnN0IGJvb3QuIGNvbXBvc2UtZmhzIGFuZCBwa2ctYnVpbGQgYWxzbwojIGNvbnN1bWUgdGhlIHNhbWUgZmlsZSBhcyB0aGUgY2Fub25pY2FsIG5hbWUgLT4gdWlkIHJlZ2lzdHJ5IC0tCiMgcGtnLWJ1aWxkIHRvIHBvcHVsYXRlIGBpbnN0YWxsIC1vIGZvb2AgcmVzb2x1dGlvbiBpbiB0aGUKIyBzYW5kYm94LCBjb21wb3NlLWZocyB0byBtYXRlcmlhbGl6ZSB0aGUgcGFzc3dkIGZpbGVzLgojCiMgQWRkaW5nIGEgc3lzdGVtIHVzZXIgaXMgYSByZWNpcGUgZWRpdDogcGljayB0aGUgbmV4dAojIHVuYWxsb2NhdGVkIHVpZCBpbiAwMC11cmxpbnV4LWJhc2UuY29uZiwgYnVtcCB0aGlzIHJlY2lwZSdzCiMgcmVsZWFzZS4gUGVyIHByb2plY3QgcG9saWN5LCBvbmNlIGFsbG9jYXRlZCBhIHVpZCBpcwojIHBlcnBldHVhbCAtLSBuZXZlciByZXVzZS4KIwojIERlcGVuZHMgb24gYGZpbGVzeXN0ZW1gOiB0aGUgY29uZiBmaWxlIGluc3RhbGxzIGludG8KIyBgL3Vzci9saWIvc3lzdXNlcnMuZC9gIHdoaWNoIHRoZSBGSFMgc2tlbGV0b24gcHJvdmlkZXMuCgpbcmVjaXBlXQpuYW1lICAgICAgICA9ICJzeXN1c2VycyIKdmVyc2lvbiAgICAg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bmNlIGF0IGFsbG9jYXRpb24KIyAgICAgdGltZTsgbmV2ZXIgcmVuYW1lLgojICAgLSBBIGB1YCBsaW5lIGNyZWF0ZXMgdGhlIHVzZXIgQU5EIGEgc2FtZS1uYW1lIHNhbWUtaWQgZ3JvdXAKIyAgICAgYXV0b21hdGljYWxseSAtLSBubyBuZWVkIGZvciBhIHBhaXJlZCBgZ2AgbGluZSB1bmxlc3MgdGhlCiMgICAgIGdyb3VwIHNob3VsZCBkaWZmZXIuCiMgICAtIFN5c3RlbSB1aWRzIHN0YXkgYmVsb3cgMTAwMC4gTG9naW4gdXNlcnMgKHVpZCA+PSAxMDAwKSBhcmUgTk9UCiMgICAgIGRlY2xhcmVkIGhlcmU7IHRob3NlIGFyZSBydW50aW1lIGNvbmNlcm5zLgojCiMgV2hlbiBhZGRpbmcgYSBuZXcgZW50cnk6CiMgICAxLiBQaWNrIHRoZSBuZXh0IGZyZWUgdWlkIChkb24ndCBza2lwOyBkb24ndCByZXVzZSkuCiMgICAyLiBBZGQgdGhlIGxpbmUgYmVsb3cgaW4gbnVtZXJpYyBvcmRlciBzbyBmdXR1cmUgcmVhZGVycyBjYW4KIyAgICAgIGV5ZWJhbGwgZ2FwcyBhbmQgYWxsb2NhdGlvbnMuCiMgICAzLiBCdW1wIHRoaXMgcmVjaXBlJ3MgYHJlbGVhc2VgIGluIHJlY2lwZS50b21sIC0tIHBrZy1tZXRhIG9mCiMgICAgICBzeXN1c2VycyBjaGFuZ2VzIGFueSB0aW1lIHRoZSB0YWJsZSBjaGFuZ2VzLgoKIyBUeXBlIE5hbWUgICAgICBJRCAgICBHRUNPUyAgICAgICAgICAgICAgICAgIEhvbWUgICAgICAgICAgICAgIFNoZWxsCnUgICAgICByb290ICAgICAgMCAgICAgIlN1cGVyIFVzZXIiICAgICAgICAgICAvcm9vdCAgICAgICAgICAgICAvYmluL2Jhc2gKdSAgICAgIG1haWwgICAgICA4ICAgICAiTWFpbCBzcG9vbCBvd25lciIgICAgIC92YXIvc3Bvb2wvbWFpbCAgIC9zYmluL25vbG9naW4KdSAgICAgIG5vYm9keSAgICA2NTUzNCAiVW5wcml2aWxlZ2VkIFVzZXIiICAgIC8gICAgICAgICAgICAgICAgIC9zYmluL25vbG9naW4KAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA
