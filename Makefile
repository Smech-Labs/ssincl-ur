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
UNITS       := dispatcher.service designer-run.service dispatch-web.service
UNIT_NAMES  := dispatcher designer-run dispatch-web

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

.PHONY: help all seed warmup stage0-key designer-init init import-stage0 mcp \
        install-units enable restart build clean-work clean

# --- help (default) --------------------------------------------------

help:
	@echo "urlinux deployment targets:"
	@echo "  make all            full bring-up: seed -> init -> install-units"
	@echo "  make -jN seed       convert Fedora RPMs -> bootstrap-assets/out (N-way parallel, incremental)"
	@echo "  make stage0-key     generate the stage0 signing keypair if absent (seed dep)"
	@echo "  make designer-init  bootstrap data/designer (journal + config.toml; seed dep of init)"
	@echo "  make init           initialize data/ (keys, catalog, config, token, designer, stage0 import)"
	@echo "  make import-stage0  (re)import bootstrap-assets/out into data/repo/stage0"
	@echo "  make mcp            write .mcp.json + mint data/keys/designer.token"
	@echo "  make install-units  copy systemd user units into $(UNIT_DST)"
	@echo "  make enable         enable + start the user units"
	@echo "  make restart        restart dispatcher, designer-run, dispatch-web"
	@echo "  make build          build the binaries init/units need (dispatch, importer)"
	@echo "  make clean-work     GC stale builder work dirs (DRY_RUN=1 to preview)"
	@echo "  make clean          cargo clean + drop .build-logs"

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

# --- hygiene ---------------------------------------------------------

clean-work:
	"$(DISPATCH_BIN)" gc --config "$(CONFIG)/dispatch.toml" $(GC_FLAGS)

clean:
	cargo clean
	rm -rf "$(BA_LOGS)"
