#!/usr/bin/env bash
# data/setup.sh -- initialize the dev data tree under data/.
#
# Idempotent: keys are generated once and reused; the catalog,
# trust roots, and dispatch.toml are regenerated each run from
# the current keys + the current shape declared below.
#
# Layout and intent documented in data/README.md.

set -euo pipefail

DATA_ROOT="$(cd "$(dirname "$0")" && pwd)"

CATALOG="$DATA_ROOT/catalog"
TRUST="$CATALOG/trust-roots"
RECIPES="$DATA_ROOT/recipes/dev"
IMAGES="$DATA_ROOT/images"
REPO="$DATA_ROOT/repo/stage-dev"
STATE="$DATA_ROOT/state"
BOOTSTRAP="$DATA_ROOT/bootstrap"
KEYS="$DATA_ROOT/keys"
CONFIG="$DATA_ROOT/config"

mkdir -p \
    "$CATALOG" "$TRUST" \
    "$RECIPES/recipes" \
    "$IMAGES" \
    "$REPO" \
    "$STATE/logs" \
    "$BOOTSTRAP" \
    "$KEYS" \
    "$CONFIG"

# --- helpers ---------------------------------------------------------

# Generate an Ed25519 keypair (PEM) at $1 if it doesn't already exist.
generate_key() {
    local path="$1"
    if [ ! -f "$path" ]; then
        openssl genpkey -algorithm ED25519 -out "$path" >/dev/null
        chmod 600 "$path"
        echo "  generated $path"
    fi
}

# Print the hex-encoded raw 32-byte Ed25519 public key for the PEM at $1.
# DER SubjectPublicKeyInfo for Ed25519 is a fixed 12-byte prefix +
# 32 bytes of key, so the last 32 bytes are always the raw pubkey.
pubkey_hex() {
    openssl pkey -in "$1" -pubout -outform DER | tail -c 32 | xxd -p -c 64
}

# Print the hex-encoded raw 32-byte Ed25519 private-key seed for the
# PEM at $1. PKCS#8 PrivateKeyInfo for Ed25519 ends with
# `04 20 <32-byte-seed>`, so the last 32 bytes are the seed.
seed_hex() {
    openssl pkey -in "$1" -outform DER | tail -c 32 | xxd -p -c 64
}

# Write $1 to $2.tmp then atomically rename to $2.
atomic_write() {
    local body="$1"
    local dest="$2"
    printf '%s' "$body" > "$dest.tmp"
    mv "$dest.tmp" "$dest"
}

# --- 1. dev keys -----------------------------------------------------

generate_key "$KEYS/owner-dev.pem"
generate_key "$KEYS/stage-dev.pem"
generate_key "$KEYS/auth-dev.pem"

owner_pub_hex="$(pubkey_hex "$KEYS/owner-dev.pem")"
stage_pub_hex="$(pubkey_hex "$KEYS/stage-dev.pem")"
stage_seed_hex="$(seed_hex "$KEYS/stage-dev.pem")"
auth_pub_hex="$(pubkey_hex "$KEYS/auth-dev.pem")"
auth_seed_hex="$(seed_hex "$KEYS/auth-dev.pem")"

atomic_write "$owner_pub_hex"$'\n' "$KEYS/owner-dev.pub.hex"
atomic_write "$stage_pub_hex"$'\n' "$KEYS/stage-dev.pub.hex"
atomic_write "$auth_pub_hex"$'\n'  "$KEYS/auth-dev.pub.hex"
atomic_write "$stage_seed_hex"$'\n' "$KEYS/stage-dev.seed.hex"
atomic_write "$auth_seed_hex"$'\n'  "$KEYS/auth-dev.seed.hex"
chmod 600 "$KEYS/stage-dev.seed.hex" "$KEYS/auth-dev.seed.hex"

# --- 2. stage-dev TUF trust root (parse-only valid) ------------------
#
# The catalog crate's load_trust_root() only requires the file to:
#   (a) match the declared sha256, and
#   (b) parse as pkg_tuf::Root (no signature envelope checked).
# Empty keys/roles maps are accepted. The expiry is set far enough
# out to outlast the bring-up window.

trust_root_body='{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}'
atomic_write "$trust_root_body" "$TRUST/stage-dev.root.json"

trust_sha="$(sha256sum "$TRUST/stage-dev.root.json" | cut -d' ' -f1)"

# --- 3. catalog.toml -------------------------------------------------

generated_at="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
catalog_body="[catalog]
name = \"urlinux-dev\"
schema = 1
revision = 1
generated_at = \"$generated_at\"
arches = [\"x86_64\"]

[catalog.signing]
owner_key_fingerprint = \"ed25519:$owner_pub_hex\"

[[stage_repo]]
name = \"stage-dev\"
tuf_root_path = \"trust-roots/stage-dev.root.json\"
tuf_root_sha256 = \"$trust_sha\"

[[recipe_registry]]
name = \"dev\"
git_url = \"file://$RECIPES\"
ref = \"refs/heads/main\"
shape = \"local\"
publishes_to = \"stage-dev\"
stage_max = \"stage2\"

[signing]
farm_url = \"https://signing.invalid/dev\"
"
atomic_write "$catalog_body" "$CATALOG/catalog.toml"

# --- 4. catalog.toml.sig (detached Ed25519 over catalog.toml bytes) --
#
# pkg-sign's wire format is hex-encoded raw 64-byte Ed25519 signature.

sig_bin="$(mktemp)"
openssl pkeyutl -sign -inkey "$KEYS/owner-dev.pem" -rawin -in "$CATALOG/catalog.toml" -out "$sig_bin"
sig_hex="$(xxd -p -c 0 "$sig_bin")"
rm -f "$sig_bin"
atomic_write "$sig_hex"$'\n' "$CATALOG/catalog.toml.sig"

# --- 5. dev recipes: build source tarballs, prime cache, write TOMLs -
#
# Auto-discovery: any directory under $RECIPES/recipes/<name>/ that
# contains a recipe.toml is a recipe. Its tracked layout is
#
#   recipe.toml             identity + build_deps + stage
#   overrides.toml          probe args / classify / license
#   source/                 build inputs (configure, Makefile.in, ...)
#   patches/                (optional)
#
# setup.sh bundles ./source/ into a deterministic tar.zst (so the
# sha256 is a function of the source bytes alone), primes the
# autobuilder's content-addressed cache under $STATE/cache/, and
# writes the matching sources.toml. The recipe.toml is the source
# of truth for name/version/release; setup.sh reads version from
# it for the tarball top-level dir name.
#
# Registry.toml: a flat list of `[[recipe]] path = "recipes/<name>"`
# entries with no pins -- `require_pins = false` (the default) is
# correct for the dev registry. Adding a new recipe is "create a
# new directory with a recipe.toml" -- no edits to setup.sh.
#
# Determinism contract: same source bytes -> same tar -> same sha.
# Achieved with `tar --sort=name --owner=0 --group=0 --numeric-owner
# --mtime=@0 --format=ustar` plus a fixed zstd compression level.
# Cross-host determinism is not promised (different zstd/tar versions
# may produce different bytes); each clone is self-consistent.

CACHE_ROOT="$STATE/cache"
STAGE0_REPO="$DATA_ROOT/repo/stage0"
mkdir -p "$CACHE_ROOT"

# Read a top-level string field from a TOML file. Brittle but
# sufficient for recipe.toml's flat `[recipe]` block.
read_toml_field() {
    awk -F'"' -v key="$1" '
        $0 ~ "^[[:space:]]*"key"[[:space:]]*=[[:space:]]*\"" { print $2; exit }
    ' "$2"
}

# Accumulator for [[recipe]] entries in registry.toml.
registry_recipes=""

build_recipe_tarball_and_prime() {
    local recipe_dir="$1"
    local recipe_basename; recipe_basename="$(basename "$recipe_dir")"
    local recipe_toml="$recipe_dir/recipe.toml"
    local src_dir="$recipe_dir/source"
    local sources_toml="$recipe_dir/sources.toml"

    local recipe; recipe="$(read_toml_field name "$recipe_toml")"
    local version; version="$(read_toml_field version "$recipe_toml")"
    if [ -z "$recipe" ] || [ -z "$version" ]; then
        echo "  skip $recipe_basename: recipe.toml missing [recipe].name / .version"
        return
    fi

    local sha
    if [ -d "$src_dir" ]; then
        # In-tree source: build a deterministic tar.zst from the
        # source/ directory and overwrite sources.toml with the
        # generated url + sha.
        local stage; stage="$(mktemp -d)"
        local top="$recipe-$version"
        mkdir "$stage/$top"
        cp -a "$src_dir/." "$stage/$top/"

        (cd "$stage" && tar --sort=name \
            --owner=0 --group=0 --numeric-owner \
            --mtime='@0' --format=ustar \
            -cf "$stage/payload.tar" "$top/")
        zstd -q -f -19 "$stage/payload.tar" -o "$stage/payload.tar.zst"

        sha="$(sha256sum "$stage/payload.tar.zst" | cut -d' ' -f1)"
        local shard="$CACHE_ROOT/${sha:0:2}/${sha:2:2}"
        mkdir -p "$shard"
        cp "$stage/payload.tar.zst" "$shard/$sha"
        rm -rf "$stage"

        atomic_write "[[source]]
name = \"main\"
url = \"https://example.invalid/$recipe-$version.tar.zst\"
sha256 = \"$sha\"
unpack_to = \".\"
" "$sources_toml"
        echo "  recipe: $recipe-$version  sha256:${sha:0:12}...  (in-tree source)"
    elif [ -f "$sources_toml" ]; then
        # External source: read the tracked sources.toml, fetch
        # any primary source not already in the cache, and verify
        # its sha. setup.sh fetches eagerly so that subsequent
        # dispatches are offline.
        sha="$(read_toml_field sha256 "$sources_toml")"
        local url; url="$(read_toml_field url "$sources_toml")"
        if [ -z "$sha" ] || [ -z "$url" ]; then
            echo "  skip $recipe_basename: sources.toml missing url / sha256"
            return
        fi
        local shard="$CACHE_ROOT/${sha:0:2}/${sha:2:2}"
        local cached="$shard/$sha"
        if [ ! -f "$cached" ]; then
            mkdir -p "$shard"
            echo "  fetch: $url"
            if ! curl -sSfL --retry 2 -o "$cached.tmp" "$url"; then
                rm -f "$cached.tmp"
                echo "  skip $recipe_basename: fetch failed"
                return
            fi
            local got; got="$(sha256sum "$cached.tmp" | cut -d' ' -f1)"
            if [ "$got" != "$sha" ]; then
                rm -f "$cached.tmp"
                echo "  skip $recipe_basename: sha mismatch (expected $sha, got $got)"
                return
            fi
            mv "$cached.tmp" "$cached"
        fi
        echo "  recipe: $recipe-$version  sha256:${sha:0:12}...  (upstream tarball)"
    else
        echo "  skip $recipe_basename: no source/ dir and no sources.toml"
        return
    fi

    # Dev registry: no pin. (require_pins = false by default; the
    # recipe's own recipe.toml is the source of truth.)
    registry_recipes="$registry_recipes
[[recipe]]
path = \"recipes/$recipe_basename\"
"
}

shopt -s nullglob
for recipe_toml in "$RECIPES"/recipes/*/recipe.toml; do
    build_recipe_tarball_and_prime "$(dirname "$recipe_toml")"
done
shopt -u nullglob

registry_body="[registry]
name = \"urlinux-dev\"
description = \"Dev recipe registry\"
seed = \"bootstrap-assets@dev-stub\"
stage_max = \"stage2\"
# Every non-stage0 recipe in this registry must reach \"filesystem\"
# through its build_deps closure. autobuilder-deps asserts this at
# registry-load and errors with the offender list otherwise. See
# data/recipes/DESIGN.md \"Closure enforcement\" for the rationale.
required_in_closure = \"filesystem\"
$registry_recipes"
atomic_write "$registry_body" "$RECIPES/registry.toml"

# --- 5b. stage0: import bootstrap-assets/out/ into data/repo/stage0/ -
#
# bootstrap-assets is a separate component that converts upstream
# Fedora 43 RPMs into urlinux-format pkg-meta + tar.zst pairs. The
# component owns its own pipeline (rpm2cpio + repack + sign with a
# stage0 ed25519 key); dispatch does not run that pipeline. setup.sh
# just imports the result into a stage repo so the daemon can serve
# stage0 alongside stage-dev.
#
# Per-file hardlinks (same filesystem -> no extra disk). The
# pkg-format::import_to_stage_repo example does the layout
# translation:
#
#   <name>-<version>-<release>.<arch>.manifest -> pkgs/<n>/<sub>/<v>/<r>/<arch>/pkg-meta
#   <name>-<version>-<release>.<arch>.tar.zst  -> data/<sha[0:2]>/<sha[2:4]>/<sha>
#
# Trust root: a minimal pkg_tuf::Root JSON for now (daemon doesn't
# consume trust_root_path yet per publisher_fs.rs:131; pkg-resolve
# will when it lands).

BA_OUT="$(cd "$DATA_ROOT/.." && pwd)/bootstrap-assets/out"
IMPORT_BIN="$(cd "$DATA_ROOT/.." && pwd)/target/debug/examples/import_to_stage_repo"
have_stage0=0
if [ -d "$BA_OUT" ] && ls "$BA_OUT"/*.manifest >/dev/null 2>&1; then
    mkdir -p "$STAGE0_REPO"
    if [ -x "$IMPORT_BIN" ]; then
        out="$($IMPORT_BIN "$BA_OUT" "$STAGE0_REPO" --hardlink 2>&1)"
        n_manifests="$(printf '%s\n' "$out" | awk '/^manifests found:/ {print $3}')"
        n_errors="$(printf '%s\n' "$out" | awk '/^errors:/ {print $2}')"
        if [ "$n_errors" = "0" ]; then
            echo "  stage0:  imported $n_manifests pkg-meta + payload pairs"
            have_stage0=1
        else
            echo "  stage0:  import had $n_errors errors -- skipping registration"
            printf '%s\n' "$out" | tail -5 | sed 's/^/    /'
        fi
    else
        echo "  stage0:  skip (build the importer first:"
        echo "             cargo build -p pkg-format --example import_to_stage_repo)"
    fi
else
    echo "  stage0:  skip (bootstrap-assets/out/ is empty -- run"
    echo "             bootstrap-assets/scripts/build-all.sh first)"
fi

if [ "$have_stage0" = "1" ]; then
    stage0_trust_body='{"_type":"root","spec_version":"1.0.30","version":1,"expires":"2040-05-16T00:00:00Z","consistent_snapshot":true,"keys":{},"roles":{}}'
    atomic_write "$stage0_trust_body" "$TRUST/stage0.root.json"
    stage0_trust_sha="$(sha256sum "$TRUST/stage0.root.json" | cut -d' ' -f1)"
fi

# --- 6. dispatch.toml ------------------------------------------------
#
# Current daemon (pre-MVP) uses inline `[[registries]]` and
# `[[stage_repos]]` blocks. Catalog-driven config (a single
# `[catalog]` pointer) is the post-MVP migration; until that lands,
# this file mirrors the catalog/* by hand.

dispatch_body="# Dev dispatcher config. Regenerated on each ./data/setup.sh run.
# Absolute paths are derived from this tree's location.

socket_path = \"$STATE/api.sock\"
state_dir   = \"$STATE\"
worker_mode = \"subprocess\"
# Cap concurrent worker subprocesses across all in-flight runs.
max_parallel_builds = 3
# The dev registry ships the hello recipe with its tarball primed
# into the autobuilder cache (no fetch required), so the worker
# can run the real autobuilder pipeline end-to-end.
worker_run_pipeline = true
# PASETO v4 public token-verification key. The matching secret stays
# offline; daemon only verifies.
auth_verify_key_hex = \"$auth_pub_hex\"

[[registries]]
name = \"dev\"
git_url = \"file://$RECIPES\"
local_path = \"$RECIPES\"
default_stage_repo = \"stage-dev\"
default_mode = \"release\"

[[stage_repos]]
name = \"stage-dev\"
root = \"$REPO\"
trust_root_path = \"$TRUST/stage-dev.root.json\"
signing_key_seed_hex = \"$stage_seed_hex\"
"

if [ "$have_stage0" = "1" ]; then
    dispatch_body="${dispatch_body}
[[stage_repos]]
name = \"stage0\"
root = \"$STAGE0_REPO\"
trust_root_path = \"$TRUST/stage0.root.json\"
# read-only from the daemon's perspective (no publishes here;
# bootstrap-assets owns the contents). signing_key_seed_hex
# omitted -- no rolled TUF metadata.
"
fi
atomic_write "$dispatch_body" "$CONFIG/dispatch.toml"
chmod 600 "$CONFIG/dispatch.toml"

# --- 7. validate the daemon accepts the generated config -------------

DISPATCH_BIN="$(cd "$DATA_ROOT/.." && pwd)/target/debug/dispatch"
if [ -x "$DISPATCH_BIN" ]; then
    if "$DISPATCH_BIN" check-config "$CONFIG/dispatch.toml" >/dev/null 2>&1; then
        config_check="ok"
    else
        config_check="FAILED -- rerun manually: $DISPATCH_BIN check-config $CONFIG/dispatch.toml"
    fi
else
    config_check="skipped (build dispatcher first: cargo build -p dispatcher)"
fi

# --- summary ---------------------------------------------------------

cat <<EOF

data tree initialized at: $DATA_ROOT
  owner fingerprint:      ed25519:$owner_pub_hex
  stage signing pubkey:   ed25519:$stage_pub_hex
  auth verify pubkey:     ed25519:$auth_pub_hex
  stage-dev trust root:   sha256:$trust_sha

  dispatch check-config:  $config_check

to build the hello recipe end-to-end (real cc+make under pkg-sandbox):
  - flip worker_run_pipeline = true in $CONFIG/dispatch.toml
  - cargo run -p dispatcher --bin dispatch -- serve \\
        --config $CONFIG/dispatch.toml
  - POST a job for registry "dev" / recipe "hello" against the
    daemon's UDS at $STATE/api.sock (until dispatch-cli lands,
    curl --unix-socket is the way)
EOF
