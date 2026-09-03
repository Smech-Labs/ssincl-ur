#!/bin/bash
# Regenerate or grow recipes/ from bootstrap.toml.
#
# Reads bootstrap.toml (Fedora release, fingerprint, seeds, mirror
# base). Uses dnf5 to resolve the transitive Requires: closure of a
# package set against the configured Fedora release with weak deps
# off. For each resolved x86_64/noarch package, downloads the RPM,
# computes sha256, rewrites the URL to the canonical
# dl.fedoraproject.org mirror, and writes recipes/<name>.toml.
#
# Two modes:
#
#   redo
#     Resolve the closure of ALL seeds and rewrite every recipe to
#     the current Fedora state; remove recipes no longer in the
#     closure. This is the "re-pin the whole seed to current Fedora"
#     path (e.g. a Fedora release bump). Idempotent: re-running with
#     no upstream drift produces no recipe changes.
#
#   grow <pkg> [<pkg>...]
#     Additive only. Resolve the closure of ONLY the named new
#     package(s) and write recipes/<name>.toml for each resolved
#     package that does not already have a recipe. Existing recipes
#     are left byte-for-byte untouched and nothing is removed, so no
#     Fedora point-release drift is pulled into the committed set.
#     The named packages are appended to bootstrap.toml's seeds array
#     (if not already present) so a future redo stays consistent.
#
# The Fedora pin is frozen for the bootstrap window: grow is the
# everyday "add a couple of seeds" path; redo is reserved for a
# deliberate full re-pin.
#
# Usage:
#   ./scripts/regen-closure.sh redo
#   ./scripts/regen-closure.sh grow <pkg> [<pkg>...]
#   ./scripts/regen-closure.sh            (alias for redo)
#
# Exit codes:
#   0   recipes/ is now in sync with the resolved closure (redo),
#       or the named packages' recipes are present (grow)
#   1   dnf resolution failed, key missing, sha mismatch, etc.
#   2   bad invocation

set -euo pipefail

mode="redo"
grow_pkgs=()
case "${1:-}" in
    redo)
        if [[ $# -ne 1 ]]; then
            echo "usage: $0 redo" >&2
            exit 2
        fi
        mode="redo"
        ;;
    grow)
        shift
        if [[ $# -eq 0 ]]; then
            echo "usage: $0 grow <pkg> [<pkg>...]" >&2
            exit 2
        fi
        mode="grow"
        grow_pkgs=("$@")
        ;;
    "")
        mode="redo"
        echo "note: no mode given; defaulting to 'redo' (full re-pin)." >&2
        echo "      to add new seeds without drift, use: $0 grow <pkg> ..." >&2
        ;;
    *)
        echo "usage: $0 {redo | grow <pkg> [<pkg>...]}" >&2
        exit 2
        ;;
esac

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
bootstrap_toml="${component_dir}/bootstrap.toml"
recipes_dir="${component_dir}/recipes"
keys_dir="${component_dir}/keys"
rpm_cache="${component_dir}/.rpm-cache"

if [[ ! -f "${bootstrap_toml}" ]]; then
    echo "error: bootstrap.toml missing: ${bootstrap_toml}" >&2
    exit 1
fi

# Scalar field extractor (same awk pattern as scripts/build.sh).
awk_get_scalar() {
    local key="$1" file="$2"
    awk -v key="${key}" '
        $0 ~ "^" key "[[:space:]]*=" {
            line = $0
            sub(/^[^=]*=[[:space:]]*/, "", line)
            sub(/^"/, "", line); sub(/".*/, "", line)
            sub(/[[:space:]]+$/, "", line)
            print line
            exit
        }
    ' "${file}"
}

fedora_release=$(awk_get_scalar fedora_release "${bootstrap_toml}")
fedora_fingerprint=$(awk_get_scalar fedora_fingerprint "${bootstrap_toml}")
mirror_base=$(awk_get_scalar mirror_base "${bootstrap_toml}")
target_arch=$(awk_get_scalar target_arch "${bootstrap_toml}")

for field in fedora_release fedora_fingerprint mirror_base target_arch; do
    if [[ -z "${!field}" ]]; then
        echo "error: ${bootstrap_toml} missing or empty: ${field}" >&2
        exit 1
    fi
done

# Pull the seed list out of the seeds = [ "...", "..." ] block.
mapfile -t seeds < <(
    awk '
        /^seeds[[:space:]]*=[[:space:]]*\[/  { in_seeds = 1; next }
        in_seeds && /^\]/                    { in_seeds = 0 }
        in_seeds && /"/ {
            line = $0
            while (match(line, /"[^"]+"/)) {
                w = substr(line, RSTART + 1, RLENGTH - 2)
                print w
                line = substr(line, RSTART + RLENGTH)
            }
        }
    ' "${bootstrap_toml}"
)

if [[ ${#seeds[@]} -eq 0 ]]; then
    echo "error: no seeds in ${bootstrap_toml}" >&2
    exit 1
fi

# Append a package to the seeds = [ ... ] array of bootstrap.toml,
# just before the closing "]". Used by grow so a later redo stays
# consistent. No-op if the name is already a seed.
append_seed() {
    local pkg="$1"
    local tmp
    tmp=$(mktemp)
    awk -v pkg="${pkg}" '
        /^seeds[[:space:]]*=[[:space:]]*\[/ { in_seeds = 1 }
        in_seeds && /^\]/ {
            printf "    \"%s\",\n", pkg
            in_seeds = 0
        }
        { print }
    ' "${bootstrap_toml}" > "${tmp}"
    mv -- "${tmp}" "${bootstrap_toml}"
}

# The set handed to dnf depends on mode: redo resolves all seeds;
# grow resolves only the named new packages.
if [[ "${mode}" == "grow" ]]; then
    resolve_set=("${grow_pkgs[@]}")
else
    resolve_set=("${seeds[@]}")
fi

echo "==> mode             = ${mode}"
echo "==> fedora_release   = ${fedora_release}"
echo "==> fedora_fingerprint = ${fedora_fingerprint}"
echo "==> mirror_base      = ${mirror_base}"
echo "==> target_arch      = ${target_arch}"
echo "==> seeds            = ${#seeds[@]} packages"
if [[ "${mode}" == "grow" ]]; then
    echo "==> growing          = ${resolve_set[*]}"
fi

# The matching armored key MUST exist; this is the trust root
# and the one piece humans pin per release bump.
fedora_pubkey="${keys_dir}/fedora-${fedora_release}.asc"
if [[ ! -f "${fedora_pubkey}" ]]; then
    echo "error: ${fedora_pubkey} missing" >&2
    echo "       fetch the Fedora ${fedora_release} primary release key:" >&2
    echo "         curl -sSL https://fedoraproject.org/fedora.gpg | gpg --batch --import" >&2
    echo "         gpg --export --armor ${fedora_fingerprint} > ${fedora_pubkey}" >&2
    exit 1
fi

# Defense in depth: confirm the armored key's fingerprint matches
# the value pinned in bootstrap.toml.
key_fpr=$(gpg --show-keys --with-fingerprint --with-colons "${fedora_pubkey}" \
    | awk -F: '$1 == "fpr" { print $10; exit }')
if [[ "${key_fpr}" != "${fedora_fingerprint}" ]]; then
    echo "error: ${fedora_pubkey} fingerprint ${key_fpr}" >&2
    echo "       does not match bootstrap.toml fedora_fingerprint ${fedora_fingerprint}" >&2
    exit 1
fi

mkdir -p "${recipes_dir}" "${rpm_cache}"

# Resolve the closure via dnf5. Output: one https URL per line,
# pointing at whichever mirror the user's dnf config picked.
echo "==> resolving closure via dnf5"
url_list=$(mktemp)
trap 'rm -f "${url_list}"' EXIT

dnf5 download \
    --resolve --alldeps \
    --url --urlprotocol=https \
    --releasever="${fedora_release}" \
    --arch="${target_arch}" --arch=noarch \
    --setopt=install_weak_deps=False \
    --quiet \
    "${resolve_set[@]}" > "${url_list}"

url_count=$(wc -l < "${url_list}")
echo "==> resolved ${url_count} packages"

# Rewrite mirror URL to the canonical trust-root mirror. The
# upstream path under /fedora/linux/ is the same on every mirror.
sed -i "s|^https://[^/]*/fedora/linux|${mirror_base}|" "${url_list}"

# Index of recipe basenames written this run; used to delete
# stale recipes at the end.
keep_list=$(mktemp)
trap 'rm -f "${url_list}" "${keep_list}"' EXIT

while IFS= read -r url; do
    rpm_base="${url##*/}"
    # rpm_base looks like "<name>-<ver>-<rel>.<arch>.rpm".
    # Strip ".rpm", then split <arch> off the trailing field, then
    # split <release> off the new trailing field by the LAST dash.
    nvra="${rpm_base%.rpm}"
    arch="${nvra##*.}"
    nvr="${nvra%."${arch}"}"
    nv_release="${nvr##*-}"
    nv="${nvr%-"${nv_release}"}"
    name="${nv%-*}"
    version="${nv##*-}"

    recipe_path="${recipes_dir}/${name}.toml"

    # grow is additive only: an existing recipe is left untouched,
    # so no Fedora point-release drift is pulled in. Record it as
    # kept (so redo-style bookkeeping is consistent) and move on
    # without fetching or rewriting.
    if [[ "${mode}" == "grow" && -f "${recipe_path}" ]]; then
        echo "${name}.toml" >> "${keep_list}"
        continue
    fi

    cached="${rpm_cache}/${rpm_base}"
    if [[ ! -f "${cached}" ]]; then
        echo "==> fetching ${name}"
        curl -fsSL -o "${cached}.tmp" "${url}"
        mv -- "${cached}.tmp" "${cached}"
    fi

    sha256=$(sha256sum "${cached}" | awk '{print $1}')

    {
        printf '# Auto-generated by scripts/regen-closure.sh from bootstrap.toml.\n'
        printf '# Edit bootstrap.toml + rerun the script; do not hand-edit.\n\n'
        printf 'upstream_name      = "%s"\n' "${name}"
        printf 'upstream_version   = "%s-%s"\n' "${version}" "${nv_release}"
        printf 'upstream_url       = "%s"\n' "${url}"
        printf 'upstream_sha256    = "%s"\n' "${sha256}"
        printf 'upstream_signed_by = "%s"\n\n' "${fedora_fingerprint}"
        printf 'ur_name            = "%s"\n' "${name}"
        printf 'ur_version         = "%s"\n' "${version}"
        printf 'ur_release         = "stage0.1"\n'
        printf 'ur_arch            = "%s"\n' "${arch}"
    } > "${recipe_path}.tmp"

    if [[ -f "${recipe_path}" ]] && cmp -s "${recipe_path}" "${recipe_path}.tmp"; then
        rm -f "${recipe_path}.tmp"
    else
        mv -- "${recipe_path}.tmp" "${recipe_path}"
    fi
    echo "${name}.toml" >> "${keep_list}"
done < "${url_list}"

# grow: record the named packages in bootstrap.toml's seeds so a
# future redo resolves the same set. Only append names not already
# present.
if [[ "${mode}" == "grow" ]]; then
    for pkg in "${grow_pkgs[@]}"; do
        is_seed=0
        for seed in "${seeds[@]}"; do
            if [[ "${seed}" == "${pkg}" ]]; then
                is_seed=1
                break
            fi
        done
        if [[ "${is_seed}" -eq 0 ]]; then
            echo "==> adding seed ${pkg} to bootstrap.toml"
            append_seed "${pkg}"
        fi
    done
fi

# Delete stale recipes: anything in recipes/ that the new closure
# did not produce. redo only -- grow never removes a recipe (it
# resolves a partial closure and is additive by design).
LC_ALL=C sort -u "${keep_list}" -o "${keep_list}"
stale=0
if [[ "${mode}" == "redo" ]]; then
    while IFS= read -r base; do
        if ! grep -qxF "${base}" "${keep_list}"; then
            echo "==> removing stale ${base}"
            rm -f "${recipes_dir}/${base}"
            stale=$((stale + 1))
        fi
    done < <(find "${recipes_dir}" -maxdepth 1 -name '*.toml' -printf '%f\n' | LC_ALL=C sort)
fi

echo
echo "summary:"
echo "  mode:     ${mode}"
echo "  resolved: ${url_count}"
echo "  removed:  ${stale}"
echo "  recipes/: $(find "${recipes_dir}" -maxdepth 1 -name '*.toml' | wc -l)"
