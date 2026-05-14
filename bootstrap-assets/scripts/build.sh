#!/bin/bash
# Build a stage0 urlinux-format package from a pinned upstream Fedora
# RPM by transformational conversion (no compile step).
#
# Usage: ./scripts/build.sh <recipe-name>
#
# Where <recipe-name> matches recipes/<recipe-name>.toml.
#
# Pipeline:
#   1. Load recipes/<name>.toml.
#   2. Fetch upstream RPM into .rpm-cache/ if absent.
#   3. Verify sha256 against upstream_sha256.
#   4. Verify GPG signature against the Fedora release key whose
#      fingerprint is pinned in the recipe and below.
#   5. SOURCE_DATE_EPOCH := rpm BuildTime header.
#   6. rpm2cpio | cpio -id into a staging tree; record per-file
#      sha256 in sorted order; synthesize urlinux manifest from
#      file list.
#   7. tar (deterministic options) + zstd --long -19 -> tar.zst.
#   8. Sign manifest with keys/id_ed25519.
#   9. Write out/<name>-<urlinux_version>-<urlinux_release>.<arch>.tar.zst
#      and the matching .manifest file.
#
# Output is byte-identical across builders for a fixed recipe +
# fixed upstream RPM. The N-times-byte-identical CI gate applies.
#
# See ../docs/design/build-assets.md for the lifecycle.

set -euo pipefail

# Fedora 43 primary release-key fingerprint. The maintainer must
# replace this placeholder with the real fingerprint from
# https://fedoraproject.org/security/ before the first conversion is
# trusted. scripts/build.sh refuses to run while this placeholder is
# present.
FEDORA_43_FINGERPRINT="FILLME-FEDORA-43-FINGERPRINT"

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <recipe-name>" >&2
    exit 2
fi

recipe_name="$1"

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
recipes_dir="${component_dir}/recipes"
out_dir="${component_dir}/out"
keys_dir="${component_dir}/keys"
rpm_cache="${component_dir}/.rpm-cache"

recipe_path="${recipes_dir}/${recipe_name}.toml"
if [[ ! -f "${recipe_path}" ]]; then
    echo "error: recipe not found: ${recipe_path}" >&2
    exit 1
fi

if [[ "${FEDORA_43_FINGERPRINT}" == FILLME-* ]]; then
    echo "error: Fedora 43 release-key fingerprint is still the placeholder." >&2
    echo "       Edit FEDORA_43_FINGERPRINT in $0 with the value from" >&2
    echo "       https://fedoraproject.org/security/ before running a conversion." >&2
    exit 1
fi

if [[ ! -f "${keys_dir}/id_ed25519" || ! -f "${keys_dir}/id_ed25519.pub" ]]; then
    echo "error: stage0 signing keypair missing under ${keys_dir}/" >&2
    echo "       Generate one per ${keys_dir}/README.md." >&2
    exit 1
fi

# TODO(implementing): replace this stub with the full pipeline.
# The shape is intentionally pinned by the comment block above;
# implementation lands during the scaffolded -> implementing phase
# transition, gated on at least one full end-to-end run plus
# pkg-format manifest acceptance.
echo "bootstrap-assets/scripts/build.sh: not yet implemented" >&2
echo "  recipe       = ${recipe_path}" >&2
echo "  out_dir      = ${out_dir}" >&2
echo "  rpm_cache    = ${rpm_cache}" >&2
echo "  fingerprint  = ${FEDORA_43_FINGERPRINT}" >&2
exit 99
