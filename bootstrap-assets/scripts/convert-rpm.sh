#!/bin/bash
# Convert a single verified upstream RPM to a urlinux-format
# tar.zst + manifest. Called by scripts/build.sh once the RPM
# has been fetched and its sha256 + GPG signature verified.
#
# Usage: ./scripts/convert-rpm.sh <rpm-path> <recipe-path> <out-dir>
#
# Deterministic by construction:
#   - rpm2cpio is a pure transform of RPM payload bytes.
#   - cpio extraction is followed by re-archival with
#     `tar --sort=name --owner=0 --group=0 --numeric-owner
#          --mtime=@$SOURCE_DATE_EPOCH`.
#   - Compression: `zstd --long -19` (fixed level).
#   - Manifest: file list sorted by path; per-file sha256 in that order.
#   - SOURCE_DATE_EPOCH is the RPM BuildTime header (set by caller).
#
# Output naming:
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.tar.zst
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.manifest

set -euo pipefail

if [[ $# -ne 3 ]]; then
    echo "usage: $0 <rpm-path> <recipe-path> <out-dir>" >&2
    exit 2
fi

rpm_path="$1"
recipe_path="$2"
out_dir="$3"

for arg in "${rpm_path}" "${recipe_path}"; do
    if [[ ! -f "${arg}" ]]; then
        echo "error: not a file: ${arg}" >&2
        exit 1
    fi
done

if [[ -z "${SOURCE_DATE_EPOCH:-}" ]]; then
    echo "error: SOURCE_DATE_EPOCH must be set by the caller" >&2
    exit 1
fi

# TODO(implementing): implement the conversion. The shape is locked
# by the comment block above. Lands with the scaffolded ->
# implementing transition.
echo "bootstrap-assets/scripts/convert-rpm.sh: not yet implemented" >&2
echo "  rpm                 = ${rpm_path}" >&2
echo "  recipe              = ${recipe_path}" >&2
echo "  out_dir             = ${out_dir}" >&2
echo "  SOURCE_DATE_EPOCH   = ${SOURCE_DATE_EPOCH}" >&2
exit 99
