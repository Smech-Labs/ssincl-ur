#!/bin/bash
# Replace the [signature].value placeholder in a manifest with the
# real ed25519 signature, computed over the same canonical bytes
# that pkg-sign::verify will hash on the consumer side.
#
# Usage: ./scripts/sign-manifest.sh <manifest-path>
#
# The signing protocol matches pkg-sign::signing_bytes verbatim,
# but inverted to work without re-implementing canonical_bytes in
# shell. pkg-format's parser rejects an empty signature.value
# ("expected 128 lowercase hex characters"), so we cannot parse a
# pre-cleared manifest. Instead:
#
#   1. Canonicalize the manifest AS WRITTEN (value = "0..0", 128 zeros).
#   2. sed-replace the canonical `value = "<hex>"` line with
#      `value = ""` to produce the signing bytes -- this matches
#      what pkg-sign::verify computes on the consumer side
#      (parses, clears value, canonicalizes).
#   3. Ed25519-sign those signing bytes with keys/id_ed25519
#      (PKCS#8 PEM).
#   4. Hex-encode the 64-byte signature.
#   5. Rewrite the original manifest's value line with the hex.
#
# Step 2 is sound only as long as pkg-format::canonical_bytes
# emits the value field on its own line in the form
# `value = "<hex>"` with a single space around `=` and no leading
# indent. The self-test at the bottom of this script proves this
# round-trip: it re-canonicalizes the signed manifest, clears value
# the same way, and verifies with openssl. Drift in the canonical
# emission format will fail the self-test loudly.
#
# Performance: dump_canonical is built once (incremental cargo
# check is fast on warm trees) and the path is cached in
# URLINUX_DUMP_CANONICAL so scripts/build-all.sh's ~200 calls
# do not pay the cargo overhead per invocation.

set -euo pipefail

if [[ $# -ne 1 ]]; then
    echo "usage: $0 <manifest-path>" >&2
    exit 2
fi

manifest_path="$1"
if [[ ! -f "${manifest_path}" ]]; then
    echo "error: not a file: ${manifest_path}" >&2
    exit 1
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
workspace_root="$(cd "${component_dir}/.." && pwd)"
keys_dir="${component_dir}/keys"

if [[ ! -f "${keys_dir}/id_ed25519" || ! -f "${keys_dir}/id_ed25519.pub" ]]; then
    echo "error: stage0 signing keypair missing under ${keys_dir}/" >&2
    exit 1
fi

# Build (or reuse a built) dump_canonical. Cargo's incremental
# check is cheap when nothing changed; the URLINUX_DUMP_CANONICAL
# escape hatch lets build-all.sh build once and skip the per-call
# overhead for the remaining 205 packages.
if [[ -n "${URLINUX_DUMP_CANONICAL:-}" && -x "${URLINUX_DUMP_CANONICAL}" ]]; then
    dump_canonical="${URLINUX_DUMP_CANONICAL}"
else
    cargo build --quiet --manifest-path "${workspace_root}/Cargo.toml" \
        -p pkg-format --example dump_canonical
    dump_canonical="${workspace_root}/target/debug/examples/dump_canonical"
    if [[ ! -x "${dump_canonical}" ]]; then
        echo "error: dump_canonical not built at ${dump_canonical}" >&2
        exit 1
    fi
fi

tmpdir=$(mktemp -d)
trap 'rm -rf "${tmpdir}"' EXIT

# Step 1+2: canonicalize the manifest as written (value = "0..0",
# 128 zeros), then sed-replace that canonical `value = "<hex>"`
# line with `value = ""` to produce the signing bytes. This
# matches what pkg-sign::verify computes on the consumer side.
canon_full="${tmpdir}/canon-full.bin"
"${dump_canonical}" "${manifest_path}" > "${canon_full}"

canon="${tmpdir}/canon-presign.bin"
sed -E 's/^value = "[0-9a-f]+"$/value = ""/' "${canon_full}" > "${canon}"

if ! grep -q '^value = ""$' "${canon}"; then
    echo "error: canonical-bytes sed produced no 'value = \"\"' line." >&2
    echo "       pkg-format canonical_bytes emission may have drifted." >&2
    exit 1
fi

# Step 3 + 4: sign and hex-encode.
sig_bin="${tmpdir}/sig.bin"
openssl pkeyutl -sign -inkey "${keys_dir}/id_ed25519" -rawin \
    -in "${canon}" -out "${sig_bin}"

sig_hex=$(xxd -p -c 256 "${sig_bin}")
if [[ ${#sig_hex} -ne 128 ]]; then
    echo "error: unexpected ed25519 signature length: ${#sig_hex} hex chars (want 128)" >&2
    exit 1
fi

# Step 5: inject the real value into the manifest. Atomic rename.
out_tmp="${tmpdir}/signed.toml"
sed -E "s|^(value      = )\"[0-9a-f]*\"$|\1\"${sig_hex}\"|" \
    "${manifest_path}" > "${out_tmp}"

if ! grep -q "^value      = \"${sig_hex}\"$" "${out_tmp}"; then
    echo "error: signature injection failed; manifest unchanged" >&2
    exit 1
fi

mv -- "${out_tmp}" "${manifest_path}"

# Self-test: re-derive the signing bytes from the now-signed
# manifest (canonicalize -> sed value -> "") and openssl-verify.
# This proves the round trip matches pkg-sign::verify's protocol:
#
#   - On the consumer side, pkg-sign clears the parsed manifest's
#     signature.value to "" and calls pkg_format::canonical_bytes.
#     Our sed on canonical output produces the same byte sequence
#     as long as canonical_bytes emits empty strings as `value = ""`
#     and orders/spaces fields deterministically.
#
#   - The verify step here uses openssl pkeyutl, the same crypto as
#     ed25519-dalek (RFC 8032 ed25519). Mismatch in either the
#     canonical bytes or the signature itself fails this step
#     loudly.
verify_canon_full="${tmpdir}/verify-canon-full.bin"
"${dump_canonical}" "${manifest_path}" > "${verify_canon_full}"
verify_canon="${tmpdir}/verify-canon.bin"
sed -E 's/^value = "[0-9a-f]+"$/value = ""/' "${verify_canon_full}" > "${verify_canon}"
if ! cmp -s "${canon}" "${verify_canon}"; then
    echo "error: signing bytes diverge after value injection" >&2
    echo "       (canonical form unstable across the sed rewrite -- bug)" >&2
    exit 1
fi
if ! openssl pkeyutl -verify -pubin -inkey "${keys_dir}/id_ed25519.pub" \
        -rawin -in "${verify_canon}" -sigfile "${sig_bin}" >/dev/null 2>&1; then
    echo "error: self-test verify failed for ${manifest_path}" >&2
    exit 1
fi
