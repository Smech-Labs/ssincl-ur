#!/bin/bash
# Convert a verified upstream RPM to a urlinux-format
# tar.zst + manifest + detached ed25519 signature. Called by
# scripts/build.sh once the RPM sha256 and GPG signature have been
# verified and SOURCE_DATE_EPOCH is set from the RPM BuildTime.
#
# Usage: ./scripts/convert-rpm.sh <rpm-path> <recipe-path> <out-dir>
#
# Manifest source of truth is the RPM header, not the extracted
# stage tree:
#
#   - FILEMODES / FILESIZES / FILEDIGESTS / FILELINKTOS / FILEFLAGS
#     are read once via `rpm -qp --qf '...'`. Per-file sha256 comes
#     from FILEDIGESTS; per-file mode from FILEMODES (lower 12 bits);
#     symlink targets from FILELINKTOS; ghost files (FILEFLAGS & 64)
#     are skipped (they are declared in the RPM but never packaged).
#
#   - The extracted stage tree is used ONLY to feed tar; the script
#     never sha256sums or stats files on disk, so RPMs with mode-0000
#     entries (e.g. setup's /etc/gshadow) convert without elevation.
#     A chmod -R u+rwX makes the stage tree readable so tar can
#     archive it regardless of the original owner-perm bits.
#
# Deterministic by construction:
#   - rpm2cpio is a pure transform of RPM payload bytes.
#   - tar: --sort=name --owner=0 --group=0 --numeric-owner
#          --mtime=@$SOURCE_DATE_EPOCH --format=pax
#          --pax-option=delete=atime,delete=ctime
#          --no-xattrs --no-acls --no-selinux
#          --hard-dereference
#     (pax instead of ustar to lift the 100-char hardlink-name limit
#     that ustar enforces; pax-option delete=atime,ctime keeps the
#     extended headers deterministic. --hard-dereference rewrites
#     each hardlink as a full regular entry; pkg-payload's manifest
#     model is regular+symlink+directory and has no Hardlink variant,
#     so hardlink tar entries would surface as type mismatches at
#     extraction time. Trading the small disk overhead for a simpler
#     wire format is the right call at the bootstrap layer.)
#   - Compression: `zstd --long -19` (fixed level).
#   - Manifest: [[files]] in LC_ALL=C path-sorted order.
#   - SOURCE_DATE_EPOCH is the RPM BuildTime header (set by caller).
#
# Output:
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.tar.zst
#   <urlinux_name>-<urlinux_version>-<urlinux_release>.<urlinux_arch>.manifest
#
# The .manifest is a pkg-format-compatible TOML manifest signed in
# place: the [signature] block carries a real 64-byte ed25519
# signature computed over the canonical bytes of the manifest with
# signature.value temporarily cleared, matching pkg-sign's
# signing_bytes protocol. scripts/sign-manifest.sh handles the
# canonicalization + injection.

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

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
component_dir="$(dirname "${script_dir}")"
keys_dir="${component_dir}/keys"

awk_get() {
    local key="$1" file="$2"
    awk -v key="${key}" '
        $0 ~ "^" key "[[:space:]]*=" {
            gsub(/.*=[[:space:]]*"|".*/, "")
            print
            exit
        }
    ' "${file}"
}

urlinux_name=$(awk_get urlinux_name "${recipe_path}")
urlinux_version=$(awk_get urlinux_version "${recipe_path}")
urlinux_release=$(awk_get urlinux_release "${recipe_path}")
urlinux_arch=$(awk_get urlinux_arch "${recipe_path}")

for field in urlinux_name urlinux_version urlinux_release urlinux_arch; do
    if [[ -z "${!field}" ]]; then
        echo "error: recipe ${recipe_path} missing ${field}" >&2
        exit 1
    fi
done

release_int="${urlinux_release#stage0.}"
if ! [[ "${release_int}" =~ ^[0-9]+$ ]]; then
    echo "error: cannot map urlinux_release='${urlinux_release}' to integer" >&2
    echo "       expected the form stage0.<N>" >&2
    exit 1
fi

artifact_base="${urlinux_name}-${urlinux_version}-${urlinux_release}.${urlinux_arch}"
payload_path="${out_dir}/${artifact_base}.tar.zst"
manifest_path="${out_dir}/${artifact_base}.manifest"

stage_dir=$(mktemp -d -p "${out_dir}" ".stage-${urlinux_name}.XXXXXX")
manifest_files=$(mktemp)
fixup_override=$(mktemp)
trap '
    chmod -R u+rwX "${stage_dir}" 2>/dev/null || true
    rm -rf "${stage_dir}"
    rm -f "${manifest_files}" "${manifest_files}.paths" "${fixup_override}"
' EXIT

# Confirm the RPM uses sha256 digests. rpm digest algos: 1=md5,
# 2=sha1, 8=sha256. Stage0 must be sha256 for the manifest contract.
digest_algo=$(rpm -qp --qf '%{FILEDIGESTALGO}' "${rpm_path}")
if [[ "${digest_algo}" != "8" ]]; then
    echo "error: ${rpm_path} uses FILEDIGESTALGO=${digest_algo}; expected 8 (sha256)" >&2
    exit 1
fi

echo "==> rpm2cpio -> ${stage_dir}"
(
    cd "${stage_dir}"
    rpm2cpio "${rpm_path}" | cpio -idm --quiet
)

# Make every entry under the stage tree readable by us so tar can
# archive it. Does NOT affect the manifest -- manifest modes come
# from the RPM header below.
chmod -R u+rwX "${stage_dir}" 2>/dev/null || true

# UsrMerge normalization. Fedora's RPM headers still list a handful of
# runtime files under the merge-symlink prefixes (/bin, /sbin, /lib,
# /lib64) -- e.g. libgcc's libgcc_s.so.1 at /lib64. On a /usr-native
# target those paths collide with the `filesystem` package's
# `lib64 -> usr/lib64` (etc.) symlinks: pkg-payload's extractor refuses
# to write *through* a symlinked path component, and autobuilder-core
# rejects any package that lands on a merge symlink. Relocate every such
# tree under /usr/<m>/ so stage0 packages are usr-merge-native. Only
# REAL dirs are moved; a `! -L` guard preserves the merge symlinks
# themselves (the `filesystem` package ships /lib64 etc. AS symlinks).
# The manifest awk below applies the identical /usr prefix to each
# [[files]] path, so payload and manifest stay byte-consistent. Symlink
# *targets* are left verbatim: with the merge symlinks present at
# runtime, a relative or merge-dir-absolute target resolves to the same
# file, and the extractor never traverses a target.
for m in bin sbin lib lib64; do
    if [[ -d "${stage_dir}/${m}" && ! -L "${stage_dir}/${m}" ]]; then
        mkdir -p "${stage_dir}/usr/${m}"
        cp -a "${stage_dir}/${m}/." "${stage_dir}/usr/${m}/"
        rm -rf "${stage_dir}/${m}"
    fi
done

# Stage0 fixups. A few Fedora runtime helpers assume a package
# stage0 deliberately omits is co-installed and break otherwise.
# Each fixup is content-pattern driven (not pinned to a release or
# arch), so a fedora_release bump does not silently reintroduce the
# breakage. A modified file's path -> "sha256 size" is appended to
# fixup_override; the manifest awk below prefers those over the
# RPM-header digest so the [[files]] entry matches the rewritten
# payload byte-for-byte.
: > "${fixup_override}"
note_fixup() {
    local rel="$1" abs="/$1"
    printf '%s\t%s\t%s\n' \
        "${abs}" \
        "$(sha256sum "${stage_dir}/${rel}" | awk '{print $1}')" \
        "$(stat -c '%s' "${stage_dir}/${rel}")" \
        >> "${fixup_override}"
    echo "==> stage0 fixup: rewrote ${abs}"
}

# pkgconf-pkg-config ships /usr/bin/pkg-config as a multilib wrapper
# that derives the target triple via `rpm --eval` and execs
# /usr/bin/<triple>-pkg-config. stage0 has no rpm, so the triple
# comes out empty and the exec fails. The per-triple wrapper it
# dispatches to is shipped in the same package and needs no rpm, so
# bake the triple in. Derive it from the <triple>-pkg-config sibling
# actually present rather than hardcoding -- keeps the fixup arch-
# and release-independent.
pc_wrapper="${stage_dir}/usr/bin/pkg-config"
if [[ -f "${pc_wrapper}" ]] && grep -q 'rpm --eval' "${pc_wrapper}"; then
    triple=""
    for sib in "${stage_dir}"/usr/bin/*-pkg-config; do
        base=$(basename "${sib}")
        [[ "${base}" == "pkg-config" ]] && continue
        triple="${base%-pkg-config}"
        break
    done
    if [[ -z "${triple}" ]]; then
        echo "error: pkg-config wrapper calls 'rpm --eval' but no <triple>-pkg-config sibling exists to derive the platform from" >&2
        exit 1
    fi
    # `c\` swaps the whole matched line, so reflowed whitespace in a
    # future Fedora release still matches the 'rpm --eval' address.
    sed -i "/rpm --eval/c\\TARGET_PLATFORM=\"${triple}\"" "${pc_wrapper}"
    note_fixup "usr/bin/pkg-config"
fi

# Fedora's binutils ships /usr/bin/ld as the gold linker (a real
# binary), with the bfd linker alongside at /usr/bin/ld.bfd. The Linux
# kernel's Kconfig hard-rejects gold ("not capable of linking the kernel
# proper"), and urlinux-native binutils defaults /usr/bin/ld to bfd.
# Repoint the stage0 default ld at the bfd sibling so the seed toolchain
# matches the native one. Content-pattern driven -- fires only when ld
# is gold and a bfd sibling is present -- so a fedora_release bump cannot
# silently reintroduce gold-as-default.
ld_path="${stage_dir}/usr/bin/ld"
if [[ -f "${ld_path}" && -f "${stage_dir}/usr/bin/ld.bfd" ]] \
    && grep -qa 'GNU gold' "${ld_path}"; then
    cp -f --preserve=mode "${stage_dir}/usr/bin/ld.bfd" "${ld_path}"
    note_fixup "usr/bin/ld"
fi

# License pulled from RPM header. Most fc43 packages already use
# uppercase SPDX boolean keywords (AND/OR/WITH); a handful (the
# gettext family at least) ship lowercase "and"/"or"/"with" which
# pkg-format's SPDX parser rejects. Uppercase only standalone
# keywords -- the surrounding ( | |^|$|) anchors avoid touching
# substrings like "or" inside "GPL-3.0-or-later". Anything more
# subtle is autobuilder-license's job downstream.
spdx=$(rpm -qp --qf '%{LICENSE}' "${rpm_path}" \
    | sed -E 's/(^| |\()(and|or|with)([ )]|$)/\1\U\2\E\3/g')
if [[ -z "${spdx}" || "${spdx}" == "(none)" ]]; then
    echo "error: RPM has no LICENSE header: ${rpm_path}" >&2
    exit 1
fi

# Pull the authoritative file table from the RPM header. Tab-
# separated columns: path, mode (decimal, includes type bits),
# size, linkto, sha256, flags (decimal). Awk strips the FILEFLAGS &
# 64 (GHOST) rows, sorts the rest by path, and writes both the
# manifest [[files]] body and the tar --files-from list.
#
# Zero-file packages are legitimate: a handful of Fedora RPMs
# (e.g. fedora-release, glibc-minimal-langpack) ship no payload
# and exist only to anchor virtual Provides: in the dep graph.
# Pre-create both outputs so awk writing zero rows is not an error.
: > "${manifest_files}"
: > "${manifest_files}.paths"

rpm -qp --qf '[%{FILENAMES}\t%{FILEMODES}\t%{FILESIZES}\t%{FILELINKTOS}\t%{FILEDIGESTS}\t%{FILEFLAGS}\n]' "${rpm_path}" \
    | LC_ALL=C awk -F'\t' -v manifest="${manifest_files}" -v paths="${manifest_files}.paths" -v override="${fixup_override}" '
        BEGIN {
            while ((getline line < override) > 0) {
                if (split(line, o, "\t") >= 3) {
                    ov_sha[o[1]]  = o[2]
                    ov_size[o[1]] = o[3]
                }
            }
            close(override)
        }
        function fail(msg) {
            printf("error: %s\n", msg) > "/dev/stderr"
            exit_code = 1
            exit 1
        }
        {
            path  = $1
            mode  = $2 + 0
            size  = $3 + 0
            link  = $4
            sha   = $5
            flags = $6 + 0
            if (and(flags, 64)) next                       # GHOST
            if (path == "") fail("empty FILENAMES entry")
            if (path !~ /^\//) fail("non-absolute path: " path)
            # UsrMerge: relocate merge-dir files under /usr so no
            # [[files]] path lands on a filesystem-package merge symlink
            # (lib64/lib/bin/sbin -> usr/...). Mirrors the physical
            # relocation done to the payload tree above. Applied before
            # sort so [[files]] stays path-sorted by final location;
            # symlink targets are untouched.
            if (path ~ /^\/(bin|sbin|lib|lib64)\//) path = "/usr" path
            records[++n] = path "\t" mode "\t" size "\t" link "\t" sha
            paths_arr[n] = path
        }
        END {
            if (exit_code) exit exit_code
            asort(paths_arr, sorted)
            # Build a path -> record map for ordered emit.
            for (i = 1; i <= n; i++) {
                split(records[i], fields, "\t")
                by_path[fields[1]] = records[i]
            }
            for (i = 1; i <= n; i++) {
                rec = by_path[sorted[i]]
                split(rec, f, "\t")
                path = f[1]; mode = f[2] + 0; size = f[3] + 0
                link = f[4]; sha = f[5]
                perms = mode % 4096        # mode & 07777
                type_bits = int(mode / 4096) * 4096
                # 0o040000=16384 dir, 0o100000=32768 reg, 0o120000=40960 link
                if (type_bits == 16384) {
                    kind = "directory"
                } else if (type_bits == 32768) {
                    kind = "regular"
                } else if (type_bits == 40960) {
                    kind = "symlink"
                } else {
                    fail(sprintf("unsupported file type 0%o at %s", type_bits, path))
                }
                # tar --files-from wants relative paths (without leading /).
                rel = substr(path, 2)
                print rel >> paths
                printf("[[files]]\n") >> manifest
                printf("path   = \"%s\"\n", path) >> manifest
                printf("type   = \"%s\"\n", kind) >> manifest
                if (kind == "symlink") {
                    printf("target = \"%s\"\n", link) >> manifest
                } else {
                    printf("mode   = \"%04o\"\n", perms) >> manifest
                    if (kind == "regular") {
                        out_sha  = (path in ov_sha)  ? ov_sha[path]  : sha
                        out_size = (path in ov_size) ? ov_size[path] : size
                        printf("sha256 = \"%s\"\n", out_sha) >> manifest
                        printf("size   = %d\n", out_size) >> manifest
                    }
                }
                printf("\n") >> manifest
            }
            close(manifest); close(paths)
        }
    '

echo "==> tar + zstd -> ${payload_path}"
(
    cd "${stage_dir}"
    LC_ALL=C tar \
        --sort=name \
        --owner=0 --group=0 --numeric-owner \
        --mtime="@${SOURCE_DATE_EPOCH}" \
        --format=pax \
        --pax-option=delete=atime,delete=ctime \
        --no-xattrs --no-acls --no-selinux \
        --no-recursion \
        --hard-dereference \
        --files-from "${manifest_files}.paths" \
        --create
) | zstd --quiet --long -19 -o "${payload_path}.tmp"
mv -- "${payload_path}.tmp" "${payload_path}"

payload_sha=$(sha256sum "${payload_path}" | awk '{print $1}')
payload_size=$(stat -c '%s' "${payload_path}")

pubkey_hex=$(openssl pkey -in "${keys_dir}/id_ed25519.pub" -pubin -outform DER \
    | tail -c 32 | xxd -p -c 64)
if [[ ${#pubkey_hex} -ne 64 ]]; then
    echo "error: could not extract 32-byte ed25519 public key from ${keys_dir}/id_ed25519.pub" >&2
    exit 1
fi

echo "==> manifest -> ${manifest_path}"
{
    printf '[package]\n'
    printf 'name    = "%s"\n' "${urlinux_name}"
    printf 'subpkg  = "main"\n'
    printf 'version = "%s"\n' "${urlinux_version}"
    printf 'release = %s\n' "${release_int}"
    printf 'arch    = "%s"\n' "${urlinux_arch}"
    printf '\n'
    printf '[payload]\n'
    printf 'sha256    = "%s"\n' "${payload_sha}"
    printf 'size      = %s\n' "${payload_size}"
    printf 'algorithm = "tar.zst"\n'
    printf '\n'
    printf '[deps.requires]\n\n'
    printf '[deps.provides]\n\n'
    printf '[deps.conflicts]\n\n'
    printf '[multi-installable]\n'
    printf 'enabled = false\n\n'
    printf '[drops.sysusers]\n\n'
    printf '[drops.tmpfiles]\n\n'
    printf '[drops.preset]\n\n'
    printf '[license]\n'
    printf 'spdx  = "%s"\n' "${spdx}"
    printf 'files = []\n\n'
    cat "${manifest_files}"
    printf '[signature]\n'
    printf 'algorithm  = "ed25519"\n'
    printf 'public_key = "%s"\n' "${pubkey_hex}"
    printf 'value      = "%s"\n' "$(printf '00%.0s' {1..64})"
} > "${manifest_path}.tmp"
mv -- "${manifest_path}.tmp" "${manifest_path}"

echo "==> signing manifest in place (pkg-sign canonical-bytes protocol)"
"${script_dir}/sign-manifest.sh" "${manifest_path}"

manifest_sha=$(sha256sum "${manifest_path}" | awk '{print $1}')
manifest_size=$(stat -c '%s' "${manifest_path}")
echo
echo "artifact:     ${artifact_base}"
echo "payload:      ${payload_path}"
echo "  sha256:     ${payload_sha}"
echo "  size_bytes: ${payload_size}"
echo "manifest:     ${manifest_path}"
echo "  sha256:     ${manifest_sha}"
echo "  size_bytes: ${manifest_size}"
