#!/bin/bash
# Queue the stage1 upstream package set as ready-to-go seeds -- SELF-CONTAINED.
#
# Every recipe's url + sha256 + version + license + description is embedded in
# the SEED_DATA table at the foot of this script, so it runs on any machine
# with just the `designer` binary -- no dev recipe registry needed. For each
# row it runs `designer add-seed <data-dir> <closure> <name> --from-url ...`,
# which fetches + verifies the tarball and writes a stub recipe at seed time
# (no upstream-resolver pass needed).
#
# The three intree floor recipes (filesystem / os-release / sysusers) have no
# upstream URL and are NOT in this table; seed them with `make seed-recipes`.
#
# To regenerate the table after dev recipes change, from the workspace root:
#   tomlval() { grep -m1 "^[[:space:]]*$2[[:space:]]*=" "$1" | sed -e 's/^[^=]*=[[:space:]]*//' -e 's/^"//' -e 's/"$//'; }
#   for d in data/recipes/dev/recipes/*/; do n=$(basename "$d"); [ -f "$d/recipe.toml" ] || continue
#     u=$(tomlval "$d/sources.toml" url); [ -n "$u" ] || continue
#     printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$(tomlval "$d/recipe.toml" version)" \
#       "$(tomlval "$d/recipe.toml" license_hint)" "$(tomlval "$d/sources.toml" sha256)" \
#       "$u" "$(tomlval "$d/recipe.toml" description)"; done | sort
# and paste the output between the SEED_DATA markers (tab-separated:
# name <TAB> version <TAB> license <TAB> sha256 <TAB> url <TAB> description).
#
# Overridable via env: DESIGNER (data dir), CLOSURE, DESIGNER_BIN.
# Idempotent: names already in the closure are skipped (needs sqlite3), so
# re-runs neither re-fetch tarballs nor duplicate targets.

set -u

DESIGNER="${DESIGNER:-data/designer}"
CLOSURE="${CLOSURE:-stage1}"
if [ -z "${DESIGNER_BIN:-}" ]; then
    for c in target/debug/designer target/release/designer designer; do
        command -v "$c" >/dev/null 2>&1 && { DESIGNER_BIN="$c"; break; }
    done
    DESIGNER_BIN="${DESIGNER_BIN:-designer}"
fi
command -v "$DESIGNER_BIN" >/dev/null 2>&1 || { echo "error: designer binary not found ($DESIGNER_BIN) -- run 'make build' or set DESIGNER_BIN" >&2; exit 1; }

existing=""
if command -v sqlite3 >/dev/null 2>&1 && [ -f "$DESIGNER/journal.sqlite" ]; then
    existing="$(sqlite3 "$DESIGNER/journal.sqlite" \
        "SELECT t.name FROM targets t JOIN closures c ON t.closure_id = c.id WHERE c.name = '$CLOSURE';" 2>/dev/null || true)"
fi

added=0
present=0
failed=0
while IFS=$'\t' read -r name version license sha url description <&3; do
    case "$name" in ''|'#'*) continue;; esac
    if printf '%s\n' "$existing" | grep -qxF "$name"; then
        present=$((present + 1))
        continue
    fi
    echo "  + $name ($version) <- $url"
    if "$DESIGNER_BIN" add-seed "$DESIGNER" "$CLOSURE" "$name" \
        --from-url "$url" --sha256 "$sha" --version "$version" \
        --license "$license" --description "$description" </dev/null; then
        added=$((added + 1))
    else
        echo "  ! $name: add-seed failed" >&2
        failed=$((failed + 1))
    fi
done 3<<'SEED_DATA'
acl	2.3.2	GPL-2.0-or-later AND LGPL-2.1-or-later	97203a72cae99ab89a067fe2210c1cbf052bc492b479eca7d226d9830883b0bd	https://download.savannah.nongnu.org/releases/acl/acl-2.3.2.tar.xz	Access control list utilities (getfacl/setfacl) and libacl, from the Linux XFS/attr project.
attr	2.5.2	GPL-2.0-or-later AND LGPL-2.1-or-later	f2e97b0ab7ce293681ab701915766190d607a1dba7fae8a718138150b700a70b	https://download.savannah.nongnu.org/releases/attr/attr-2.5.2.tar.xz	Extended attribute utilities (getfattr/setfattr) and libattr, from the Linux XFS/attr project.
bash	5.3	GPL-3.0-or-later	0d5cd86965f869a26cf64f4b71be7b96f90a3ba8b3d74e27e8e9d9d5550f31ba	https://ftp.gnu.org/gnu/bash/bash-5.3.tar.gz	canonical GNU release of bash
binutils	2.45	GPL-3.0-or-later	c50c0e7f9cb188980e2cc97e4537626b1672441815587f1eab69d2a1bfbef5d2	https://ftp.gnu.org/gnu/binutils/binutils-2.45.tar.xz	canonical GNU release of binutils
bison	3.8.2	GPL-3.0-or-later	9bba0214ccf7f1079c5d59210045227bcf619519840ebfa80cd3849cff5a5bf2	https://ftp.gnu.org/gnu/bison/bison-3.8.2.tar.xz	canonical GNU release of bison
bzip2	1.0.8	bzip2-1.0.6	ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269	https://sourceware.org/pub/bzip2/bzip2-1.0.8.tar.gz	canonical sourceware release of bzip2
coreutils	9.7	GPL-3.0-or-later	e8bb26ad0293f9b5a1fc43fb42ba970e312c66ce92c1b0b16713d7500db251bf	https://ftp.gnu.org/gnu/coreutils/coreutils-9.7.tar.xz	canonical GNU release of coreutils
dbus	1.16.2	AFL-2.1 OR GPL-2.0-or-later	0ba2a1a4b16afe7bceb2c07e9ce99a8c2c3508e5dec290dbb643384bd6beb7e2	https://dbus.freedesktop.org/releases/dbus/dbus-1.16.2.tar.xz	D-Bus message bus system -- libdbus, dbus-daemon, dbus-launch
diffutils	3.12	GPL-3.0-or-later	7c8b7f9fc8609141fdea9cece85249d308624391ff61dedaf528fcb337727dfd	https://ftp.gnu.org/gnu/diffutils/diffutils-3.12.tar.xz	canonical GNU release of diffutils
elfutils	0.190	GPL-3.0-or-later AND (GPL-2.0-or-later OR LGPL-3.0-or-later)	8e00a3a9b5f04bc1dc273ae86281d2d26ed412020b391ffcc23198f10231d692	https://sourceware.org/elfutils/ftp/0.190/elfutils-0.190.tar.bz2	canonical sourceware.org release of elfutils (eu-strip, libelf/libdw)
expat	2.8.1	MIT	10b195ee78160a908388180a8fe3603d4e9a12f4755fbf5f3816b23a9d750da0	https://github.com/libexpat/libexpat/releases/download/R_2_8_1/expat-2.8.1.tar.xz	canonical GitHub release asset of expat (sha256 cross-checked against maintainer GPG signature)
file	5.47	BSD-2-Clause	45672fec165cb4cc1358a2d76b5d57d22876dcb97ab169427ac385cbe1d5597a	https://astron.com/pub/file/file-5.47.tar.gz	canonical astron.com release of file
findutils	4.10.0	GPL-3.0-or-later	1387e0b67ff247d2abde998f90dfbf70c1491391a59ddfecb8ae698789f0a4f5	https://ftp.gnu.org/gnu/findutils/findutils-4.10.0.tar.xz	canonical GNU release of findutils
flex	2.6.4	BSD-2-Clause AND LGPL-2.0-or-later	e87aae032bf07c26f85ac0ed3250998c37621d95f8bd748b31f15b33c45ee995	https://github.com/westes/flex/releases/download/v2.6.4/flex-2.6.4.tar.gz	canonical GitHub release asset of flex (sha256 cross-checked against maintainer GPG signature)
gawk	5.4.0	GPL-3.0-or-later	3dd430f0cd3b4428c6c3f6afc021b9cd3c1f8c93f7a688dc268ca428a90b4ac1	https://ftp.gnu.org/gnu/gawk/gawk-5.4.0.tar.xz	canonical GNU release of gawk
gcc	15.2.0	GPL-3.0-or-later WITH GCC-exception-3.1	438fd996826b0c82485a29da03a72d71d6e3541a83ec702df4271f6fe025d24e	https://ftp.gnu.org/gnu/gcc/gcc-15.2.0/gcc-15.2.0.tar.xz	canonical GNU release of gcc
gettext	0.26	GPL-3.0-or-later	d1fb86e260cfe7da6031f94d2e44c0da55903dbae0a2fa0fae78c91ae1b56f00	https://ftp.gnu.org/gnu/gettext/gettext-0.26.tar.xz	GNU gettext -- internationalization (i18n) and localization (l10n) library and tools
glibc	2.42	GPL-2.0-or-later AND LGPL-2.1-or-later AND BSD-3-Clause	d4468d3e3267068c1b0623ca6424aac9a28766df774c8d8fb4978127fca7125a	https://ftp.gnu.org/gnu/glibc/glibc-2.42.tar.gz	GNU C Library -- C runtime + dynamic linker, the foundation of every userland binary
gmp	6.3.0	LGPL-3.0-or-later OR GPL-2.0-or-later	a3c2b80201b89e68616f4ad30bc66aee4927c3ce50e33929ca819d5c43538898	https://ftp.gnu.org/gnu/gmp/gmp-6.3.0.tar.xz	canonical GNU release of gmp
grep	3.12	GPL-3.0-or-later	2649b27c0e90e632eadcd757be06c6e9a4f48d941de51e7c0f83ff76408a07b9	https://ftp.gnu.org/gnu/grep/grep-3.12.tar.xz	canonical GNU release of grep
gzip	1.14	GPL-3.0-or-later	01a7b881bd220bfdf615f97b8718f80bdfd3f6add385b993dcf6efd14e8c0ac6	https://ftp.gnu.org/gnu/gzip/gzip-1.14.tar.xz	canonical GNU release of gzip
iana-etc	20260511	MIT	3079eadb6d52f5f80c311370e6b3ac01864dd223de4213fbc033ead6c3a0de04	https://github.com/Mic92/iana-etc/releases/download/20260511/iana-etc-20260511.tar.gz	IANA registered services and protocols (/etc/services and /etc/protocols)
isl	0.27	MIT	6d8babb59e7b672e8cb7870e874f3f7b813b6e00e6af3f8b04f7579965643d5c	https://libisl.sourceforge.io/isl-0.27.tar.xz	canonical sourceforge release of isl (Integer Set Library)
kbd	2.9.0	GPL-2.0-or-later	fb3197f17a99eb44d22a3a1a71f755f9622dd963e66acfdea1a45120951b02ed	https://www.kernel.org/pub/linux/utils/kbd/kbd-2.9.0.tar.xz	Linux console keyboard utilities and keymaps (loadkeys, setfont, vlock, etc.)
kernel-headers	6.12.90	GPL-2.0-only WITH Linux-syscall-note	83b987ded8d8bd4a40f788c11cd3c0b5383628b3c895dfc354547ee532c1f81a	https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-6.12.90.tar.gz	Linux kernel UAPI headers under /usr/include
kmod	34.2	LGPL-2.1-or-later	5a5d5073070cc7e0c7a7a3c6ec2a0e1780850c8b47b3e3892226b93ffcb9cb54	https://www.kernel.org/pub/linux/utils/kernel/kmod/kmod-34.2.tar.xz	Linux kernel module loading utilities (modprobe, insmod, rmmod, depmod, lsmod)
libcap	2.78	GPL-2.0-only	0d621e562fd932ccf67b9660fb018e468a683d7b827541df27813228c996bb11	https://www.kernel.org/pub/linux/libs/security/linux-privs/libcap2/libcap-2.78.tar.xz	POSIX 1003.1e capabilities library + setcap / getcap / capsh tools
libxcrypt	4.5.2	(0BSD AND BSD-2-Clause AND BSD-3-Clause AND CC0-1.0 AND LGPL-2.1-or-later)	71513a31c01a428bccd5367a32fd95f115d6dac50fb5b60c779d5c7942aec071	https://github.com/besser82/libxcrypt/releases/download/v4.5.2/libxcrypt-4.5.2.tar.xz	canonical libxcrypt release tarball from upstream besser82/libxcrypt
m4	1.4.19	GPL-3.0-or-later	3be4a26d825ffdfda52a56fc43246456989a3630093cced3fbddf4771ee58a70	https://ftp.gnu.org/gnu/m4/m4-1.4.19.tar.gz	GNU m4 macro processor
make	4.4.1	GPL-3.0-or-later	dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3	https://ftp.gnu.org/gnu/make/make-4.4.1.tar.gz	canonical GNU release of make
mpc	1.4.1	LGPL-3.0-or-later	91204cd32f164bd3b7c992d4a6a8ce6519511aadab30f78b6982d0bf8d73e931	https://ftp.gnu.org/gnu/mpc/mpc-1.4.1.tar.xz	GNU MPC -- C library for arbitrary precision arithmetic on complex numbers
mpfr	4.2.2	LGPL-3.0-or-later	b67ba0383ef7e8a8563734e2e889ef5ec3c3b898a01d00fa0a6869ad81c6ce01	https://ftp.gnu.org/gnu/mpfr/mpfr-4.2.2.tar.xz	canonical GNU release of mpfr (multiple-precision floating-point)
ncurses	6.6	X11	355b4cbbed880b0381a04c46617b7656e362585d52e9cf84a67e2009b749ff11	https://ftp.gnu.org/gnu/ncurses/ncurses-6.6.tar.gz	canonical GNU release of ncurses
patch	2.8	GPL-3.0-or-later	f87cee69eec2b4fcbf60a396b030ad6aa3415f192aa5f7ee84cad5e11f7f5ae3	https://ftp.gnu.org/gnu/patch/patch-2.8.tar.xz	canonical GNU release of patch
perl	5.40.4	Artistic-1.0-Perl OR GPL-1.0-or-later	eb0b1116b84ded552f686c9ee40c83000d8388c454f54197ca1d3a3b17246bd3	https://www.cpan.org/src/5.0/perl-5.40.4.tar.xz	canonical cpan.org release of perl
pkgconf	2.5.1	ISC	cd05c9589b9f86ecf044c10a2269822bc9eb001eced2582cfffd658b0a50c243	https://distfiles.ariadne.space/pkgconf/pkgconf-2.5.1.tar.xz	pkgconf -- system for tracking compile and link flags for libraries (replaces Fedora's rpm-dep pkg-config wrapper)
procps-ng	4.0.6	GPL-2.0-or-later AND LGPL-2.1-or-later	67bea6fbc3a42a535a0230c9e891e5ddfb4d9d39422d46565a2990d1ace15216	https://downloads.sourceforge.net/project/procps-ng/Production/procps-ng-4.0.6.tar.xz	procps-ng 4.0.6 from SourceForge Production; detached .asc verified against Craig Small subkey 022166C0FF3C84E3 (primary 5D2FB320B825D93904D205193938F96BDF50FEA5). Tools GPL-2.0-or-later, libproc2 LGPL-2.1-or-later.
readline	8.3	GPL-3.0-or-later	fe5383204467828cd495ee8d1d3c037a7eba1389c22bc6a041f627976f9061cc	https://ftp.gnu.org/gnu/readline/readline-8.3.tar.gz	canonical GNU release of readline
sed	4.10	GPL-3.0-or-later	b8e72182b2ec96a3574e2998c47b7aaa64cc20ce000d8e9ac313cc07cecf28c7	https://ftp.gnu.org/gnu/sed/sed-4.10.tar.xz	canonical GNU release of sed
tar	1.35	GPL-3.0-or-later	4d62ff37342ec7aed748535323930c7cf94acf71c3591882b26a7ea50f3edc16	https://ftp.gnu.org/gnu/tar/tar-1.35.tar.xz	canonical GNU release of tar
texinfo	7.3	GPL-3.0-or-later	51f74eb0f51cfa9873b85264dfdd5d46e8957ec95b88f0fb762f63d9e164c72e	https://ftp.gnu.org/gnu/texinfo/texinfo-7.3.tar.xz	canonical GNU release of texinfo
xz	5.8.3	0BSD AND GPL-2.0-or-later AND LGPL-2.1-or-later	3d3a1b973af218114f4f889bbaa2f4c037deaae0c8e815eec381c3d546b974a0	https://github.com/tukaani-project/xz/releases/download/v5.8.3/xz-5.8.3.tar.gz	XZ Utils -- general-purpose data compression with the LZMA / LZMA2 algorithm
zlib	1.3.2	Zlib	bb329a0a2cd0274d05519d61c667c062e06990d72e125ee2dfa8de64f0119d16	https://zlib.net/zlib-1.3.2.tar.gz	canonical zlib.net release of zlib
zstd	1.5.7	BSD-3-Clause OR GPL-2.0-only	eb33e51f49a15e023950cd7825ca74a4a2b43db8354825ac24fc1b7ee09e6fa3	https://github.com/facebook/zstd/releases/download/v1.5.7/zstd-1.5.7.tar.gz	Zstandard fast lossless compression library and CLI
SEED_DATA

echo
echo "summary: added=$added present=$present (already in closure) failed=$failed closure=$CLOSURE designer=$DESIGNER_BIN"
[ "$failed" -eq 0 ]
