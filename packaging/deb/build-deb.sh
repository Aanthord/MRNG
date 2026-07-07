#!/bin/sh
# build-deb.sh - build mrng_<version>_amd64.deb from a clean production
# build. Run from the repository root: ./packaging/deb/build-deb.sh
#
# SPDX-License-Identifier: MIT

set -e
cd "$(dirname "$0")/../.."

VERSION=$(awk '/^Version:/ {print $2}' packaging/deb/control)
ARCH=$(awk '/^Architecture:/ {print $2}' packaging/deb/control)
PKG="mrng_${VERSION}_${ARCH}"
ROOT="build/${PKG}"

echo "== production build =="
make clean >/dev/null 2>&1 || true
make CFLAGS="-O2 -Wall -Wextra -std=c11 -mrdrnd -mrdseed -D_FORTIFY_SOURCE=2 -fstack-protector-strong"
./mrng_test   # never package an untested build
strip mrng

echo "== stage ${PKG} =="
rm -rf "build"
mkdir -p "${ROOT}/DEBIAN" \
         "${ROOT}/usr/bin" \
         "${ROOT}/usr/lib/x86_64-linux-gnu" \
         "${ROOT}/usr/include/mrng" \
         "${ROOT}/usr/share/man/man1" \
         "${ROOT}/usr/share/doc/mrng"

install -m 0755 mrng                    "${ROOT}/usr/bin/mrng"
ar rcs "${ROOT}/usr/lib/x86_64-linux-gnu/libmrng.a" sha256.o blake2s.o mrng.o
install -m 0644 mrng.h sha256.h blake2s.h "${ROOT}/usr/include/mrng/"
install -m 0644 packaging/deb/control   "${ROOT}/DEBIAN/control"
install -m 0644 README.md               "${ROOT}/usr/share/doc/mrng/README.md"
gzip -9nc packaging/deb/mrng.1        > "${ROOT}/usr/share/man/man1/mrng.1.gz"
gzip -9nc packaging/deb/changelog     > "${ROOT}/usr/share/doc/mrng/changelog.gz"

# Debian copyright file (machine-readable format), derived from LICENSE.
{
    printf 'Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/\n'
    printf 'Upstream-Name: mrng\n\nFiles: *\nCopyright: 2026 Michael A. Doran Jr. / Pinnacle Quantum Group, Inc.\nLicense: MIT\n'
    sed 's/^/ /; s/^ $/ ./' LICENSE | tail -n +3
} > "${ROOT}/usr/share/doc/mrng/copyright"

echo "== dpkg-deb =="
mkdir -p dist
dpkg-deb --build --root-owner-group "${ROOT}" "dist/${PKG}.deb"
dpkg-deb --info "dist/${PKG}.deb"
dpkg-deb --contents "dist/${PKG}.deb"
echo "== OK: dist/${PKG}.deb =="
