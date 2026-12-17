#!/bin/sh
# Copyright (C) 2026 David Robinson. SPDX-License-Identifier: GPL-2.0-or-later
# Rebuild the included wolfSSL 5.7.6 source with Leopard's native compiler.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
ARCHIVE="$ROOT/ThirdParty/wolfssl-5.7.6-release.tar.gz"
SDK=/Developer/SDKs/MacOSX10.5.sdk
CC=/Developer/usr/bin/gcc-4.0
if [ "$#" -gt 1 ]; then echo "Usage: $0 [ppc|i386|universal]" >&2; exit 2; fi
selection=${1:-native}
if [ "$selection" = native ]; then
    case "$(uname -m)" in
        ppc|powerpc|'Power Macintosh') selection=ppc ;;
        i386|i486|i586|i686|x86_64) selection=i386 ;;
        *) echo 'Requires a Leopard Mac and Xcode 3.1.4; choose ppc, i386 or universal.' >&2; exit 1 ;;
    esac
fi
case "$selection" in
    ppc|i386) architectures=$selection ;;
    universal) architectures='ppc i386' ;;
    *) echo "Usage: $0 [ppc|i386|universal]" >&2; exit 2 ;;
esac
[ "$(uname -s)" = Darwin ] && [ -x "$CC" ] && [ -d "$SDK" ] || {
    echo 'Requires /Developer/usr/bin/gcc-4.0 and the MacOSX10.5.sdk from Xcode 3.1.4.' >&2; exit 1;
}
[ -f "$ARCHIVE" ] || { echo "Missing source archive: $ARCHIVE" >&2; exit 1; }
# Upstream install recipes do not consistently quote DESTDIR. Keep the
# temporary source/build/staging paths free of spaces, even if ROOT has them.
work=$(mktemp -d /private/tmp/pantheon-wolfssl.XXXXXX)
trap 'rm -rf "$work"' 0
trap 'exit 1' 1 2 3 15
first=
for arch in $architectures; do
    build="$work/$arch"
    mkdir -p "$build/source" "$build/stage"
    tar -xzf "$ARCHIVE" -C "$build/source"
    source="$build/source/wolfssl-5.7.6"
    [ -x "$source/configure" ] || { echo 'The supplied archive must contain its generated configure script.' >&2; exit 1; }
    (
        cd "$source"
        # A fixed prefix avoids embedding the builder's home directory. DESTDIR
        # stages installation locally; nothing is installed into the real /usr.
        CC="$CC" CFLAGS="-O2 -arch $arch -isysroot $SDK -mmacosx-version-min=10.5 -fno-common -DWOLFSSL_NO_ASM" \
        CPPFLAGS='-DWOLFSSL_NO_ASM -DWOLFSSL_SP_4096' \
        ./configure --prefix=/usr --libdir=/usr/lib --enable-static --disable-shared \
            --enable-tls13 --disable-oldtls --enable-sni --enable-ecc --enable-aesgcm \
            --disable-dtls --disable-examples --disable-crypttests --disable-benchmark \
            --disable-sys-ca-certs --enable-altcertchains --enable-sp
        if ! grep -q '^#define WOLFSSL_SP_4096' wolfssl/options.h; then
            printf '\n#undef WOLFSSL_SP_4096\n#define WOLFSSL_SP_4096\n' >> wolfssl/options.h
        fi
        make
        make DESTDIR="$build/stage" install
    )
    /usr/bin/lipo -verify_arch "$arch" "$build/stage/usr/lib/libwolfssl.a"
    if [ -z "$first" ]; then
        first=$arch
        mkdir -p "$work/headers"
        cp -R "$build/stage/usr/include/wolfssl" "$work/headers/"
        rm "$work/headers/wolfssl/options.h"
    else
        # The only permitted per-architecture header difference is options.h.
        cp -R "$build/stage/usr/include/wolfssl" "$build/compare-headers"
        rm "$build/compare-headers/options.h"
        diff -r "$work/headers/wolfssl" "$build/compare-headers"
    fi
    cp "$build/stage/usr/include/wolfssl/options.h" "$work/headers/wolfssl/options-$arch.h"
    # Keep per-architecture generated options out of the next comparison.
    cp "$work/headers/wolfssl/options-$arch.h" "$work/options-$arch.h"
    rm "$work/headers/wolfssl/options-$arch.h"
done
if [ "$selection" = universal ]; then
    /usr/bin/lipo -create "$work/ppc/stage/usr/lib/libwolfssl.a" "$work/i386/stage/usr/lib/libwolfssl.a" -output "$work/libwolfssl.a"
else
    cp "$work/$selection/stage/usr/lib/libwolfssl.a" "$work/libwolfssl.a"
fi
for arch in $architectures; do cp "$work/options-$arch.h" "$work/headers/wolfssl/options-$arch.h"; done
cat > "$work/headers/wolfssl/options.h" <<'OPTIONS'
/* Generated architecture selector; see ThirdParty/WOLFSSL-SOURCE.md. */
#if defined(__ppc__) || defined(__POWERPC__) || defined(__powerpc__)
#include "options-ppc.h"
#elif defined(__i386__)
#include "options-i386.h"
#else
#error Unsupported architecture for Pantheon Code wolfSSL
#endif
OPTIONS
mkdir -p "$ROOT/Source/ThirdParty/Lib" "$ROOT/Source/ThirdParty/Include"
rm -rf "$ROOT/Source/ThirdParty/Include/wolfssl"
cp -R "$work/headers/wolfssl" "$ROOT/Source/ThirdParty/Include/"
cp "$work/libwolfssl.a" "$ROOT/Source/ThirdParty/Lib/libwolfssl.a"
if command -v python3 >/dev/null 2>&1; then
    python3 "$ROOT/Tools/update-source-fingerprint.py" --write
else
    /usr/bin/python "$ROOT/Tools/update-source-fingerprint.py" --write
fi
echo "Built wolfSSL 5.7.6 for $selection; Source fingerprint updated."
