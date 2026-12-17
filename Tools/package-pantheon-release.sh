#!/bin/sh
# Copyright (C) 2026 David Robinson. SPDX-License-Identifier: GPL-2.0-or-later
# Clean native build and self-contained binary/source distribution for Leopard.
set -eu
[ "$#" -ge 2 ] && [ "$#" -le 3 ] || { echo 'Usage: package-pantheon-release.sh OUTPUT_DIRECTORY PROJECT_SOURCE_ZIP [ppc|i386|universal]' >&2; exit 2; }
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd -P)
out=$1
source_archive=$2
selection=${3:-ppc}
case "$out" in /*) ;; *) echo 'Output directory must be absolute.' >&2; exit 2;; esac
case "$source_archive" in /*) ;; *) echo 'Source archive must be absolute.' >&2; exit 2;; esac
case "$selection" in ppc|i386) architectures=$selection ;; universal) architectures='ppc i386' ;; *) exit 2 ;; esac
[ -f "$source_archive" ] || { echo 'Matching public source ZIP is required.' >&2; exit 1; }
unzip -tqq "$source_archive"
mkdir -p "$out"
name="Pantheon-Code-1.0-$selection.zip"
[ ! -e "$out/$name" ] || { echo 'Output archive already exists.' >&2; exit 1; }
work=$(mktemp -d "${TMPDIR:-/tmp}/pantheon-release.XXXXXX")
trap 'rm -rf "$work"' 0
trap 'exit 1' 1 2 3 15
xcodebuild -project "$root/PantheonCode.xcodeproj" -target 'Pantheon Code' \
    -configuration Release ARCHS="$architectures" ONLY_ACTIVE_ARCH=NO \
    SYMROOT="$work/Products" OBJROOT="$work/Objects" clean build
app="$work/Products/Release/Pantheon Code.app"
[ -f "$app/Contents/MacOS/Pantheon Code" ] && [ -f "$app/Contents/Resources/Legal/LICENSE" ]
/usr/bin/lipo -verify_arch $architectures "$app/Contents/MacOS/Pantheon Code"
mkdir "$work/Pantheon Code 1.0"
/usr/bin/ditto "$app" "$work/Pantheon Code 1.0/Pantheon Code.app"
cp "$source_archive" "$work/Pantheon Code 1.0/Corresponding-Source.zip"
for document in LICENSE COPYRIGHT THIRD-PARTY-NOTICES.md CORRESPONDING-SOURCE.md; do
    cp "$root/$document" "$work/Pantheon Code 1.0/$document"
done
cp -R "$root/ThirdParty/Licenses" "$work/Pantheon Code 1.0/Licenses"
/usr/bin/ditto -c -k --sequesterRsrc --keepParent "$work/Pantheon Code 1.0" "$out/$name"
(cd "$out" && shasum -a 256 "$name" > "$name.sha256")
echo "Created $out/$name"
