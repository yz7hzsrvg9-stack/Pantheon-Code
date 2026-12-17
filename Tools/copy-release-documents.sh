#!/bin/sh
# Copyright (C) 2026 David Robinson. SPDX-License-Identifier: GPL-2.0-or-later
set -eu
[ "$#" -eq 2 ] || { echo 'Usage: copy-release-documents.sh REPOSITORY_ROOT RESOURCES_DIRECTORY' >&2; exit 2; }
root=$1
resources=$2
legal="$resources/Legal"
mkdir -p "$legal/Licenses"
for name in LICENSE COPYRIGHT THIRD-PARTY-NOTICES.md CORRESPONDING-SOURCE.md; do
    cp "$root/$name" "$legal/$name"
done
cp -R "$root/ThirdParty/Licenses/." "$legal/Licenses/"
cp "$root/ThirdParty/CA-PROVENANCE.md" "$legal/CA-PROVENANCE.md"
cp "$root/ThirdParty/WOLFSSL-SOURCE.md" "$legal/WOLFSSL-SOURCE.md"
if [ -d "$resources/Engine/ghidra" ]; then
    cp "$root/ThirdParty/Licenses/Ghidra-NOTICE.txt" "$resources/Engine/ghidra/NOTICE"
    cp "$root/Pharos/NOTICE" "$legal/Pharos-NOTICE.txt"
fi
