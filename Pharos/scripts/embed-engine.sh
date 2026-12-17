#!/bin/sh
set -eu
engine=${PHAROS_ENGINE_DIR:-"$SRCROOT/PreparedEngine"}
launcher="$engine/ghidra/support/analyzeHeadless"
java="$engine/jdk/Contents/Home/bin/java"
decompiler="$engine/ghidra/Ghidra/Features/Decompiler/build/os/mac_arm_64/decompile"
if [ ! -x "$launcher" ] || [ ! -x "$java" ] || [ ! -x "$decompiler" ]; then
  echo "error: Prepare the pinned engine with scripts/prepare-engine.sh before building Pharos." >&2
  exit 1
fi
/usr/bin/file -b "$decompiler" | /usr/bin/grep -q 'Mach-O 64-bit executable arm64' || { echo 'error: Ghidra native decompiler is not arm64.' >&2; exit 1; }
/usr/bin/file -b "$java" | /usr/bin/grep -q 'Mach-O 64-bit executable arm64' || { echo 'error: Bundled Java is not arm64.' >&2; exit 1; }
python3 "$SRCROOT/scripts/verify-macos-floor.py" "$engine"
resources="$TARGET_BUILD_DIR/$UNLOCALIZED_RESOURCES_FOLDER_PATH"
rm -rf "$resources/Engine"
mkdir -p "$resources/Engine"
/usr/bin/ditto "$engine/ghidra" "$resources/Engine/ghidra"
/usr/bin/ditto "$engine/jdk" "$resources/Engine/jdk"

# Retain upstream notices and the original project licensing with every build.
sh "$SRCROOT/../Tools/copy-release-documents.sh" "$SRCROOT/.." "$resources"
