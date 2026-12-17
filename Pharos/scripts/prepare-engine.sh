#!/bin/sh
# Developer preparation; the resulting directory is not a signed app bundle.
set -eu
script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
if [ "$#" -ne 3 ]; then
  echo "Usage: $0 GHIDRA_ZIP TEMURIN_TAR_GZ OUTPUT_DIRECTORY" >&2
  exit 2
fi
archive=$1
jdk_archive=$2
output=$3
[ "$(uname -s)" = Darwin ] && [ "$(uname -m)" = arm64 ] || { echo 'Apple Silicon macOS is required.' >&2; exit 1; }
[ ! -e "$output" ] || { echo 'Output already exists.' >&2; exit 1; }
verify() {
  actual=$(shasum -a 256 "$1" | awk '{print $1}')
  [ "$actual" = "$2" ] || { echo "SHA-256 mismatch: $1" >&2; exit 1; }
}
verify "$archive" 2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67
verify "$jdk_archive" 248353ea41be39d5d2c1c67c7ce0ae4d1668966aacd0c5308464bc1be42f677b
parent=$(dirname "$output")
mkdir -p "$parent"
parent=$(CDPATH= cd -- "$parent" && pwd)
output="$parent/$(basename "$output")"
stage=$(mktemp -d "$parent/.pharos-engine.XXXXXX")
trap 'rm -rf "$stage"' EXIT HUP INT TERM
unzip -q "$archive" -d "$stage"
mkdir "$stage/jdk-unpack"
tar -xzf "$jdk_archive" -C "$stage/jdk-unpack"
mv "$stage/ghidra_12.2_PUBLIC" "$stage/ghidra"
mv "$stage/jdk-unpack/jdk-25.0.5.1+2" "$stage/jdk"
export JAVA_HOME="$stage/jdk/Contents/Home"
export GRADLE_USER_HOME="$stage/gradle-cache"
# Native compilation otherwise inherits the build host's current macOS floor,
# even though the companion app advertises macOS 12.
export MACOSX_DEPLOYMENT_TARGET=12.0
printf '\ndistributionSha256Sum=bafd5ce9cfaea0fbccfdc8439a1ac42fbd4cd9c89dc9a988228d8a2639a58e6c\n' >> "$stage/ghidra/support/gradle/gradle-wrapper.properties"
(cd "$stage/ghidra/support/gradle" && ./gradlew --no-daemon buildNatives)
file "$stage/ghidra/Ghidra/Features/Decompiler/build/os/mac_arm_64/decompile" | grep -q 'Mach-O 64-bit executable arm64' || { echo 'Native decompiler is not arm64.' >&2; exit 1; }
"$JAVA_HOME/bin/java" -version 2>&1 | grep -F '25.0.5.1' >/dev/null || { echo 'Unexpected JDK version.' >&2; exit 1; }
find "$stage/ghidra" -type d \( -path '*/os/linux_x86_64' -o -path '*/os/win_x86_64' -o -path '*/os/win_x86_32' -o -path '*/os/mac_x86_64' \) -prune -exec rm -rf {} \;
find "$stage/ghidra" -type d -path '*/build/objs' -prune -exec rm -rf {} \;
python3 "$script_dir/prune_and_verify.py" "$stage/ghidra"
python3 "$script_dir/prune_and_verify.py" "$stage/jdk"
python3 "$script_dir/verify-macos-floor.py" "$stage/ghidra"
python3 "$script_dir/verify-macos-floor.py" "$stage/jdk"
test -x "$stage/ghidra/Ghidra/Features/Decompiler/build/os/mac_arm_64/decompile" && test -x "$JAVA_HOME/bin/java" || { echo 'Required native runtime was removed.' >&2; exit 1; }
mkdir "$stage/result"
mv "$stage/ghidra" "$stage/jdk" "$stage/result/"
mv "$stage/result" "$output"
printf 'Prepared pinned engine at %s\n' "$output"
