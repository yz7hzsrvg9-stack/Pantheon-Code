#!/bin/sh
# Build an independent ad-hoc signed Apple Silicon disk image.
set -eu
export PYTHONDONTWRITEBYTECODE=1
if [ "$#" -ne 4 ]; then
    echo "Usage: $0 PREPARED_ENGINE OUTPUT_DIRECTORY PROJECT_SOURCE_ZIP ENGINE_SOURCE_TAR_GZ (absolute paths)" >&2
    exit 2
fi
engine=$1
out=$2
project_source=$3
engine_source=$4
case "$engine" in /*) ;; *) echo 'Engine path must be absolute.' >&2; exit 2;; esac
case "$out" in /*) ;; *) echo 'Output directory must be absolute.' >&2; exit 2;; esac
case "$project_source" in /*) ;; *) echo 'Project source path must be absolute.' >&2; exit 2;; esac
case "$engine_source" in /*) ;; *) echo 'Engine source path must be absolute.' >&2; exit 2;; esac
[ -f "$project_source" ] && [ -f "$engine_source" ] || { echo 'Both corresponding-source archives are required.' >&2; exit 1; }
unzip -tqq "$project_source"
tar -tzf "$engine_source" >/dev/null
scriptdir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
root=$(CDPATH= cd -- "$scriptdir/../.." && pwd)
mkdir -p "$out"
work=$(mktemp -d "${TMPDIR:-/tmp}/pharos-release.XXXXXX")
trap 'rm -rf "$work"' EXIT HUP INT TERM
xcodebuild -project "$root/Pharos/Pharos.xcodeproj" -scheme Pharos -configuration Release \
    -derivedDataPath "$work/build" PHAROS_ENGINE_DIR="$engine" \
    CODE_SIGN_STYLE=Manual CODE_SIGN_IDENTITY=- DEVELOPMENT_TEAM= clean build
app="$work/build/Build/Products/Release/Pharos.app"
python3 "$scriptdir/sign-release.py" "$app"
python3 "$scriptdir/verify-macos-floor.py" "$app/Contents/Resources/Engine"
version=$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$app/Contents/Info.plist")
case "$version" in ''|*[!0-9.]*) echo 'Invalid release version in app.' >&2; exit 1;; esac
name="Pharos-$version-arm64.dmg"
if [ -e "$out/$name" ] || [ -e "$out/$name.sha256" ]; then
    echo "Output already exists: $out/$name" >&2; exit 1
fi
mkdir "$work/image"
/usr/bin/ditto "$app" "$work/image/Pharos.app"
cp "$project_source" "$work/image/Corresponding-Source.zip"
cp "$engine_source" "$work/image/Engine-Corresponding-Source.tar.gz"
for document in LICENSE COPYRIGHT THIRD-PARTY-NOTICES.md CORRESPONDING-SOURCE.md; do
    cp "$root/$document" "$work/image/$document"
done
cp -R "$root/ThirdParty/Licenses" "$work/image/Licenses"
(cd "$work/image" && shasum -a 256 Corresponding-Source.zip Engine-Corresponding-Source.tar.gz > SOURCE-SHA256SUMS)
ln -s /Applications "$work/image/Applications"
cat > "$work/image/INSTALLATION.txt" <<'INSTRUCTIONS'
Pharos installation (Apple Silicon)

1. Open this disk image and drag Pharos to Applications.
2. Open Pharos from Applications. It includes its own Ghidra engine and Java runtime.
3. This build is ad-hoc signed and is not Apple-notarized. If macOS blocks it,
   open System Settings > Privacy & Security, scroll to Security and choose
   Open Anyway for Pharos. Confirm Open and authenticate if prompted. The
   button is available for about an hour after the blocked opening attempt.
4. In Pantheon Code, enable Pharos KEXT decompilation in Preferences > General
   and save. Open a Pharos acquisition folder in the Pharos app to analyse it.

Only override a warning if you trust the source and have checked the SHA-256
against the separately supplied checksum. Apple instructions:
https://support.apple.com/en-gb/guide/mac-help/mh40617/mac
INSTRUCTIONS
hdiutil create -quiet -volname "Pharos $version" -srcfolder "$work/image" -format UDZO -imagekey zlib-level=6 "$work/$name"
hdiutil verify -quiet "$work/$name"
mv "$work/$name" "$out/$name"
(cd "$out" && shasum -a 256 "$name" > "$name.sha256")
printf 'Created %s\n' "$out/$name"
