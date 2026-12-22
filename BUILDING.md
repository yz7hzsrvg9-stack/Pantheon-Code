# Building Pantheon Code and Pharos

Both applications are in this repository. Build them separately on the appropriate Mac. Pharos is optional and is not needed to compile Pantheon Code.

## Pantheon Code — classic Mac

### Requirements

- Mac OS X 10.5.8 Leopard on a PowerPC or Intel Mac.
- Xcode 3.1.4 installed in `/Developer`, including GCC 4.0 and the Mac OS X 10.5 SDK.

The project targets PowerPC (`ppc`) and 32-bit Intel (`i386`). Its wolfSSL headers and Universal static library are included, so an ordinary application build does not require downloading or compiling that dependency.

### Build in Xcode

1. Open `PantheonCode.xcodeproj` from the repository root.
2. Select the **Pantheon Code** target and **Release** configuration.
3. Choose the architecture appropriate to your Mac and build.
4. Open the resulting `Pantheon Code.app` from the build products directory.

### Build from Terminal

Open Terminal, change to the repository root, and run this on a PowerPC Mac:

```sh
xcodebuild -project PantheonCode.xcodeproj -target 'Pantheon Code' \
  -configuration Release ARCHS=ppc ONLY_ACTIVE_ARCH=NO \
  SYMROOT="$PWD/build" build
```

For a 32-bit Intel build, replace `ARCHS=ppc` with `ARCHS=i386`. To build both slices, use `ARCHS='ppc i386'`.

The app is written to `build/Release/Pantheon Code.app`. Copy it to Applications if desired. On first use, configure your AI provider, endpoint and model in Preferences. Open a workspace and choose Development or Investigation. The built-in guide is under Help > Pantheon Code Help.

### Optional: rebuild wolfSSL

The original wolfSSL source archive is supplied at `ThirdParty/wolfssl-5.7.6-release.tar.gz`. To rebuild it natively on a Leopard PowerPC or 32-bit Intel Mac, run from the repository root:

```sh
sh Tools/build-wolfssl-leopard-native.sh universal
```

This creates both slices in fresh build directories and retains the architecture selector. Use `ppc` or `i386` instead of `universal` for one slice; then compile the app for that same architecture. With no argument the native architecture is used. The supplied archive includes generated configure files, so Autoconf, Automake and Libtool are not needed on Leopard. Installation is staged locally using `DESTDIR`; it does not write into `/usr`. The source fingerprint is regenerated automatically using Python 3 or Leopard's included Python. See [wolfSSL source details](ThirdParty/WOLFSSL-SOURCE.md).

### Package the Pantheon Code binary

To make a clean Release build and a ZIP containing the app, licence documents and the matching public source, run on the classic Mac from the extracted source root:

```sh
sh Tools/package-pantheon-release.sh /absolute/path/to/output \
  /absolute/path/to/Pantheon-Code-1.1-Source.zip ppc
```

Use `i386` or `universal` as appropriate. The public source archive supplied to the command must be the archive from which this tree was extracted.

## Pharos — Apple Silicon

### Requirements

- An Apple Silicon Mac with a modern Xcode and its command-line tools.
- Python 3.9 or later, available as `python3`.
- A network connection during engine preparation for the pinned Gradle distribution and build dependencies.
- The two exact engine archives listed below.

The project declares a macOS 12 deployment target. Runtime compatibility on a particular macOS version still requires checking the built application on that version. Pharos cannot be built with the classic Mac toolchain.

### Prepare the engine

Obtain these exact archives from the [Ghidra releases](https://github.com/NationalSecurityAgency/ghidra/releases) and [Eclipse Temurin releases](https://github.com/adoptium/temurin25-binaries/releases):

- `ghidra_12.2_PUBLIC_20261016.zip`
- `OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5.1_2.tar.gz`

The preparation script verifies their pinned SHA-256 digests and builds the arm64 Ghidra native components. Keep both archive paths absolute. From the repository root:

```sh
cd Pharos
./scripts/prepare-engine.sh /absolute/path/to/ghidra_12.2_PUBLIC_20261016.zip \
  /absolute/path/to/OpenJDK25U-jdk_aarch64_mac_hotspot_25.0.5.1_2.tar.gz \
  "$PWD/PreparedEngine"
```

`PreparedEngine` must not already exist. The resulting directory contains the pinned engine and Java runtime for embedding in the app.

### Build in Xcode

From the Pharos directory:

```sh
open Pharos.xcodeproj
```

Select the **Pharos** scheme and a My Mac destination, then build and run. If the prepared engine is stored elsewhere, set `PHAROS_ENGINE_DIR` to its absolute path in the build settings.

### Build from Terminal

From the Pharos directory, after preparing the engine:

```sh
xcodebuild -project Pharos.xcodeproj -scheme Pharos -configuration Debug \
  -derivedDataPath "$PWD/DerivedData" \
  PHAROS_ENGINE_DIR="$PWD/PreparedEngine" CODE_SIGN_IDENTITY=- build
```

The app is written to `Pharos/DerivedData/Build/Products/Debug/Pharos.app`, relative to the repository root. The engine and Java runtime are embedded; users of the built app do not install them separately.

### Create a distributable disk image

From the Pharos directory, use an empty output directory:

```sh
./scripts/package-release.sh "$PWD/PreparedEngine" /absolute/path/to/output \
  /absolute/path/to/Pantheon-Code-1.1-Source.zip \
  /absolute/path/to/Pharos-1.0-Engine-Sources.tar.gz
```

Supply the matching public project source ZIP and exact engine-source archive described in [CORRESPONDING-SOURCE.md](CORRESPONDING-SOURCE.md). The disk image includes both source archives and the licence documents.

The script performs a clean build of the Release configuration, ad-hoc signs the app and embedded native payloads, verifies the bundle, and creates `Pharos-<version>-arm64.dmg` plus its SHA-256 file. It refuses to overwrite an existing disk image or checksum file with the same name.

No paid Apple developer membership is required for this path. The resulting app is ad-hoc signed and is not Developer ID signed or notarized; macOS may require approval in Privacy & Security after a blocked first launch. Retain the embedded dependencies' licence and legal material when distributing the app; see [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md).

### Use with Pantheon Code

In Pantheon Code, enable **Pharos KEXT decompilation** in Preferences > General. Transfer an issued Pharos acquisition packet to the Apple Silicon Mac and open it in Pharos, then return its results to Pantheon Code. Pharos can also open a Mach-O file, KEXT bundle or classic Mac OS PEF file directly using **Open Binary…**.
