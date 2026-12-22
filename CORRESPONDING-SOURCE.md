# Source accompanying the 1.1 binaries

Distribute `Pantheon-Code-1.1-Source.zip` with the application downloads. It contains the original Pantheon Code and Pharos project sources, exporter, build and installation scripts, original library configuration, complete prepared wolfSSL source, licence texts and certificate provenance. The binary packaging scripts put this archive on the installation medium as `Corresponding-Source.zip`.

For Pharos, also distribute `Pharos-1.0-Engine-Sources.tar.gz` with the download (the engine is unchanged since 1.0). The disk image includes this engine-source archive too. It contains the following exact upstream source snapshots, their download hashes, this project's engine preparation scripts and the bundled Java release metadata:

- Ghidra 12.2 revision `8ca9077040cc43cd790babcfccf19475622a3e9a`: https://github.com/NationalSecurityAgency/ghidra/tree/8ca9077040cc43cd790babcfccf19475622a3e9a .
- Eclipse Temurin 25.0.5.1+2 OpenJDK source `1513e3f76ff3526c24d7d8610b38872fd653ab1f`: https://github.com/adoptium/jdk25u/tree/1513e3f76ff3526c24d7d8610b38872fd653ab1f .
- Its Temurin build scripts `8d9fd6fa96e5066571a13823b07c2934e5958d8b`: https://github.com/adoptium/temurin-build/tree/8d9fd6fa96e5066571a13823b07c2934e5958d8b .

These source revisions come from Ghidra's application properties and the bundled JDK's `release` file, not from an unpinned latest branch. The full OpenJDK snapshot is supplied; the JDK's `lib/src.zip` alone is not the native JVM source.

The prepared Ghidra engine retains its module licence files, GPL helper sources and licence directory. The Java runtime retains its NOTICE and legal directory. `ThirdParty/Licenses/Ghidra-NOTICE.txt` is from the exact Ghidra revision above. The original project exporter uses the GPLv3 option of the project's GPL-2.0-or-later grant when combined with Apache-2.0 Ghidra APIs. Dependencies retain their own terms.

The project source and engine source downloads should remain available alongside the binaries at the same release location. The links above identify provenance and are not a substitute for supplying the matching source archives on the distribution medium. No proprietary Apple SDKs, system binaries or investigation data are included; obtain the appropriate Apple development tools separately.
