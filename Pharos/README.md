# Pharos

Version 1.1. Copyright (C) 2026 David Robinson. Original code: GPL-2.0-or-later; see [COPYRIGHT](../COPYRIGHT) and [NOTICE](NOTICE).

Pharos is the optional Apple Silicon companion to Pantheon Code. It analyses selected functions in Mach-O files, KEXT bundles and classic Mac OS PEF files (PowerPC and CFM-68K), returning experimental reconstructed C with original-byte references and analysis limitations. Supported input slices include PPC32, PPC64, i386 and x86-64.

Open a Pantheon acquisition packet, or choose **Open Binary…** to select a binary directly. The built application includes Ghidra and Java; users do not install them separately. In Pantheon Code, enable **Pharos KEXT decompilation** in Preferences > General to issue Pharos requests.

Import and relocation coverage can remain incomplete. The reconstructed C does not establish original-source equivalence or correct behaviour.

## Building and distribution

See [BUILDING.md](../BUILDING.md) for the Apple Silicon requirements, exact engine archives, Xcode and Terminal builds, and disk-image packaging instructions.

Pantheon Code and Pharos share this repository but are built separately for their respective Macs. See the [project README](../README.md) and [third-party notices](../THIRD-PARTY-NOTICES.md).
