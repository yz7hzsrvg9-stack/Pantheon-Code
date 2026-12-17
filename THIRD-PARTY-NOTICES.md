# Third-party notices

## Original project code

Pantheon Code and Pharos: Copyright (C) 2026 David Robinson. Original code is GPL-2.0-or-later; see COPYRIGHT and LICENSE. PharosExport.java is the project's Ghidra integration script, not an upstream Ghidra component. When combined with Apache-2.0 Ghidra APIs, it uses the GPLv3 option of that grant. The GPLv3 text is included in ThirdParty/Licenses/GPL-3.0.html. Other components retain their own terms.

## wolfSSL / wolfCrypt 5.7.6

Copyright (C) 2006–2024 wolfSSL Inc. and contributors. Licensed under GPL version 2 or, at your option, any later version for this open-source distribution. See ThirdParty/Licenses/wolfSSL-GPL-2.0.txt and the upstream source notices.

The corresponding source, generated configure files, native rebuild recipe and original per-architecture configuration are supplied. See ThirdParty/WOLFSSL-SOURCE.md. The prepared source archive SHA-256 is `dee59e3c9f59711ada4980e213262753058dd27701cc9b27eab6ade54e0b78a5`. The supplied library's two personal configure-prefix strings have been anonymised without changing instructions, symbol tables or archive layout.

## CA certificate bundle

The 119-certificate PEM bundle is inherited unchanged from the public Pantheon project. Its recorded provenance is Mozilla CA-store data converted to PEM through curl's CA extraction distribution, under MPL-2.0. The exact earlier extraction date and Mozilla revision were not retained. See ThirdParty/CA-PROVENANCE.md for the verified public Git blob, SHA-256 and provenance limits, and ThirdParty/Licenses/MPL-2.0.txt for the licence.

## Ghidra

Pharos embeds Ghidra 12.2, revision `8ca9077040cc43cd790babcfccf19475622a3e9a`. It includes software developed at the National Security Agency, with U.S. Government and other contributors' rights described in ThirdParty/Licenses/Ghidra-NOTICE.txt. Its primary licence is Apache-2.0, included at ThirdParty/Licenses/Apache-2.0.txt. Ghidra modules and stand-alone GPL helpers retain their individual licences and notices. The original module licence files, licence directories and GPL helper sources remain with the bundled engine.

## Eclipse Temurin

Pharos embeds the Eclipse Temurin 25.0.5.1+2 aarch64 runtime. Copyright belongs to its respective authors and employers. Its principal licence is GPLv2 with the Classpath Exception; further notices are retained in Engine/jdk/Contents/Home/NOTICE and its legal directory. The runtime's original legal files are not replaced by the project's GPL licence.

## Binary distributions

Both app bundles include the original project licence, copyright, dependency notices, licence texts and corresponding-source information in Contents/Resources/Legal. The Pharos engine retains its own legal files as well. The binary packaging scripts include the matching project source archive on the installation medium; Pharos also includes its engine-source archive. See CORRESPONDING-SOURCE.md.

Upstream references: [Ghidra NOTICE](https://github.com/NationalSecurityAgency/ghidra/blob/8ca9077040cc43cd790babcfccf19475622a3e9a/NOTICE), [Temurin licensing](https://adoptium.net/docs/faq), [Mozilla CA conversion and licence](https://curl.se/docs/caextract.html).
