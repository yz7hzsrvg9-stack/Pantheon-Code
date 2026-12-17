# wolfSSL corresponding source and rebuild

The source supplied here is wolfSSL/wolfCrypt 5.7.6. The original snapshot was the Pantheon-retained `wolfSSL-wolfssl-f4890b9` source archive, SHA-256 `ada3e0f0fd0e2df584723fb7d62d6c00e74461374adf06c006046fca7d3c263c`.

All 152 non-generated headers distributed with the library match that snapshot byte for byte. The original snapshot has `configure.ac`, `Makefile.am` and `autogen.sh`, but no generated `configure`; it was not directly usable by the former rebuild procedure.

The public source archive now includes the original source plus generated Autotools distribution files. It is rooted at `wolfssl-5.7.6/` and includes `configure`, `Makefile.in`, `build-aux`, required m4 files, the source, headers, upstream COPYING and LICENSING. No installed Homebrew symlinks or compiled objects are needed. Generated files were prepared with Autoconf 2.73, Automake 1.18.1 and GNU Libtool 2.6.2 using the upstream `autogen.sh`.

Archive: `ThirdParty/wolfssl-5.7.6-release.tar.gz`.
SHA-256: `dee59e3c9f59711ada4980e213262753058dd27701cc9b27eab6ade54e0b78a5`.

On a Leopard Mac with Xcode 3.1.4, run:

```sh
sh Tools/build-wolfssl-leopard-native.sh universal
```

Use `ppc` or `i386` instead for one architecture. With no argument, the script chooses the native architecture. Each slice is configured and built in a fresh private directory under `/private/tmp`, without spaces in its path because upstream installation recipes do not consistently quote `DESTDIR`. The repository itself may be in a path containing spaces. `--prefix=/usr` and `make DESTDIR=... install` stage locally without writing to the real `/usr` or recording the builder's home directory in configure arguments. The rebuild supports the supplied architecture-selector header and verifies that other installed headers agree when creating a Universal library.

The existing library was retained for release packaging, with two embedded diagnostic configure-prefix strings anonymised to `/usr`. Replacement is confined to the original `__TEXT,__cstring` slots, with byte lengths preserved. No instructions, symbol tables, slice layout or other configure arguments are changed. `Tools/sanitize-wolfssl-build-paths.py` supplies this metadata-only transformation. It uses Python 3 and is not required for an ordinary application compile. Rebuilt libraries use the fixed prefix directly.

Library SHA-256 after that transformation: `69ece1dc1b754ecfc2a99c8dfc55e34af4212160d69aef4a6f9c23e1fd50c317`.

The original generated `options-ppc.h` and `options-i386.h`, architecture selector and build recipe are supplied as corresponding configuration. The PPC slice originated with a 10.4 deployment minimum; the documented native rebuild targets 10.5, matching this application's Leopard target. Rebuilding is not a promise of bit-identical compiler output.
