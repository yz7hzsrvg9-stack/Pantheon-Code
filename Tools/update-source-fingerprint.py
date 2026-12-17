#!/usr/bin/env python
"""Check or regenerate Source identity with Leopard Python 2.5 or Python 3.

Copyright (C) 2026 David Robinson. SPDX-License-Identifier: GPL-2.0-or-later
"""
import hashlib
import os
import re
import stat
import sys

if sys.argv[1:] not in ([], ['--write']):
    raise SystemExit('Usage: update-source-fingerprint.py [--write]')
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
header = os.path.join(root, 'Source', 'Agent', 'PCSourceTreeFingerprint.h')
paths = []
for directory, folders, names in os.walk(os.path.join(root, 'Source')):
    for name in names:
        path = os.path.join(directory, name)
        if path != header and stat.S_ISREG(os.lstat(path).st_mode):
            relative = path[len(root) + 1:].replace(os.sep, '/')
            encoded = relative.encode('utf-8') if sys.version_info[0] >= 3 else relative
            paths.append((encoded, path))
paths.sort()
fingerprint = hashlib.sha256()
for encoded, path in paths:
    stream = open(path, 'rb')
    try:
        digest = hashlib.sha256(stream.read()).hexdigest().encode('ascii')
    finally:
        stream.close()
    fingerprint.update(encoded + '\0'.encode('ascii') + digest + '\n'.encode('ascii'))
value = fingerprint.hexdigest()
stream = open(header, 'rb')
try:
    text = stream.read().decode('utf-8')
finally:
    stream.close()
pattern = r'(#define PC_SOURCE_TREE_FINGERPRINT ")[0-9a-f]{64}(")'
updated, count = re.subn(pattern, lambda match: match.group(1) + value + match.group(2), text)
if count != 1:
    raise SystemExit('Expected one source fingerprint definition')
if sys.argv[1:]:
    stream = open(header, 'wb')
    try:
        stream.write(updated.encode('utf-8'))
    finally:
        stream.close()
elif updated != text:
    raise SystemExit('Source fingerprint is stale: ' + value)
print('Source tree fingerprint: ' + value)
