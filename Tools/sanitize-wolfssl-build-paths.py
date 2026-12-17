#!/usr/bin/env python3
"""Remove private configure prefixes from Mach-O archive string sections only.

Copyright (C) 2026 David Robinson.
SPDX-License-Identifier: GPL-2.0-or-later

Usage: python3 Tools/sanitize-wolfssl-build-paths.py [path/to/libwolfssl.a]
The replacement has exactly the original length. No archive offsets, symbols,
instructions, flags or other configure arguments are changed.
"""
from pathlib import Path
import re
import struct
import sys


def cstring_sections(data, start, size):
    magic = data[start:start + 4]
    formats = {b'\xfe\xed\xfa\xce': ('>', 28), b'\xce\xfa\xed\xfe': ('<', 28),
               b'\xfe\xed\xfa\xcf': ('>', 32), b'\xcf\xfa\xed\xfe': ('<', 32)}
    if magic not in formats:
        return []
    endian, header = formats[magic]
    count = struct.unpack_from(endian + 'I', data, start + 16)[0]
    command = start + header
    ranges = []
    for _ in range(count):
        kind, length = struct.unpack_from(endian + 'II', data, command)
        if length < 8 or command + length > start + size:
            raise ValueError('Invalid Mach-O load command')
        if kind in (1, 25):
            section_size, section_base, count_offset = (68, 56, 48) if kind == 1 else (80, 72, 64)
            sections = struct.unpack_from(endian + 'I', data, command + count_offset)[0]
            for index in range(sections):
                section = command + section_base + index * section_size
                if section + section_size > command + length:
                    raise ValueError('Invalid section table')
                name = data[section:section + 16].rstrip(b'\0')
                segment = data[section + 16:section + 32].rstrip(b'\0')
                if name == b'__cstring' and segment == b'__TEXT':
                    if kind == 1:
                        section_length, offset = struct.unpack_from(endian + 'II', data, section + 36)
                    else:
                        section_length = struct.unpack_from(endian + 'Q', data, section + 40)[0]
                        offset = struct.unpack_from(endian + 'I', data, section + 48)[0]
                    if offset + section_length > size:
                        raise ValueError('String section outside object')
                    ranges.append((start + offset, start + offset + section_length))
        command += struct.unpack_from(endian + 'I', data, command + 4)[0]
    return ranges


def archive_sections(data, start, size):
    if data[start:start + 8] != b'!<arch>\n':
        raise ValueError('Expected a static archive')
    cursor = start + 8
    ranges = []
    while cursor + 60 <= start + size:
        header = data[cursor:cursor + 60]
        if header[58:60] != b'`\n':
            raise ValueError('Invalid archive member')
        length = int(header[48:58])
        body = cursor + 60
        name_size = int(header[3:16].strip()) if header.startswith(b'#1/') else 0
        if body + length > start + size or name_size > length:
            raise ValueError('Archive member outside slice')
        ranges.extend(cstring_sections(data, body + name_size, length - name_size))
        cursor = body + length + (length % 2)
    return ranges


def sanitize(path):
    data = path.read_bytes()
    ranges = []
    if data[:4] == b'\xca\xfe\xba\xbe':
        count = struct.unpack_from('>I', data, 4)[0]
        for index in range(count):
            _, _, offset, size, _ = struct.unpack_from('>IIIII', data, 8 + index * 20)
            ranges.extend(archive_sections(data, offset, size))
    else:
        ranges = archive_sections(data, 0, len(data))
    matches = list(re.finditer(br"'--prefix=/Users/[^']*'", data))
    output = bytearray(data)
    for match in matches:
        if not any(start <= match.start() and match.end() <= end for start, end in ranges):
            raise ValueError('Refusing to modify data outside a __TEXT,__cstring section')
        replacement = b"'--prefix=/usr'"
        output[match.start():match.end()] = replacement.ljust(match.end() - match.start(), b' ')
    if b'/Users/' in output:
        raise ValueError('A private path remains outside the supported diagnostic prefix')
    if matches:
        path.write_bytes(output)
    print('Sanitized %d diagnostic prefixes; archive size unchanged (%d bytes).' % (len(matches), len(data)))


if __name__ == '__main__':
    if len(sys.argv) > 2:
        raise SystemExit(__doc__)
    target = Path(sys.argv[1]) if len(sys.argv) == 2 else Path(__file__).resolve().parent.parent / 'Source/ThirdParty/Lib/libwolfssl.a'
    sanitize(target)
