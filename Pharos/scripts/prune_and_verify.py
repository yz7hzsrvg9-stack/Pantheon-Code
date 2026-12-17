#!/usr/bin/env python3
"""Remove non-arm64 native binaries from a verified private engine staging tree."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

ARM64 = 0x0100000C
MACH = {b'\xfe\xed\xfa\xce':'>', b'\xfe\xed\xfa\xcf':'>', b'\xce\xfa\xed\xfe':'<', b'\xcf\xfa\xed\xfe':'<'}
FAT = {b'\xca\xfe\xba\xbe':('>',20), b'\xbe\xba\xfe\xca':('<',20), b'\xca\xfe\xba\xbf':('>',32), b'\xbf\xba\xfe\xca':('<',32)}

def native_kind(path):
    size = path.stat().st_size
    with path.open('rb') as stream:
        header = stream.read(64)
        if header.startswith(b'\x7fELF'): return 'foreign'
        if header[:2] == b'MZ' and len(header) >= 64:
            offset = struct.unpack_from('<I', header, 60)[0]
            if offset <= size - 4:
                stream.seek(offset)
                if stream.read(4) == b'PE\0\0': return 'foreign'
        if header[:4] in MACH and len(header) >= 8:
            cpu = struct.unpack_from(MACH[header[:4]]+'I', header, 4)[0]
            return 'arm64' if cpu == ARM64 else 'foreign'
        if header[:4] in FAT and len(header) >= 8:
            endian, width = FAT[header[:4]]
            count = struct.unpack_from(endian+'I', header, 4)[0]
            if count == 0 or count > 128 or 8 + count * width > size: return 'other'
            stream.seek(8); records = stream.read(count * width)
            cpus = []
            for index in range(count):
                record = records[index*width:(index+1)*width]
                if width == 20:
                    cpu, _, offset, length, _ = struct.unpack(endian+'IIIII', record)
                else:
                    cpu, _, offset, length, _, _ = struct.unpack(endian+'IIQQII', record)
                if cpu not in (7, 18, 0x01000007, ARM64, 0x0200000c) or offset < 8+count*width or offset > size or length > size-offset:
                    return 'other'  # May be a Java class, not a universal Mach-O.
                cpus.append(cpu)
            if ARM64 not in cpus: return 'foreign'
            return 'universal' if any(cpu != ARM64 for cpu in cpus) else 'arm64'
    return 'other'

def prune_and_verify(root):
    root = Path(root)
    removed = thinned = checked = 0
    for directory, dirs, files in os.walk(root, followlinks=False):
        dirs[:] = [name for name in dirs if not (Path(directory)/name).is_symlink()]
        for name in files:
            path = Path(directory)/name
            if path.is_symlink():
                if not path.resolve().is_relative_to(root.resolve()): raise RuntimeError('external symlink in engine: '+str(path))
                continue
            if not path.is_file(): raise RuntimeError('non-regular engine payload: '+str(path))
            kind = native_kind(path)
            if kind == 'foreign': path.unlink(); removed += 1
            elif kind == 'universal':
                mode = path.stat().st_mode & 0o777
                fd, name = tempfile.mkstemp(prefix='.pharos-arm64-',dir=directory); os.close(fd); temp=Path(name)
                try:
                    subprocess.run(['/usr/bin/lipo',str(path),'-thin','arm64','-o',str(temp)],check=True)
                    os.chmod(temp,mode); os.replace(temp,path)
                finally: temp.unlink(missing_ok=True)
                if native_kind(path) != 'arm64': raise RuntimeError('thinned binary is not arm64: '+str(path))
                thinned += 1
            elif kind == 'arm64': checked += 1
    print(f'Native payloads: {checked} arm64 checked, {removed} foreign removed, {thinned} thinned')

if __name__ == '__main__':
    if len(sys.argv) != 2: raise SystemExit('Usage: prune_and_verify.py STAGED_ENGINE_DIRECTORY')
    prune_and_verify(sys.argv[1])
