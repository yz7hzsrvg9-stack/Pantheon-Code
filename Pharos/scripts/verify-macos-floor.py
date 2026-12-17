#!/usr/bin/env python3
"""Check the deployment target of all retained Mach-O payloads, read-only."""
from pathlib import Path
import importlib.util
import os
import re
import subprocess
import sys

if len(sys.argv) != 2:
    raise SystemExit('Usage: verify-macos-floor.py ENGINE_DIRECTORY')
module = Path(__file__).with_name('prune_and_verify.py')
spec = importlib.util.spec_from_file_location('pharos_native', module)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
root = Path(sys.argv[1])
checked = 0
for directory, dirs, files in os.walk(root, followlinks=False):
    dirs[:] = [name for name in dirs if not (Path(directory) / name).is_symlink()]
    for name in files:
        path = Path(directory) / name
        if path.is_symlink() or not path.is_file():
            continue
        kind = native.native_kind(path)
        if kind in ('foreign', 'universal'):
            raise SystemExit('Non-arm64 native payload: ' + str(path))
        if kind != 'arm64':
            continue
        result = subprocess.run(['/usr/bin/vtool', '-show-build', str(path)], text=True, capture_output=True)
        versions = re.findall(r'\bminos\s+(\d+(?:\.\d+)*)', result.stdout)
        if result.returncode or not versions:
            raise SystemExit('Cannot inspect macOS deployment target: ' + str(path))
        for version in versions:
            parts = tuple(int(part) for part in version.split('.'))
            if parts + (0,) * max(0, 3 - len(parts)) > (12, 0, 0):
                raise SystemExit('Native payload requires macOS ' + version + ': ' + str(path))
        checked += 1
if checked == 0:
    raise SystemExit('No native payloads found in ' + str(root))
print('Verified macOS 12 deployment targets for', checked, 'arm64 payloads')
