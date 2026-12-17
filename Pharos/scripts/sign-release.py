#!/usr/bin/env python3
"""Sign every embedded arm64 payload, then seal and verify the Pharos app."""
from pathlib import Path
import importlib.util
import subprocess
import sys

if len(sys.argv) != 2:
    raise SystemExit('Usage: sign-release.py /path/to/Pharos.app')
app = Path(sys.argv[1]).resolve()
engine = app / 'Contents/Resources/Engine'
module = Path(__file__).with_name('prune_and_verify.py')
spec = importlib.util.spec_from_file_location('pharos_native', module)
native = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native)
if not engine.is_dir():
    raise SystemExit('Missing embedded engine: ' + str(engine))
payloads = []
for path in engine.rglob('*'):
    if path.is_symlink() or not path.is_file():
        continue
    kind = native.native_kind(path)
    if kind in ('foreign', 'universal'):
        raise SystemExit('Non-arm64 native payload: ' + str(path))
    if kind == 'arm64':
        payloads.append(path)
if not payloads:
    raise SystemExit('No embedded native payloads found')
for path in sorted(payloads):
    subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none', str(path)], check=True, stdout=subprocess.DEVNULL)
for path in payloads:
    subprocess.run(['/usr/bin/codesign', '--verify', '--strict', str(path)], check=True)
subprocess.run(['/usr/bin/codesign', '--force', '--sign', '-', '--timestamp=none', str(app)], check=True)
subprocess.run(['/usr/bin/codesign', '--verify', '--deep', '--strict', str(app)], check=True)
print('Ad-hoc signed and verified', len(payloads), 'embedded arm64 payloads and the application')
