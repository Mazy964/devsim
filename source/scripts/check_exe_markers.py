# -*- coding: utf-8 -*-
"""通用产物标志核对：python check_exe_markers.py <exe> <marker1> <marker2> ..."""
import os
import sys

from PyInstaller.archive.readers import CArchiveReader, ZlibArchiveReader

EXE = sys.argv[1]
MARKS = sys.argv[2:]
MODULES = ('CDHCPModbusServer', 'virtual_net')


def collect(code, out):
    for c in code.co_consts:
        if isinstance(c, str):
            out.add(c)
        elif hasattr(c, 'co_consts'):
            collect(c, out)
    out.update(code.co_names)
    out.update(code.co_varnames)


reader = CArchiveReader(EXE)
pyz = [str(k) for k in reader.toc if str(k).endswith('.pyz')][0]
tmp = os.path.join(os.environ.get('TEMP', '.'), '_markers.pyz')
with open(tmp, 'wb') as f:
    f.write(reader.extract(pyz))
z = ZlibArchiveReader(tmp)
strings = set()
for mod in MODULES:
    try:
        collect(z.extract(mod), strings)
    except Exception:
        pass
os.remove(tmp)

bad = 0
for m in MARKS:
    hit = any(m in s for s in strings)
    print('%s 标志 %s' % ('[OK]  ' if hit else '[FAIL]', m))
    bad += 0 if hit else 1
print('%d/%d 命中' % (len(MARKS) - bad, len(MARKS)))
sys.exit(1 if bad else 0)
