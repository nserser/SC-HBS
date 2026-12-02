#!/usr/bin/env python3
"""Collect only public benchmark artifacts, never private setup directories."""
from pathlib import Path
import shutil,sys,json
src=Path(sys.argv[1]);dst=Path(sys.argv[2]);dst.mkdir(parents=True,exist_ok=True)
def cp(p):
    q=dst/p.relative_to(src);q.parent.mkdir(parents=True,exist_ok=True);shutil.copy2(p,q)
for d in sorted(src.iterdir()):
    if not d.is_dir():continue
    if (d/'failures.json').exists():cp(d/'failures.json')
    for s in sorted(d.iterdir()):
        if not s.is_dir():continue
        # No incomplete setup is represented as a successful profile.
        if not (s/'metrics.json').exists():continue
        for name in ('metrics.json','setup.log','transcript-check.txt'):
            if (s/name).exists():cp(s/name)
        a=json.loads((s/'metrics.json').read_text());ts=a['trials']
        for k,r in enumerate(ts):
            t=s/f'trial-{k:04}';
            for ext in ('.pk','.msg','.sig'):
                for p in t.glob('*'+ext):cp(p)
        if (s/'public-transcript').exists():
            for p in (s/'public-transcript').iterdir():
                assert p.name in ('manifest.bin','native.pk','pin.txt') or p.suffix in ('.data','.roots','.gate');cp(p)
            t=s/f'trial-{len(ts)-1:04}'
            for p in t.iterdir():
                if p.name in ('message.bin','signature.bin','context.bin') or p.name.startswith(('first-','second-','ctx-')):cp(p)
print('Collected',sum(1 for _ in dst.rglob('*.sig')),'public signatures')
