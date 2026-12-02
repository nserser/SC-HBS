#!/usr/bin/env python3
"""Sequential small pilots; not matched storage or process boundaries."""
import subprocess,sys
from pathlib import Path
root=Path(__file__).resolve().parents[1]
out=Path(sys.argv[1]).resolve();out.mkdir()
(out/'public-fixtures').mkdir()
for n in (4,8):
    for scheme in ('native','haystack','aspen','prawns','prawns-indexed','coded','r2'):
        name=f'{scheme}-{n}'
        with (out/(name+'.csv')).open('w') as csv,(out/(name+'.log')).open('w') as log:
            subprocess.run(['/usr/bin/time','-v',str(root/'target/release/schbs-baselines'),scheme,str(n),str(n*3//4),str(n//4),'5',str(out/'public-fixtures'/name),'1' if scheme=='native' else '3'],stdout=csv,stderr=log,check=True)
        print('PASS',name,flush=True)
subprocess.run([sys.executable,str(root/'tests/baseline_public.py'),str(out/'public-fixtures')],check=True)
