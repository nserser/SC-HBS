#!/usr/bin/env python3
from pathlib import Path
import sys,shutil,json
from matched_evaluate import setup,trial
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'tests'))
from matched_public import verify_baseline
out=Path(sys.argv[1]);out.mkdir()
for scheme in ('haystack','aspen','aspen-stream','prawns','prawns-indexed'):
 d=out/scheme;d.mkdir();root=None
 try:
  root,pub,pin,_=setup(d,scheme,4,3,1,5,4);q=0;ids=[0,1,2];t=d/'transcript';m=b'independent public transcript validation'
  trial(t,root,pub,pin,scheme,4,3,q,ids,1,None,None,m)
  verify_baseline(pub,pin,t,scheme,q,ids)
  dst=d/'public';dst.mkdir()
  for p in (pub/'manifest.bin',pub/'native.pk',pub/'00000000.data'):shutil.copy2(p,dst/p.name)
  (d/'pin.txt').write_text(pin+'\n');(d/'metadata.json').write_text(json.dumps({'scheme':scheme,'q':q,'ids':ids},indent=2)+'\n')
 finally:
  if (d/'setup').exists():shutil.rmtree(d/'setup')
