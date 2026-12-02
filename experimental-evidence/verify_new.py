#!/usr/bin/env python3
"""Verify all 242 new public signatures and altered-message rejection with v0.8 Python reference."""
from pathlib import Path
import sys
if len(sys.argv)!=2: raise SystemExit('usage: verify_new.py /path/to/schbs-v0.8')
sys.path.insert(0,str(Path(sys.argv[1]).resolve()/'reference'))
from reference import verify
root=Path(__file__).resolve().parent/'new'; count=0
for p in sorted(root.rglob('*.sig')):
 pk=p.with_suffix('.pk').read_bytes();msg=p.with_suffix('.msg').read_bytes();sig=p.read_bytes()
 assert len(pk)==56 and len(sig) in (2348,2508),p
 assert int.from_bytes(sig[:4],'big')==int(p.stem),p
 assert verify(pk,msg,sig),p
 assert not verify(pk,msg+b'!',sig),p
 count+=1
assert count==242,count
print(f'PASS {count} independent native LMS verifications and altered-message rejections')
