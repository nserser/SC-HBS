#!/usr/bin/env python3
"""Independent RFC-compatible LMS checking of public pilot artifacts."""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reference'))
from reference import verify
root=Path(sys.argv[1]) if len(sys.argv)>1 else Path(__file__).resolve().parents[1]/'validation/baselines/public-fixtures'
count=0
for p in sorted(root.glob('*/*.sig')):
    pk=p.with_suffix('.pk').read_bytes(); msg=p.with_suffix('.msg').read_bytes(); sig=p.read_bytes()
    assert len(pk)==56 and len(sig)==2348
    assert int.from_bytes(sig[:4],'big')==int(p.stem)
    assert verify(pk,msg,sig),p
    assert not verify(pk,msg+b'!',sig),p
    count+=1
assert count>0
print(f'PASS: {count} independent LMS verifications and altered-message rejections')
