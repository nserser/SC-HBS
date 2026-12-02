#!/usr/bin/env python3
import pathlib,sys
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'reference'))
from reference import verify
count=0
for folder in sys.argv[1:]:
    root=pathlib.Path(folder)
    for p in sorted(root.glob('*/trial-*/*.sig')):
        pk=p.with_suffix('.pk').read_bytes();msg=p.with_suffix('.msg').read_bytes();sig=p.read_bytes()
        assert len(pk)==56 and len(sig) in (2348,2508),p
        assert int.from_bytes(sig[:4],'big')==int(p.stem),p
        assert verify(pk,msg,sig),p
        assert not verify(pk,msg+b'!',sig),p
        count+=1
assert count>0
print(f'PASS {count} independent native LMS verifications and altered-message rejections')
