#!/usr/bin/env python3
"""Package cumulative public source/artifacts; assert every ancestor is retained."""
from pathlib import Path
import zipfile,hashlib,sys
root=Path(__file__).resolve().parents[1];old=Path(sys.argv[1]);out=Path(sys.argv[2]);exclude={'target','__pycache__','.git'}
with zipfile.ZipFile(old) as z:
    entries={Path(i.filename).relative_to(Path(i.filename).parts[0]):i for i in z.infolist() if not i.is_dir()}
    modified=[]
    for p,i in entries.items():
        assert (root/p).is_file(),p
        if (root/p).read_bytes()!=z.read(i):modified.append(str(p))
    print('Inherited',len(entries),'identical',len(entries)-len(modified),'modified',modified)
    assert sorted(modified)==['README.md','crates/schbs-baselines/src/lib.rs']
files=[]
for p in root.rglob('*'):
    rel=p.relative_to(root)
    if exclude.intersection(rel.parts) or not p.is_file():continue
    assert 'setup' not in rel.parts and 'private-disposable' not in rel.parts and not p.name.endswith(('.db','.db-wal','.db-journal','.lock')) or p.name=='Cargo.lock',rel
    assert p.name not in ('keys.bin','seed.bin','provision.bin','role.lock','state.lock'),rel
    files.append(p)
# Preserve archive mode (including executable scripts) from disk; stable root name.
with zipfile.ZipFile(out,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=5) as z:
    for p in sorted(files):z.write(p,Path('schbs-v0.5')/p.relative_to(root))
with zipfile.ZipFile(out) as z:assert z.testzip() is None
print('Packaged',len(files),'files',out.stat().st_size,'bytes',hashlib.sha256(out.read_bytes()).hexdigest())
