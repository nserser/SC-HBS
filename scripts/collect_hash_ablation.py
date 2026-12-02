#!/usr/bin/env python3
"""Collect only public artifacts from completed hash-backend benchmark runs."""
import csv, json, pathlib, shutil, statistics, sys
root=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(root/'reference'))
from reference import verify
out=pathlib.Path(sys.argv[1]);out.mkdir(parents=True,exist_ok=True)
rows=[];counts=0
for src in map(pathlib.Path,sys.argv[2:]):
    name=src.name.removeprefix('hash-ablation-');dest=out/'runs'/name;dest.mkdir(parents=True,exist_ok=True)
    failures=json.loads((src/'failures.json').read_text());assert not failures,(src,failures)
    shutil.copy2(src/'failures.json',dest/'failures.json')
    for p in sorted(src.glob('*/metrics.json')):
        a=json.loads(p.read_text());scheme=a['scheme'];r=a['trials'];assert len(r)==a['requested_trials'];d=dest/scheme;d.mkdir(exist_ok=True)
        for f in ('metrics.json','setup.log','transcript-check.txt'):shutil.copy2(p.parent/f,d/f)
        shutil.copytree(p.parent/'public-transcript',d/'public-transcript',dirs_exist_ok=True)
        for k,t in enumerate(r):
            td=p.parent/f'trial-{k:04}';dd=d/td.name;dd.mkdir(exist_ok=True)
            q=t['q'];pk=td/f'{q:05}.pk';msg=td/f'{q:05}.msg';sig=td/f'{q:05}.sig';assert verify(pk.read_bytes(),msg.read_bytes(),sig.read_bytes());assert not verify(pk.read_bytes(),msg.read_bytes()+b'!',sig.read_bytes());counts+=1
            for z in (pk,msg,sig):shutil.copy2(z,dd/z.name)
            if k==len(r)-1:
                for z in td.iterdir():
                    if z.is_file():shutil.copy2(z,dd/z.name)
        z=dict(run=name,scheme=scheme,n=a['n'],t=a['t'],height=a['height'],trials=len(r),**a['setup'])
        for field in ('online_wall_ms','phase1_ms','prepare_ms','phase2_ms','combine_ms','verify_ms','request_bytes','response_bytes'):
            vals=[x[field] for x in r];z[field+'_median']=statistics.median(vals);z[field+'_min']=min(vals);z[field+'_max']=max(vals)
        rows.append(z)
with (out/'measurements.csv').open('w',newline='') as f:
    w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
print('PASS independent LMS verification and altered-message rejection:',counts,'signatures;',len(rows),'complete setup/profile records')
