#!/usr/bin/env python3
"""Identical released transcript, interleaved process timings, no signing state reused."""
import json, os, pathlib, random, statistics, subprocess, sys, tempfile, time
root=pathlib.Path(__file__).resolve().parents[1];b=root/'target/release';modes=['legacy','fetched','prefix'];jobs=[]
for rep in range(9):
    z=[(s,mode,rep) for s in ('coded','r2','native') for mode in modes];random.Random(854+rep).shuffle(z);jobs+=z
records=[]
with tempfile.TemporaryDirectory() as tmp:
    tmp=pathlib.Path(tmp)
    for i,(scheme,mode,rep) in enumerate(jobs):
        env=dict(os.environ,SCHBS_HASH_BACKEND=mode)
        sig=tmp/f'{i}.sig'
        if scheme=='coded':
            d=root/'test-vectors/coded-h5-N40';args=[b/'schbs-coded','combine',d/'public',(d/'pin.txt').read_text().strip(),(d/'leaf.txt').read_text().strip(),d/'message.bin',sig,*sorted(d.glob('opening-*.bin'))]
        elif scheme=='r2':
            d=root/'test-vectors/r2-h10';args=[b/'schbs-r2','combine',d/'public',(d/'pin.txt').read_text().strip(),d/'context.bin',sig,*sorted(d.glob('opening-*.bin'))]
        else:args=[b/'schbs-cli','rfc-root']
        start=time.perf_counter_ns();p=subprocess.run(list(map(str,args)),capture_output=True,check=True,env=env);ms=(time.perf_counter_ns()-start)/1e6
        if scheme=='native':assert p.stdout.decode().strip()=='0000000600000003d08fabd4a2091ff0a8cb4ed834e7453432a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e'
        else:assert sig.read_bytes()==(d/'signature.bin').read_bytes()
        records.append(dict(scheme=scheme,backend=mode,trial=rep,wall_ms=ms))
path=pathlib.Path(sys.argv[1]);path.write_text(json.dumps(records,indent=2)+'\n')
for s in ('coded','r2','native'):
    for mode in modes:
        v=[x['wall_ms'] for x in records if x['scheme']==s and x['backend']==mode];print(s,mode,len(v),f'median={statistics.median(v):.3f} ms range={min(v):.3f}..{max(v):.3f}')
print('PASS: all',len(records),'fixed-artifact checks, identical bytes')
