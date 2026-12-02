#!/usr/bin/env python3
"""Interleaved comparisons on identical released transcripts. No private state operations."""
import json,pathlib,random,statistics as st,sys,tempfile
from role_ablation import Service
import matched_evaluate as me
base=pathlib.Path(sys.argv[1]);out=pathlib.Path(sys.argv[2]);records=[]
with tempfile.TemporaryDirectory(prefix='fixed-public-') as name:
    tmp=pathlib.Path(name)
    for scheme in ('r2','coded'):
        d=base/scheme;meta=json.loads((d/'metrics.json').read_text());tr=meta['trials'][-1];q=tr['q'];ids=tr['ids'];td=d/f"trial-{tr['logical_index']:04}";pub=d/'public-transcript';pin=(pub/'pin.txt').read_text().strip();msg=td/'message.bin';expected=(td/'signature.bin').read_bytes();exe=me.BIN/('schbs-r2' if scheme=='r2' else 'schbs-coded')
        c=Service([exe,'resident-combiner',pub,pin]);r=Service([exe,'resident-combiner-reverify',pub,pin]) if scheme=='r2' else None
        try:
            for i in range(11):
                modes=['fresh','resident']+(['resident-reverify'] if r else []);random.Random(1201+i).shuffle(modes)
                for mode in modes:
                    dest=tmp/f'{scheme}-{mode}-{i}.sig';ctx=tmp/f'{scheme}-{mode}-{i}.ctx';prepare=0.
                    if scheme=='r2':
                        receipts=[td/f'first-{i}.bin' for i in ids];opens=[td/f'second-{i}.bin' for i in ids]
                        args=['prepare',q,msg,ctx,*[v for rec in receipts for v in (msg,rec)]]
                        if mode=='fresh':
                            prepare=me.run([exe,'prepare',pub,pin,*args[1:]])[0];combine=me.run([exe,'combine',pub,pin,ctx,dest,*opens])[0]
                        else:
                            service=r if mode=='resident-reverify' else c;prepare=service.call(args)[0];combine=service.call(['combine',ctx,dest,*opens])[0]
                        assert ctx.read_bytes()==(td/'context.bin').read_bytes()
                    else:
                        opens=[td/f'first-{i}.bin' for i in ids]
                        if mode=='fresh':combine=me.run([exe,'combine',pub,pin,q,msg,dest,*opens])[0]
                        else:combine=c.call(['combine',q,msg,dest,*opens])[0]
                    assert dest.read_bytes()==expected
                    records.append(dict(scheme=scheme,mode=mode,trial=i,prepare_ms=prepare,combine_ms=combine))
        finally:
            c.close()
            if r:r.close()
out.write_text(json.dumps(records,indent=2)+'\n')
for scheme in ('r2','coded'):
    for mode in sorted({x['mode'] for x in records if x['scheme']==scheme}):
        v=[x['combine_ms'] for x in records if x['scheme']==scheme and x['mode']==mode];print(scheme,mode,len(v),f'median={st.median(v):.3f} ms range={min(v):.3f}..{max(v):.3f}')
print('PASS',len(records),'identical-signature and exact-context checks')
