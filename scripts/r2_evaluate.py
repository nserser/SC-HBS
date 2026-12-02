#!/usr/bin/env python3
"""Local process-separated end-to-end harness. Never use live signing keys for tests.
Given an existing fresh setup from `schbs-r2 dealer`, consume a single chosen leaf.
This harness runs on one host, so reported timings exclude WAN latency.
"""
import argparse, concurrent.futures, json, os, pathlib, subprocess, sys, time

def main():
    p=argparse.ArgumentParser();p.add_argument('binary');p.add_argument('setup');p.add_argument('pin');p.add_argument('output');p.add_argument('--leaf',type=int,default=0);p.add_argument('--workers',type=int,default=4);p.add_argument('--python',action='store_true');a=p.parse_args()
    root=pathlib.Path(a.setup);public=root/'public';out=pathlib.Path(a.output);out.mkdir();m=out/'message.bin';m.write_bytes(b'SC-HBS-R2 public research interoperability test, not a production authorization.')
    man=(public/'manifest.bin').read_bytes();N,t,r,f=[int.from_bytes(man[96+4*i:100+4*i],'big') for i in range(4)];assert r<=t,'harness expects r<=t; protocol permits distinct thresholds'
    q=str(a.leaf);ctx=out/'context.bin';sig=out/'signature.bin';times={}
    def run(*args):
        start=time.perf_counter();z=subprocess.run([a.binary,*map(str,args)],capture_output=True,text=True,check=True);return (time.perf_counter()-start)*1000
    def phase(name,ids,func):
        start=time.perf_counter();
        with concurrent.futures.ThreadPoolExecutor(a.workers) as e:lat=list(e.map(func,ids))
        times[name]={'wall_ms':(time.perf_counter()-start)*1000,'per_process_ms':lat}
    first=list(range(1,t+1));second=list(range(N-t+1,N+1));
    rs=[out/f'receipt-{i}.bin' for i in first];ops=[out/f'opening-{i}.bin' for i in second]
    phase('sign1',first,lambda i:run('sign1',public,root/'private'/str(i),q,m,out/f'receipt-{i}.bin','--approve'))
    times['prepare_ms']=run('prepare',public,a.pin,q,m,ctx,*[v for rec in rs for v in (m,rec)])
    phase('sign2',second,lambda i:run('sign2',public,root/'private'/str(i),ctx,out/f'opening-{i}.bin','--approve'))
    times['combine_ms']=run('combine',public,a.pin,ctx,sig,*ops);times['verify_ms']=run('verify',public/'native.pk',m,sig)
    files=[f for f in public.iterdir() if f.is_file()];times.update({'committee':N,'threshold':t,'randomizer_threshold':r,'f':f,'leaf':a.leaf,'workers':a.workers,'first_ids':first,'second_ids':second,'repository_bytes':sum(f.stat().st_size for f in files),'public_leaf_gate_bytes':(public/f'{a.leaf:08}.gate').stat().st_size,'public_leaf_data_bytes':(public/f'{a.leaf:08}.data').stat().st_size,'manifest_bytes':len(man),'receipt_payloads_bytes':sum(x.stat().st_size for x in rs),'context_bytes':ctx.stat().st_size,'opening_payloads_bytes':sum(x.stat().st_size for x in ops),'signature_bytes':sig.stat().st_size})
    if a.python:subprocess.run([sys.executable,str(pathlib.Path(__file__).resolve().parents[1]/'tests/r2_reference.py'),str(public),a.pin,str(ctx),str(sig),*map(str,ops)],check=True)
    # Post-commit retry in a fresh process must fail; no old state restoration.
    reject=subprocess.run([a.binary,'sign1',str(public),str(root/'private'/str(first[0])),q,str(m),str(out/'forbidden.bin'),'--approve'],capture_output=True,text=True);assert reject.returncode!=0 and not (out/'forbidden.bin').exists()
    (out/'metrics.json').write_text(json.dumps(times,indent=2)+'\n');print(json.dumps(times,indent=2))
if __name__=='__main__':main()
