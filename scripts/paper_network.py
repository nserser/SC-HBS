#!/usr/bin/env python3
"""Matched prefix/GFNI resident latency experiment. Application-level emulation.
Use disposable state only. Fresh process results are not mixed with resident results.
"""
import argparse, concurrent.futures as cf, json, os, pathlib, random, shutil, sys, time
import matched_evaluate as me
from role_ablation import Service
sys.path.insert(0,str(me.ROOT/'reference'))
from reference import verify
p=argparse.ArgumentParser();p.add_argument('out',type=pathlib.Path);p.add_argument('--scheme',required=True,choices=['coded','r2','aspen-stream','haystack-designated']);p.add_argument('--height',type=int,default=5);a=p.parse_args()
a.out.mkdir(mode=0o700,parents=True,exist_ok=False)
n,t,f=40,30,10;L=2**a.height;ids=tuple(range(t));scheme=a.scheme
conditions=[(None,None),(20,100),(80,100),(200,20)];jobs=[]
for block in range(3):
 order=conditions[:];random.Random(3620+block).shuffle(order);jobs.extend((block,*x) for x in order)
services=[];original=me.run
try:
 root,pub,pin,setup=me.setup(a.out,scheme,n,t,f,a.height,4);print('SETUP',scheme,setup,flush=True)
 ours=scheme in ('coded','r2');binary=me.BIN/({'coded':'schbs-coded','r2':'schbs-r2'}.get(scheme,'baseline-disk'))
 private=lambda i:root/'private'/str(i+1) if ours else root/f'trustee-{i}'
 start=time.perf_counter_ns()
 with cf.ThreadPoolExecutor(4) as pool:
  for service in pool.map(lambda i:Service([binary,'resident-trustee',pub,private(i),'--trusted-local-benchmark']),range(n)):services.append(service)
 trustees={str(private(i)):services[i] for i in range(n)};coord=Service([binary,'resident-combiner',pub,pin]);services.append(coord)
 init={'all_service_start_ms':(time.perf_counter_ns()-start)/1e6,'trustee_init_ms':[s.init_ms for s in services[:n]],'coordinator_init_ms':coord.init_ms,'trustee_rss_kib':[s.rss() for s in services[:n]],'coordinator_rss_kib':coord.rss()}
 trials=[]
 for k,(block,rtt,mbps) in enumerate(jobs):
  q=L-1 if k==len(jobs)-1 else k;msg=f'v0.36 network block {block:02d} job {k:02d}'.encode();td=a.out/f'trial-{k:04}'
  def route(args):
   args=list(map(str,args));cmd=args[1]
   if cmd in ('sign','sign1','sign2'):return trustees[args[3]].call([cmd,*args[4:]])
   if cmd.startswith('combine') or cmd=='prepare':return coord.call([cmd,*args[4:]])
   return original(args)
  me.run=route;tr=me.trial(td,root,pub,pin,scheme,n,t,q,ids,4,rtt,mbps,msg);me.run=original
  pk=(pub/'native.pk').read_bytes();sig=(td/'signature.bin').read_bytes();assert verify(pk,msg,sig) and not verify(pk,msg+b'!',sig);assert len(sig)==(2508 if a.height==10 else 2348);assert int.from_bytes(sig[:4],'big')==q
  tr.update(mode='resident',block=block,logical_index=k,independent_native_verified=True);trials.append(tr)
  print('TRIAL',scheme,rtt,q,round(tr['online_wall_ms'],2),flush=True)
 (a.out/'metrics.json').write_text(json.dumps(dict(scheme=scheme,n=n,t=t,f=f,height=a.height,setup=setup,initialization=init,trials=trials,backend={k:os.environ.get(k) for k in ['SCHBS_HASH_BACKEND','SCHBS_DEALER_ARITHMETIC','SCHBS_DEALER_DIRECTION']}),indent=2)+'\n')
 print('PASS',scheme,len(trials),flush=True)
finally:
 me.run=original
 for s in services:s.close()
 if (a.out/'setup').exists():shutil.rmtree(a.out/'setup')
