#!/usr/bin/env python3
"""Fresh-process, file-backed, local research comparison. Optional round-barrier TCP
relay with application-level latency and rate shaping; NOT actual WAN services.
All provisioning is disposable; never use production keys. Each setup is isolated.
"""
import argparse, concurrent.futures as cf, itertools, json, math, os, pathlib, random, re, socket, struct, subprocess, sys, time
ROOT=pathlib.Path(__file__).resolve().parents[1]
BIN=ROOT/'target/release'
SCHEMES=('coded','r2','haystack','haystack-designated','aspen','aspen-stream','prawns','prawns-indexed')

def run(args):
    start=time.perf_counter_ns();p=subprocess.run([str(x) for x in args],capture_output=True,text=True)
    ms=(time.perf_counter_ns()-start)/1e6
    if p.returncode: raise RuntimeError(f'{args[0]} {args[1]}: {p.stderr.strip()}')
    return ms,p.stdout,p.stderr

def packed_message(q,m,j=None):
    return struct.pack('>II',q,len(m))+m+(struct.pack('>Q',j) if j is not None else b'')

def relay_many(payloads,rtt,mbps):
    """One actual TCP loopback connection per payload. Independent links. One-way
    delay and serialization are applied in the receiver as a barrier; no kernel
    shaping, congestion, loss, TLS, NIC bottleneck, or overlapping computation.
    Count payload bytes; 4-byte relay frame counted separately."""
    if rtt is None:return 0.
    def one(data):
        with socket.socket() as listener:
            listener.bind(('127.0.0.1',0));listener.listen(1)
            with socket.socket() as sender:
                sender.settimeout(10);sender.connect(listener.getsockname());receiver,_=listener.accept()
                with receiver:
                    receiver.settimeout(10)
                    # avoid deadlock on payload larger than send buffer: concurrent send.
                    packet=struct.pack('>I',len(data))+data
                    with cf.ThreadPoolExecutor(1) as pool:
                        sent=pool.submit(sender.sendall,packet)
                        received=bytearray()
                        while len(received)<len(packet):
                            b=receiver.recv(min(65536,len(packet)-len(received)))
                            if not b:raise RuntimeError('relay short read')
                            received+=b
                        sent.result()
                    if received!=packet:raise RuntimeError('relay mismatch')
                    # barrier deliberately serializes link propagation and computation
                    time.sleep(rtt/2000+(len(packet)*8/(mbps*1e6) if mbps else 0))
    start=time.perf_counter_ns()
    with cf.ThreadPoolExecutor(max_workers=len(payloads)) as pool:list(pool.map(one,payloads))
    return (time.perf_counter_ns()-start)/1e6

def size(p):return sum(f.stat().st_size for f in p.rglob('*') if f.is_file())
def file_alloc(p):return sum(f.stat().st_blocks*512 for f in p.rglob('*') if f.is_file())
def setup(out,scheme,n,t,f,h,workers):
    root=out/'setup'; pub=root/'public'
    if scheme=='coded':cmd=[BIN/'schbs-coded','dealer',root,n,t,f,h,4,workers]
    elif scheme=='r2':cmd=[BIN/'schbs-r2','dealer',root,n,t,t,f,h,4,4,workers]
    else:cmd=[BIN/'baseline-disk','dealer',scheme,root,n,t,f,h]
    start=time.perf_counter_ns();p=subprocess.run(['/usr/bin/time','-v',*map(str,cmd)],capture_output=True,text=True);ms=(time.perf_counter_ns()-start)/1e6
    (out/'setup.log').write_text(p.stdout+p.stderr)
    if p.returncode:raise RuntimeError(f'setup failed: {p.stderr[:1000]}')
    pin=re.search(r'Trusted manifest pin: ([0-9a-f]{64})',p.stdout)[1]
    rss=re.search(r'Maximum resident set size \(kbytes\):\s*(\d+)',p.stderr)
    priv=root/'private' if scheme in ('coded','r2') else root
    # baseline trustee subdirectories only, not public repo
    private_dirs=list(priv.iterdir()) if scheme in ('coded','r2') else list(root.glob('trustee-*'))
    private_bytes=sum(size(d) for d in private_dirs);private_alloc=sum(file_alloc(d) for d in private_dirs)
    return root,pub,pin,{'setup_ms':ms,'setup_workers':workers if scheme in ('coded','r2') else (4 if scheme=='aspen-stream' else 1),'dealer_rss_kib':int(rss[1]) if rss else None,'public_bytes':size(pub),'public_allocated_bytes':file_alloc(pub),'private_bytes_initial':private_bytes,'private_allocated_initial':private_alloc}

def trial(out,root,pub,pin,scheme,n,t,q,ids,workers,rtt,mbps,message):
    out.mkdir();m=out/'message.bin';m.write_bytes(message);j=sum(1<<i for i in ids);sig=out/'signature.bin';ctx=out/'context.bin'
    binary=BIN/({'coded':'schbs-coded','r2':'schbs-r2'}.get(scheme,'baseline-disk'))
    is_ours=scheme in ('coded','r2');hay=scheme.startswith('haystack');two=hay or scheme=='r2'
    private=lambda i:root/'private'/str(i+1) if is_ours else root/f'trustee-{i}'
    metrics={'q':q,'ids':ids,'rtt_ms':rtt,'mbps_per_link':mbps,'workers':workers,'request_bytes':0,'response_bytes':0,'relay_frame_bytes':0,'relay_ms':0.,'phase1_ms':0.,'prepare_ms':0.,'phase2_ms':0.,'combine_ms':0.}
    def exchange(name,inputs,outputs,func):
        metrics['request_bytes']+=sum(map(len,inputs));metrics['relay_ms']+=relay_many(inputs,rtt,mbps)
        start=time.perf_counter_ns()
        with cf.ThreadPoolExecutor(workers) as pool: times=list(pool.map(func,ids))
        metrics[name+'_ms']=(time.perf_counter_ns()-start)/1e6;metrics[name+'_per_process_ms']=times
        data=[f.read_bytes() for f in outputs];metrics['response_bytes']+=sum(map(len,data));metrics['relay_ms']+=relay_many(data,rtt,mbps);metrics['relay_frame_bytes']+=4*(len(inputs)+len(data)) if rtt is not None else 0
    st=time.perf_counter_ns();first=[out/f'first-{i}.bin' for i in ids]
    req=packed_message(q,message,None if is_ours or hay else j)
    def first_call(i):
        dst=out/f'first-{i}.bin';args=[binary,'sign1' if scheme=='r2' else 'sign',pub,private(i),q,m]
        if not is_ours:args.append(j)
        return run([*args,dst,'--approve'])[0]
    exchange('phase1',[req]*t,first,first_call)
    final=first
    if two:
        args=[binary,'prepare',pub,pin,q]
        if scheme=='r2':args += [m,ctx,*[v for rec in first for v in (m,rec)]]
        else:args += [ctx,*first]
        metrics['prepare_ms']=run(args)[0];c=ctx.read_bytes();final=[out/f'second-{i}.bin' for i in ids]
        if hay:
            contexts=[]
            for k,i in enumerate(ids):
                cc=out/f'ctx-{i}.bin';cc.write_bytes(c[:32]+c[32*(k+1):32*(k+2)]);contexts.append(cc)
            inputs=[struct.pack('>I',q)+p.read_bytes() for p in contexts]
            def second(i):return run([binary,'sign2',pub,private(i),q,out/f'ctx-{i}.bin',out/f'second-{i}.bin','--approve'])[0]
        else:
            inputs=[c]*t
            def second(i):return run([binary,'sign2',pub,private(i),ctx,out/f'second-{i}.bin','--approve'])[0]
        exchange('phase2',inputs,final,second)
    if scheme=='coded': args=[binary,'combine-sequential' if workers==1 else 'combine',pub,pin,q,m,sig,*final]
    elif scheme=='r2':args=[binary,'combine',pub,pin,ctx,sig,*final]
    else:args=[binary,'combine',pub,pin,q,m,j,ctx if hay else '-',sig,*final]
    metrics['combine_ms']=run(args)[0];metrics['online_wall_ms']=(time.perf_counter_ns()-st)/1e6
    metrics['role_wall_ms']=sum(metrics[k] for k in ('phase1_ms','prepare_ms','phase2_ms','combine_ms'))
    metrics['verify_ms']=run([BIN/'schbs-r2','verify',pub/'native.pk',m,sig])[0];metrics['signature_bytes']=sig.stat().st_size
    # baseline_public.py convention; only public signature/key/message released
    (out/f'{q:05}.pk').write_bytes((pub/'native.pk').read_bytes());(out/f'{q:05}.msg').write_bytes(message);(out/f'{q:05}.sig').write_bytes(sig.read_bytes())
    return metrics

def main():
    ap=argparse.ArgumentParser();ap.add_argument('output',type=pathlib.Path);ap.add_argument('--schemes',nargs='+',choices=SCHEMES,default=['coded','r2','haystack','aspen','prawns','prawns-indexed']);ap.add_argument('--n',type=int,default=4);ap.add_argument('--height',type=int,default=5);ap.add_argument('--trials',type=int,default=5);ap.add_argument('--workers',type=int,default=4);ap.add_argument('--setup-workers',type=int,default=4);ap.add_argument('--network',action='store_true');ap.add_argument('--designated',action='store_true');ap.add_argument('--capacity-workload',type=int,default=0);ap.add_argument('--fixed-quorum',action='store_true',help='attempt trials signatures with first t trustees; Haystack uses allocated leaves');ap.add_argument('--fixed-quorum-index',type=int,default=0);ap.add_argument('--last-leaf',action='store_true');ap.add_argument('--check-transcript',action='store_true');a=ap.parse_args();n=a.n;t=3*n//4;f=n//4;L=2**a.height;C=math.comb(n,t);a.output.mkdir(parents=True,exist_ok=False)
    assert a.trials>0 and a.workers in (1,4) and a.setup_workers in (1,4)
    # all profiles use identical ordered quorum schedule, except designated restrictions.
    qs=list(itertools.combinations(range(n),t)) if C<=L else [tuple(range(t))]
    if a.fixed_quorum:
        assert C<=L and 0<=a.fixed_quorum_index<C
        qs=[qs[a.fixed_quorum_index]]
    elif a.designated:qs=[tuple(range(t))]
    jobs=[(None,None)]*a.trials
    if a.network: jobs += [(r,b) for r,b in [(0,1000),(20,100),(80,100),(200,20)] for _ in range(3)]
    # capacity-matched workload: same fixed number of signatures per quorum; allocate all C,
    # shared schemes use same chronological quorum sequence, native height separately configured.
    if a.capacity_workload:
        if C>L:raise ValueError('capacity workload exceeds native allocation')
        jobs=[(None,None)]*(C*a.capacity_workload)
    if len(jobs)>L:raise ValueError('too many trials for native capacity')
    random.Random(20261201).shuffle(jobs)
    failures=[];order=a.schemes[:];random.Random(20261201).shuffle(order)
    for scheme in order:
        d=a.output/scheme;d.mkdir();print('START',scheme,n,a.height,flush=True)
        if scheme=='haystack' and C>L or scheme=='haystack-designated' and not a.designated and C<=L: print('SKIP allocation',scheme,flush=True);failures.append({'scheme':scheme,'reason':'allocation incompatible with schedule'});continue
        root=None
        try:
            root,pub,pin,setup_data=setup(d,scheme,n,t,f,a.height,a.setup_workers);records=[]
            print('SETUP',scheme,setup_data['setup_ms'],flush=True)
            for k,(r,b) in enumerate(jobs):
                q=a.fixed_quorum_index+k*C if a.fixed_quorum and scheme=='haystack' else k
                if a.last_leaf and k==len(jobs)-1:
                    assert not a.fixed_quorum and (a.designated or C>L)
                    q=L-1
                if q>=L:
                    print('CAPACITY_EXHAUSTED',scheme,'completed',k,'requested',len(jobs),flush=True);break
                ids=qs[k%len(qs)];message=f'SC-HBS matched research workload {k:08}'.encode()
                tr=trial(d/f'trial-{k:04}',root,pub,pin,scheme,n,t,q,ids,a.workers,r,b,message);tr['logical_index']=k;records.append(tr)
                (d/'metrics.json').write_text(json.dumps({'scheme':scheme,'n':n,'t':t,'f':f,'height':a.height,'setup':setup_data,'requested_trials':len(jobs),'fixed_quorum':a.fixed_quorum,'trials':records},indent=2)+'\n')
            if a.check_transcript:
                # Outside timed online trials. Retain only public fixture material.
                import shutil
                last=records[-1];q=last['q'];td=d/f'trial-{len(records)-1:04}';ids=last['ids'];fd=d/'public-transcript';fd.mkdir()
                for name in ['manifest.bin','native.pk',f'{q:08}.data',f'{q:08}.roots',f'{q:08}.gate']:
                    if (pub/name).exists():shutil.copy2(pub/name,fd/name)
                (fd/'pin.txt').write_text(pin+'\n')
                if scheme=='coded':cmd=[sys.executable,ROOT/'tests/coded_reference.py',fd,pin,q,td/'message.bin',td/'signature.bin',*[td/f'first-{i}.bin' for i in ids]]
                elif scheme=='r2':cmd=[sys.executable,ROOT/'tests/r2_reference.py',fd,pin,td/'context.bin',td/'signature.bin',*[td/f'second-{i}.bin' for i in ids]]
                else:cmd=[sys.executable,ROOT/'tests/matched_public.py',fd,pin,td,scheme,q,','.join(map(str,ids))]
                z=subprocess.run(list(map(str,cmd)),capture_output=True,text=True,check=True);(d/'transcript-check.txt').write_text(z.stdout+z.stderr);print(z.stdout.strip(),flush=True)
            # per-file private records measured after all runs, including consumed-state growth.
            priv=root/'private' if scheme in ('coded','r2') else root
            private_dirs=list(priv.iterdir()) if scheme in ('coded','r2') else list(root.glob('trustee-*'))
            setup_data['private_bytes_final']=sum(size(x) for x in private_dirs)
            setup_data['private_allocated_final']=sum(file_alloc(x) for x in private_dirs)
            (d/'metrics.json').write_text(json.dumps({'scheme':scheme,'n':n,'t':t,'f':f,'height':a.height,'setup':setup_data,'requested_trials':len(jobs),'fixed_quorum':a.fixed_quorum,'trials':records},indent=2)+'\n')
            print('PASS',scheme,len(records),flush=True)
        except Exception as e:
            failures.append({'scheme':scheme,'reason':str(e)});print('FAILED',scheme,str(e),flush=True)
        finally:
            import shutil
            if (d/'setup').exists():shutil.rmtree(d/'setup')
    (a.output/'failures.json').write_text(json.dumps(failures,indent=2)+'\n')
    if failures:print('Not all configurations completed:',failures,flush=True)
if __name__=='__main__':main()
