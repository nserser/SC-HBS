#!/usr/bin/env python3
"""Local, trusted benchmark IPC. Fresh/light/resident modes use disjoint monotonically
increasing leaves of the SAME setup. No state copying. Public artifacts only retained.
Resident startup timed separately; all modes still sync state and response files.
"""
import argparse, concurrent.futures as cf, itertools, json, math, os, pathlib, random, select, shutil, subprocess, sys, time
import matched_evaluate as me
if os.environ.get('SCHBS_BIN_DIR'): me.BIN=pathlib.Path(os.environ['SCHBS_BIN_DIR'])

class Service:
    def __init__(self,args):
        start=time.perf_counter_ns()
        self.p=subprocess.Popen(list(map(str,args)),stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,text=True,bufsize=1)
        try:
            if self.response()!='READY':raise RuntimeError('resident initialization rejected')
        except BaseException:
            self.p.kill();self.p.wait();raise
        self.init_ms=(time.perf_counter_ns()-start)/1e6
    def response(self):
        if not select.select([self.p.stdout],[],[],120)[0]:raise TimeoutError('resident response')
        line=self.p.stdout.readline()
        if not line:raise RuntimeError('resident terminated')
        return line.rstrip('\n')
    def call(self,args,expect=True):
        args=list(map(str,args))
        if any('\n' in s or '\t' in s for s in args):raise ValueError('IPC path')
        start=time.perf_counter_ns();self.p.stdin.write('\t'.join(args)+'\n');self.p.stdin.flush();r=self.response()
        if (r=='OK')!=expect:raise RuntimeError(f'unexpected resident response {r}')
        return (time.perf_counter_ns()-start)/1e6,r,''
    def close(self):
        if self.p.poll() is None:
            try:self.p.stdin.write('quit\n');self.p.stdin.flush();self.p.wait(timeout=5)
            except (OSError,subprocess.TimeoutExpired):self.p.kill();self.p.wait()
        self.p.stdin.close();self.p.stdout.close()
    def rss(self):
        return int(next(l.split()[1] for l in pathlib.Path(f'/proc/{self.p.pid}/status').read_text().splitlines() if l.startswith('VmRSS:')))

def execute(args):
    n=args.n;t=3*n//4;f=n//4;L=2**args.height
    args.output.mkdir(parents=True,exist_ok=False)
    results=[];fail=[]
    for scheme in args.schemes:
        d=args.output/scheme;d.mkdir();services=[];original=me.run
        print('START',scheme,n,args.height,flush=True)
        try:
            root,pub,pin,setup=me.setup(d,scheme,n,t,f,args.height,4)
            print('SETUP',scheme,setup['setup_ms'],flush=True)
            ours=scheme in ('coded','r2');binary=me.BIN/({'coded':'schbs-coded','r2':'schbs-r2'}.get(scheme,'baseline-disk'))
            private=lambda i:root/'private'/str(i+1) if ours else root/f'trustee-{i}'
            # Start all eligible trustees with same four-worker budget; each process serves serial requests.
            start=time.perf_counter_ns()
            with cf.ThreadPoolExecutor(4) as pool:
                for service in pool.map(lambda i:Service([binary,'resident-trustee',pub,private(i),'--trusted-local-benchmark']),range(n)):
                    services.append(service)
            trustees={str(private(i)):services[i] for i in range(n)}
            compact_trustees={}
            if args.compact:
                with cf.ThreadPoolExecutor(4) as pool:
                    for i,service in enumerate(pool.map(lambda i:Service([binary,'resident-trustee-compact',pub,private(i),'--trusted-local-benchmark']),range(n))):
                        services.append(service);compact_trustees[str(private(i))]=service
            coordinator=Service([binary,'resident-combiner',pub,pin]);services.append(coordinator)
            reverify=Service([binary,'resident-combiner-reverify',pub,pin]) if scheme=='r2' else None
            if reverify:services.append(reverify)
            initialization={'all_service_start_ms':(time.perf_counter_ns()-start)/1e6,'trustee_init_ms':[s.init_ms for s in services[:n]],'coordinator_init_ms':coordinator.init_ms,'trustee_rss_kib':[s.rss() for s in services[:n]],'coordinator_rss_kib':coordinator.rss()}
            if args.compact:
                initialization['compact_trustee_init_ms']=[s.init_ms for s in compact_trustees.values()]
                initialization['compact_trustee_rss_kib']=[s.rss() for s in compact_trustees.values()]
                initialization['compact_descriptor_bytes']=(pub/'compact.bin').stat().st_size
                initialization['gate_index_bytes']=(pub/'gate-index.bin').stat().st_size if (pub/'gate-index.bin').exists() else 0
            modes=['fresh','resident']+(['light'] if ours else [])+(['resident-reverify'] if scheme=='r2' else [])+(['compact','resident-compact'] if args.compact else [])
            qs=list(itertools.combinations(range(n),t)) if math.comb(n,t)<=L and scheme!='haystack-designated' else [tuple(range(t))]
            jobs=[];rng=random.Random(9107)
            for k in range(args.trials):
                order=modes[:];rng.shuffle(order);jobs.extend(order)
            assert len(jobs)<=L
            trials=[]
            for k,mode in enumerate(jobs):
                q=L-1 if args.last_leaf and k==len(jobs)-1 and scheme!='haystack' else k
                ids=qs[q%len(qs)];message=f'role ablation message {k//len(modes):04}'.encode()
                def route(a):
                    a=list(map(str,a));cmd=a[1]
                    if cmd in ('sign','sign1','sign2'):
                        if mode.startswith('resident'):return (compact_trustees if mode=='resident-compact' else trustees)[a[3]].call([cmd,*a[4:]])
                        if mode in ('light','compact'):a[1]=cmd+'-'+mode
                    elif cmd.startswith('combine') or cmd=='prepare':
                        if mode.startswith('resident'):
                            c=reverify if mode=='resident-reverify' else coordinator
                            return c.call([cmd,*a[4:]])
                    return original(a)
                me.run=route
                tr=me.trial(d/f'trial-{k:04}',root,pub,pin,scheme,n,t,q,ids,4,None,None,message)
                me.run=original;tr['mode']=mode;tr['logical_index']=k;trials.append(tr)
                print('TRIAL',scheme,mode,q,round(tr['online_wall_ms'],2),flush=True)
            # Final public transcript; all independent native verification outside timed path.
            last=trials[-1];q=last['q'];ids=last['ids'];td=d/f'trial-{len(trials)-1:04}';fd=d/'public-transcript';fd.mkdir()
            for name in ['manifest.bin','native.pk','compact.bin','gate-index.bin',f'{q:08}.data',f'{q:08}.roots',f'{q:08}.gate']:
                if (pub/name).exists():shutil.copy2(pub/name,fd/name)
            (fd/'pin.txt').write_text(pin+'\n')
            if scheme=='coded':cmd=[sys.executable,me.ROOT/'tests/coded_reference.py',fd,pin,q,td/'message.bin',td/'signature.bin',*[td/f'first-{i}.bin' for i in ids]]
            elif scheme=='r2':cmd=[sys.executable,me.ROOT/'tests/r2_reference.py',fd,pin,td/'context.bin',td/'signature.bin',*[td/f'second-{i}.bin' for i in ids]]
            else:cmd=[sys.executable,me.ROOT/'tests/matched_public.py',fd,pin,td,scheme,q,','.join(map(str,ids))]
            z=subprocess.run(list(map(str,cmd)),capture_output=True,text=True,check=True);(d/'transcript-check.txt').write_text(z.stdout+z.stderr);print(z.stdout.strip(),flush=True)
            probe={}
            if args.compact:
                for mode in ['fresh']+(['light'] if ours else [])+['compact']:
                    probe[mode]=[float(original([binary,'probe-init',pub,private(0),mode,200])[1].strip()) for _ in range(3)]
                initialization['probe_ns_per_initialization']=probe
            entry={'scheme':scheme,'n':n,'t':t,'height':args.height,'setup':setup,'initialization':initialization,'trials':trials}
            (d/'metrics.json').write_text(json.dumps(entry,indent=2)+'\n');results.append(entry)
        except Exception as e:
            print('FAIL',scheme,repr(e),flush=True);fail.append({'scheme':scheme,'reason':str(e)})
        finally:
            me.run=original
            for s in services:s.close()
            # No private provisioning or state database retained in evaluation artifacts.
            if (d/'setup').exists():shutil.rmtree(d/'setup')
        (args.output/'metrics.json').write_text(json.dumps(results,indent=2)+'\n')
        (args.output/'failures.json').write_text(json.dumps(fail,indent=2)+'\n')
    if fail:raise RuntimeError(fail)

if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('output',type=pathlib.Path);p.add_argument('--n',type=int,default=8);p.add_argument('--height',type=int,default=5);p.add_argument('--trials',type=int,default=5);p.add_argument('--last-leaf',action='store_true');p.add_argument('--compact',action='store_true');p.add_argument('--schemes',nargs='+',default=['coded','r2','aspen','haystack','prawns','prawns-indexed']);execute(p.parse_args())
