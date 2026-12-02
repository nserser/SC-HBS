#!/usr/bin/env python3
"""Sequential matched dealer ablation. Fresh disposable setups; never reuse signing state.
All data directories live under --work; only aggregate measurements and public pins/logs are retained.
No timing claim is made if a setup, last-leaf verification or independent Python reconstruction fails.
"""
import argparse, csv, hashlib, json, os, pathlib, random, re, shutil, subprocess, sys, time

ROOT=pathlib.Path(__file__).resolve().parents[1]
MODES={'reference':('reference','direct'),'avx2':('avx2','direct'),'gfni':('gfni','direct'),
       'avx2-factor':('avx2','factor'),'gfni-factor':('gfni','factor'),'portable':('portable','direct'),
       'portable-factor':('portable','factor')}

def main():
    ap=argparse.ArgumentParser()
    ap.add_argument('--binary',type=pathlib.Path,default=ROOT/'target/release/schbs-coded')
    ap.add_argument('--work',type=pathlib.Path,required=True,help='new disposable directory, must not exist')
    ap.add_argument('--output',type=pathlib.Path,required=True,help='new public log directory')
    ap.add_argument('--height',type=int,choices=[5,10],default=10)
    ap.add_argument('--n',type=int,default=40);ap.add_argument('--t',type=int,default=30);ap.add_argument('--f',type=int,default=10)
    ap.add_argument('--width',type=int,choices=[1,2,4,8],default=4)
    ap.add_argument('--workers',type=int,default=4);ap.add_argument('--repetitions',type=int,default=1)
    ap.add_argument('--modes',nargs='+',choices=list(MODES),default=['reference','avx2','gfni','avx2-factor','gfni-factor'])
    ap.add_argument('--seed',type=int,default=20261201,help='public scheduling seed only, never cryptographic randomness')
    ap.add_argument('--profile',action='store_true',help='diagnostic phase timers; separate from non-profiled wall-clock campaign')
    ap.add_argument('--skip-last-leaf',action='store_true',help='pilot only; not a validated full campaign')
    a=ap.parse_args();a.binary=a.binary.resolve();a.work=a.work.resolve();a.output=a.output.resolve()
    if a.work==a.output or a.work in a.output.parents or a.output in a.work.parents:ap.error('work and output must be disjoint')
    a.work.mkdir();a.output.mkdir();rng=random.Random(a.seed)
    env=os.environ.copy();env['SCHBS_HASH_BACKEND']='prefix';env.pop('SCHBS_DEALER_PROFILE',None)
    if a.profile:env['SCHBS_DEALER_PROFILE']='1'
    meta=vars(a).copy();meta={k:str(v) if isinstance(v,pathlib.Path) else v for k,v in meta.items()};meta['binary_sha256']=hashlib.sha256(a.binary.read_bytes()).hexdigest()
    meta['environment']={cmd:subprocess.run(cmd.split(),capture_output=True,text=True).stdout for cmd in ['lscpu','openssl version','uname -a']}
    for key in ['cpu.max','memory.max']:
        f=pathlib.Path('/sys/fs/cgroup')/key
        if f.exists():meta[key]=f.read_text().strip()
    (a.output/'campaign.json').write_text(json.dumps(meta,indent=2)+'\n')
    measurements=[]
    try:
        for rep in range(a.repetitions):
            order=a.modes[:];rng.shuffle(order)
            for i,mode in enumerate(order):
                label=f'{rep:02d}-{i:02d}-{mode}';run=a.output/label;run.mkdir();setup=a.work/'setup';released=a.work/'released'
                e=env.copy();e['SCHBS_DEALER_ARITHMETIC'],e['SCHBS_DEALER_DIRECTION']=MODES[mode]
                command=[str(a.binary),'dealer',str(setup),str(a.n),str(a.t),str(a.f),str(a.height),str(a.width),str(a.workers)]
                start=time.perf_counter()
                r=subprocess.run(['/usr/bin/time','-f','elapsed=%e user=%U sys=%S rss=%M',*command],env=e,capture_output=True,text=True)
                wall=time.perf_counter()-start
                (run/'setup.out').write_text(r.stdout);(run/'setup.log').write_text(r.stderr);r.check_returncode()
                pin=re.search(r'[0-9a-f]{64}',r.stdout).group(0);public=setup/'public'
                files=[x for x in public.iterdir() if x.is_file()];leaves=1<<a.height
                assert len([x for x in files if x.suffix=='.roots'])==leaves
                assert len([x for x in files if x.suffix=='.data'])==leaves
                status='pilot-unverified'
                if not a.skip_last_leaf:
                    r=subprocess.run([sys.executable,str(ROOT/'scripts/coded_evaluate.py'),str(a.binary),str(setup),pin,str(released),'--leaf',str(leaves-1),'--workers',str(a.workers),'--last-quorum','--python'],env=e,capture_output=True,text=True)
                    (run/'last-leaf.log').write_text(r.stdout+r.stderr);r.check_returncode();shutil.copyfile(released/'metrics.json',run/'last-leaf.json');status='verified'
                timing=re.search(r'elapsed=([\d.]+) user=([\d.]+) sys=([\d.]+) rss=(\d+)',(run/'setup.log').read_text())
                assert timing
                rec={'rep':rep,'order':i,'mode':mode,'height':a.height,'workers':a.workers,'wall_seconds':wall,'time_elapsed_seconds':float(timing[1]),'user_seconds':float(timing[2]),'sys_seconds':float(timing[3]),'peak_rss_kib':int(timing[4]),'public_bytes':sum(x.stat().st_size for x in files),'private_bytes':sum(x.stat().st_size for x in (setup/'private').rglob('*') if x.is_file()),'leaves':leaves,'status':status}
                measurements.append(rec);print(json.dumps(rec),flush=True)
                with (a.output/'measurements.csv').open('w',newline='') as f:w=csv.DictWriter(f,fieldnames=list(rec));w.writeheader();w.writerows(measurements)
                shutil.rmtree(setup)
                if released.exists():shutil.rmtree(released)
    finally:
        # Never retain private seeds or signing state from these disposable experiments.
        shutil.rmtree(a.work)
if __name__=='__main__':main()
