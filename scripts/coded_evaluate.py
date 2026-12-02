#!/usr/bin/env python3
"""Local process-separated SC-HBS evaluation, no network. Use disposable test setups only."""
import argparse,concurrent.futures,json,pathlib,subprocess,sys,time

def main():
    p=argparse.ArgumentParser();p.add_argument('binary');p.add_argument('setup');p.add_argument('pin');p.add_argument('output');p.add_argument('--leaf',type=int,default=0);p.add_argument('--workers',type=int,default=4);p.add_argument('--last-quorum',action='store_true');p.add_argument('--python',action='store_true');a=p.parse_args()
    root=pathlib.Path(a.setup);public=root/'public';out=pathlib.Path(a.output);out.mkdir();m=out/'message.bin';m.write_bytes(b'SC-HBS coded public research interoperability test, not a production authorization.')
    man=(public/'manifest.bin').read_bytes();N,t,f=[int.from_bytes(man[96+4*i:100+4*i],'big') for i in range(3)];ids=list(range(N-t+1,N+1)) if a.last_quorum else list(range(1,t+1));q=str(a.leaf);sig=out/'signature.bin';direct=out/'signature-direct.bin';times={}
    def run(*args):
        start=time.perf_counter();subprocess.run([a.binary,*map(str,args)],capture_output=True,text=True,check=True);return (time.perf_counter()-start)*1000
    ops=[out/f'opening-{i}.bin' for i in ids];start=time.perf_counter()
    with concurrent.futures.ThreadPoolExecutor(a.workers) as e:lat=list(e.map(lambda i:run('sign',public,root/'private'/str(i),q,m,out/f'opening-{i}.bin','--approve'),ids))
    times['sign']={'wall_ms':(time.perf_counter()-start)*1000,'per_process_ms':lat};times['combine_ms']=run('combine',public,a.pin,q,m,sig,*ops);times['combine_direct_ms']=run('combine-direct',public,a.pin,q,m,direct,*ops);assert sig.read_bytes()==direct.read_bytes();seq=out/'signature-sequential.bin';times['combine_sequential_ms']=run('combine-sequential',public,a.pin,q,m,seq,*ops);assert sig.read_bytes()==seq.read_bytes();times['verify_ms']=run('verify',public/'native.pk',m,sig)
    files=[f for f in public.iterdir() if f.is_file()];times.update({'committee':N,'threshold':t,'f':f,'leaf':a.leaf,'workers':a.workers,'ids':ids,'repository_bytes':sum(f.stat().st_size for f in files),'public_leaf_roots_bytes':(public/f'{a.leaf:08}.roots').stat().st_size,'public_leaf_data_bytes':(public/f'{a.leaf:08}.data').stat().st_size,'manifest_bytes':len(man),'opening_payloads_bytes':sum(x.stat().st_size for x in ops),'signature_bytes':sig.stat().st_size})
    if a.python:subprocess.run([sys.executable,str(pathlib.Path(__file__).resolve().parents[1]/'tests/coded_reference.py'),str(public),a.pin,q,str(m),str(sig),*map(str,ops)],check=True)
    retry=out/'retry.bin';run('sign',public,root/'private'/str(ids[0]),q,m,retry,'--approve');assert retry.read_bytes()==ops[0].read_bytes();retry.unlink()
    conflict=out/'conflict-message.bin';conflict.write_bytes(b'conflicting message');reject=subprocess.run([a.binary,'sign',str(public),str(root/'private'/str(ids[0])),q,str(conflict),str(out/'forbidden.bin'),'--approve'],capture_output=True,text=True);assert reject.returncode!=0 and not (out/'forbidden.bin').exists();conflict.unlink()
    (out/'metrics.json').write_text(json.dumps(times,indent=2)+'\n');print(json.dumps(times,indent=2))
if __name__=='__main__':main()
