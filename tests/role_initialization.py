#!/usr/bin/env python3
"""Disposable integration tests: no state snapshot, no reuse of incompatible honest authorizations."""
import os,pathlib,subprocess,sys,tempfile
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parents[1]/'scripts'))
from role_ablation import Service
import matched_evaluate as me
BIN=me.BIN

def call(args,ok=True):
    z=subprocess.run(list(map(str,args)),capture_output=True,text=True,timeout=120)
    assert (z.returncode==0)==ok,(args,z.stdout,z.stderr)
    return z

def flip(p,idx=0):
    b=p.read_bytes();x=bytearray(b);x[idx]^=1;p.write_bytes(x);return b

def require_absent(p):assert not p.exists(),str(p)

def coded(d):
    root,pub,pin,_=me.setup(d,'coded',4,3,1,5,4);exe=BIN/'schbs-coded';msg=d/'msg';msg.write_bytes(b'role binding');bad=d/'bad';bad.write_bytes(b'conflicting context');p=root/'private/1';outs=[]
    # Compact cold view does not read or need the flat manifest. Full combiner still does.
    manifest=pub/'manifest.bin';saved=pub/'manifest.saved';manifest.rename(saved)
    o=d/'compact';call([exe,'sign-compact',pub,p,0,msg,o,'--approve']);outs.append(o)
    call([exe,'sign-light',pub,p,0,msg,d/'no-flat','--approve'],False);require_absent(d/'no-flat');saved.rename(manifest)
    for mode in ('sign','sign-light'):
        o=d/mode;call([exe,mode,pub,p,0,msg,o,'--approve']);outs.append(o)
    s=Service([exe,'resident-trustee-compact',pub,p,'--trusted-local-benchmark'])
    try:
        o=d/'resident';s.call(['sign',0,msg,o,'--approve']);outs.append(o)
        assert len({x.read_bytes() for x in outs})==1
        s.call(['sign',0,bad,d/'conflict','--approve'],False);require_absent(d/'conflict')
        s.call(['sign',1,msg,d/'unapproved'],False);require_absent(d/'unapproved')
    finally:s.close()
    # Kill/restart without restoring state: previous conflicting digest remains rejected.
    s=Service([exe,'resident-trustee',pub,p,'--trusted-local-benchmark'])
    s.p.kill();s.close()
    s=Service([exe,'resident-trustee-compact',pub,p,'--trusted-local-benchmark'])
    try:s.call(['sign',0,bad,d/'after-restart','--approve'],False)
    finally:s.close()
    raw=flip(pub/'compact.bin');call([exe,'sign-compact',pub,p,1,msg,d/'bad-compact','--approve'],False);(pub/'compact.bin').write_bytes(raw);require_absent(d/'bad-compact')
    raw=flip(p/'compact.pin');call([exe,'sign-compact',pub,p,1,msg,d/'bad-pin','--approve'],False);(p/'compact.pin').write_bytes(raw);require_absent(d/'bad-pin')
    # Mutating protected pin is outside model; header full-pin binding still rejects mismatch.
    p2=root/'private/2';a=d/'r2';b=d/'r3'
    call([exe,'sign-compact',pub,p2,0,msg,a,'--approve']);call([exe,'sign-light',pub,root/'private/3',0,msg,b,'--approve'])
    co=Service([exe,'resident-combiner',pub,pin])
    try:
        data=pub/'00000000.data';raw=flip(data);co.call(['combine',0,msg,d/'invalid',outs[0],a,b],False);require_absent(d/'invalid');data.write_bytes(raw)
        co.call(['combine',0,msg,d/'sig',outs[0],a,b]);call([exe,'verify',pub/'native.pk',msg,d/'sig'])
    finally:co.close()
    print('PASS coded compact/full/light/resident byte equality; flat absent; pin/descriptor/data tamper; no approval; conflicting digest after restart')

def r2(d):
    root,pub,pin,_=me.setup(d,'r2',4,3,1,5,4);exe=BIN/'schbs-r2';msg=d/'msg';msg.write_bytes(b'role binding R2');q=0
    rec=[]
    for i,mode in enumerate(('sign1','sign1-light','sign1-compact'),1):
        o=d/f'receipt-{i}';call([exe,mode,pub,root/'private'/str(i),q,msg,o,'--approve']);rec.append(o)
    co=Service([exe,'resident-combiner',pub,pin]);re=Service([exe,'resident-combiner-reverify',pub,pin]);svc=Service([exe,'resident-trustee-compact',pub,root/'private/2','--trusted-local-benchmark'])
    prep=['prepare',q,msg,d/'ctx',*[v for r in rec for v in (msg,r)]]
    try:
        co.call(prep);re.call(['prepare',q,msg,d/'ctx-reverify',*prep[4:]])
        ctx=d/'ctx';assert ctx.read_bytes()==(d/'ctx-reverify').read_bytes()
        # Reject malformed gate/proof before durable second counter; correct request must remain possible.
        gate=pub/'00000000.gate';raw=flip(gate);svc.call(['sign2',ctx,d/'bad-gate','--approve'],False);gate.write_bytes(raw);require_absent(d/'bad-gate')
        index=pub/'gate-index.bin';raw=flip(index,33*32);svc.call(['sign2',ctx,d/'bad-index','--approve'],False);index.write_bytes(raw);require_absent(d/'bad-index')
        svc.call(['sign2',ctx,d/'unapproved'],False);require_absent(d/'unapproved')
        # Test absence of the flat manifest for compact second-phase trustee, while preserving full combiner view.
        manifest=pub/'manifest.bin';saved=pub/'manifest.saved';manifest.rename(saved)
        call([exe,'sign2-compact',pub,root/'private/4',ctx,d/'open4','--approve']);saved.rename(manifest)
        svc.call(['sign2',ctx,d/'open2','--approve']);call([exe,'sign2-light',pub,root/'private/3',ctx,d/'open3','--approve'])
        opens=[d/'open2',d/'open3',d/'open4'];svc.p.kill();svc.close();svc=Service([exe,'resident-trustee-compact',pub,root/'private/2','--trusted-local-benchmark']);svc.call(['sign2',ctx,d/'replay','--approve'],False);require_absent(d/'replay')
        # Replacing context bytes must invalidate cached object; failed cache use consumes it.
        wrong=d/'wrong';wrong.write_bytes(ctx.read_bytes());flip(wrong,16)
        co.call(['combine',wrong,d/'wrong-sig',*opens],False);co.call(['combine',ctx,d/'stale-sig',*opens],False)
        co.call(['prepare',q,msg,d/'ctx2',*prep[4:]])
        co.call(['prepare',q,msg,d/'failed-prepare',*prep[4:6]],False);co.call(['combine',ctx,d/'stale2',*opens],False)
        co.call(['prepare',q,msg,d/'ctx3',*prep[4:]])
        data=pub/'00000000.data';raw=flip(data);co.call(['combine',ctx,d/'bad-data',*opens],False);data.write_bytes(raw)
        co.call(['prepare',q,msg,d/'ctx4',*prep[4:]])
        co.call(['combine',ctx,d/'sig',*opens]);re.call(['combine',ctx,d/'sig-reverify',*opens]);call([exe,'combine',pub,pin,ctx,d/'sig-fresh',*opens]);assert len({(d/name).read_bytes() for name in ('sig','sig-reverify','sig-fresh')})==1
        call([exe,'verify',pub/'native.pk',msg,d/'sig'])
    finally:
        for s in (co,re,svc):s.close()
    print('PASS R2 mixed view receipts and openings; independent compact gate; tampered gate/index/context/data; failed prepare/cache invalidation; replay after kill; cached/fresh/reverified byte equality')

def baseline(d,scheme):
    root,pub,pin,_=me.setup(d,scheme,4,3,1,5,4);exe=BIN/'baseline-disk';msg=d/'msg';msg.write_bytes(b'baseline compact');p=root/'trustee-0';manifest=pub/'manifest.bin';saved=pub/'manifest.saved';manifest.rename(saved)
    call([exe,'sign-compact',pub,p,0,msg,7,d/'open','--approve']);saved.rename(manifest)
    s=Service([exe,'resident-trustee-compact',pub,p,'--trusted-local-benchmark'])
    try:s.call(['sign',0,msg,7,d/'replay','--approve'],False);s.call(['sign',1,msg,7,d/'noapprove'],False)
    finally:s.close()
    raw=flip(pub/'compact.bin');call([exe,'sign-compact',pub,p,2,msg,7,d/'bad','--approve'],False);(pub/'compact.bin').write_bytes(raw)
    print('PASS baseline',scheme,'compact without flat manifest; durable replay/approval rejection; compact authentication')

with tempfile.TemporaryDirectory(prefix='role-security-') as name:
    root=pathlib.Path(name)
    for fun,scheme in [(coded,'coded'),(r2,'r2'),(lambda d:baseline(d,'aspen'),'aspen'),(lambda d:baseline(d,'haystack'),'haystack'),(lambda d:baseline(d,'prawns'),'prawns'),(lambda d:baseline(d,'prawns-indexed'),'prawns-indexed')]:
        d=root/scheme;d.mkdir();fun(d)
