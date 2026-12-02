#!/usr/bin/env python3
"""Independent hashlib verification of full digest, all address families and backend modes."""
import hashlib, os, pathlib, subprocess
root=pathlib.Path(__file__).resolve().parents[1]
exe=root/'target/release/examples/hash_backend_vectors'
reference=None
for mode,soft in [('legacy',False),('fetched',False),('prefix',False),('prefix',True)]:
    env=dict(os.environ,SCHBS_HASH_BACKEND=mode)
    if soft: env['OPENSSL_ia32cap']='0:0'
    proc=subprocess.Popen([exe],stdout=subprocess.PIPE,text=True,env=env)
    summary=hashlib.sha256();n=0
    for line in proc.stdout:
        data,digest=line.split();assert hashlib.sha256(bytes.fromhex(data)).hexdigest()==digest,(mode,n)
        summary.update(bytes.fromhex(digest));n+=1
    assert proc.wait()==0
    record=(n,summary.hexdigest())
    if reference is None:reference=record
    assert reference==record
    print(mode, 'generic-x86' if soft else 'normal',n,'full SHA-256 digests passed',record[1])
