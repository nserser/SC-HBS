#!/usr/bin/env python3
"""Verify every recorded native output independently. For selected baseline fixtures,
reconstruct the entire public transcript using independent integer field arithmetic.
No trustee secret data is read. No assertion of protocol unforgeability."""
from pathlib import Path
import sys,json,itertools
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reference'))
from reference import H,be,parameters,digits,digest,verify
from r2_reference import weights,gf,uint,chunks
from functools import reduce
from operator import xor

def xwords(xs):return be(reduce(xor,map(uint,xs),0),32)
def readshare(p,wordcount,q,j):
    s=p.read_bytes();assert len(s)==16+32*wordcount and uint(s[4:8])==q and uint(s[8:16])==j
    return uint(s[:4]),chunks(s[16:])
def verify_baseline(public,pin,trial,scheme,q,ids):
    man=(public/'manifest.bin').read_bytes();assert H(man).hex()==pin and man[:8]==b'SCHBM05\0'
    N,t,f=map(uint,[man[9:13],man[13:17],man[17:21]]);pk=man[21:77];assert len(ids)==t==len(set(ids));j=sum(1<<i for i in ids)
    h=(uint(pk[:4])-4)*5;w=1<<(uint(pk[4:8])-1);p,B,_=parameters(w);I=pk[8:24];m=(trial/'message.bin').read_bytes()
    b=(public/f'{q:08}.data').read_bytes();assert H(b)==man[77+32*q:109+32*q];v=chunks(b)
    R=bytes(32)
    if scheme.startswith('haystack'):
        assert len(v)==1+t+h+p*(B+1)
        first=[readshare(trial/f'first-{i}.bin',1+t,q,j) for i in ids];assert [i for i,_ in first]==ids
        context=[xwords([v[k]]+[s[k] for _,s in first]) for k in range(t+1)]
        assert b''.join(context)==(trial/'context.bin').read_bytes();R=context[0]
        second=[readshare(trial/f'second-{i}.bin',p+h,q,j) for i in ids];assert [i for i,_ in second]==ids
        a=digits(digest(I,q,R,m),w);cut=[xwords([v[1+t+h+k*(B+1)+a[k]]]+[s[k] for _,s in second]) for k in range(p)]
        path=[xwords([v[1+t+k]]+[s[p+k] for _,s in second]) for k in range(h)]
    else:
        first=[readshare(trial/f'first-{i}.bin',p,q,j) for i in ids];assert [i for i,_ in first]==ids
        a=digits(digest(I,q,R,m),w)
        if scheme.startswith('aspen'):
            assert len(v)==p+h;ws=weights([i+1 for i in ids]);path=v[p:];cut=[v[k] if a[k]==B else be(reduce(xor,(gf(w,uint(s[k])) for w,(_,s) in zip(ws,first)),0),32) for k in range(p)]
        else:
            assert len(v)==p*B+h;path=v[p*B:];cut=[v[k*B+B-1] if a[k]==B else xwords([bytes(32) if a[k]==0 else v[k*B+a[k]-1]]+[s[k] for _,s in first]) for k in range(p)]
    expected=be(q,4)+pk[4:8]+R+b''.join(cut)+pk[:4]+b''.join(path)
    sig=(trial/'signature.bin').read_bytes();assert expected==sig and verify(pk,m,sig) and not verify(pk,m+b'!',sig)
    print('PASS independent public transcript',scheme,q,len(sig))

def all_native(root):
    n=0
    for p in sorted(root.rglob('*.sig')):
        pk=p.with_suffix('.pk').read_bytes();m=p.with_suffix('.msg').read_bytes();s=p.read_bytes();assert verify(pk,m,s),p;assert not verify(pk,m+b'!',s),p;n+=1
    assert n;print('PASS independent native signatures',n)
if __name__=='__main__':
    if len(sys.argv)==2:all_native(Path(sys.argv[1]))
    else:
        public,pin,trial,scheme,q,ids=sys.argv[1:];verify_baseline(Path(public),pin,Path(trial),scheme,int(q),list(map(int,ids.split(','))))
