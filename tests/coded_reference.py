#!/usr/bin/env python3
"""Independent public transcript checker; Python integer arithmetic, never read private seeds.
Table indices here are PUBLIC released values. Not a constant-time secret implementation.
"""
from pathlib import Path
from functools import reduce
from operator import xor
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reference'))
from reference import H,be,mul,P9,parameters,digits,digest,verify,leaf,node,bch_generator,encode

def uint(b):return int.from_bytes(b,'big')
def chunks(b):
    assert len(b)%32==0
    return [b[i:i+32] for i in range(0,len(b),32)]
def xors(xs):return reduce(xor,xs,0)
def weights(ids):
    assert len(ids)==len(set(ids)) and all(ids)
    out=[]
    for i in ids:
        num=den=1
        for j in ids:
            if i!=j:num=mul(num,j,P9);den=mul(den,i^j,P9)
        inv=next(x for x in range(1,512) if mul(den,x,P9)==1)
        out.append(mul(num,inv,P9))
    return out

def columns():
    g=bch_generator();cols=[[] for _ in range(490)]
    for b in range(256):
        d=bytearray(32);d[b//8]=1<<(7-b%8)
        for k,e in enumerate(encode(d,g)):
            if e=='1':cols[k].append(b)
    assert all(cols)
    return cols
class Public:
    def __init__(self,path,pin):
        self.path=path;m=(path/'manifest.bin').read_bytes();assert H(m).hex()==pin and m[:8]==b'SCHCDM01'
        self.sid=m[8:40];self.pk=m[40:96];self.I=self.pk[8:24];self.N,self.t,self.f=[uint(m[96+i*4:100+i*4]) for i in range(3)]
        self.w=1<<(uint(self.pk[4:8])-1);self.L=1<<((uint(self.pk[:4])-4)*5);self.p,self.B,_=parameters(self.w);self.u=self.p*self.w;self.a=self.N-self.t+1;self.records=chunks(m[108:]);assert len(self.records)==3*self.L
        self.prefix=bytes([self.I[0]^0x80])+self.I[1:]+b'SCHBS'+bytes([1,1]);self.cols=columns();self.g=[]
        for k in range(490):
            v=[1]
            for _ in range(28):v.append(mul(v[-1],k,P9))
            self.g.append(v)
    def h(self,dom,ix,x):return H(self.prefix,bytes([dom]),self.sid,*(be(i,4) for i in ix),x)
    def raw(self,dom,ix,x):return uint(self.h(dom,ix,x)[:2])>>7
    def load(self,q):
        roots=(self.path/f'{q:08}.roots').read_bytes();data=(self.path/f'{q:08}.data').read_bytes();assert H(roots)==self.records[3*q+1] and H(data)==self.records[3*q+2];self.roots=chunks(roots);assert len(self.roots)==self.N
        self.ends=chunks(data[-32*self.p:]);packed=data[:-32*self.p];n=self.p*self.a*(490+self.B*29);assert len(packed)==(9*n+7)//8
        # Independent streaming bit-buffer decoder, rejects nonzero padding.
        corr=[];acc=nb=0
        for x in packed:
            acc=(acc<<8)|x;nb+=8
            if nb>=9:
                nb-=9;corr.append(acc>>nb);acc&=(1<<nb)-1
        assert len(corr)==n and acc==0;self.corr=corr
    def correction(self,i,j,k):
        return self.corr[(j*(490+self.B*29)+k)*self.a+i-self.t] if i>=self.t else 0
    def opening(self,q,d,cut,op):
        i=uint(op[:4]);assert 1<=i<=self.N and uint(op[4:8])==q and len(op)==8+64*self.u
        labels=[];tags=[];beta=[(v>>k)&1 for v in cut for k in reversed(range(self.w))]
        for b,e in enumerate(beta):
            label=op[8+64*b:40+64*b];other=op[40+64*b:72+64*b];tag=self.h(5,[i,q,b,e],label);labels.append(label);tags.extend((tag,other) if e==0 else (other,tag))
        assert self.h(6,[i,q],b''.join(tags))==self.roots[i-1]
        labels_int=[uint(x) for x in labels];codes=[be(xors(labels_int[b] for b in col),32) for col in self.cols];e=[int(x) for x in encode(d,bch_generator())]
        rows=[]
        for j,l in enumerate(cut):
            if l==self.B:rows.append(None);continue
            masks=[self.raw(3,[i,q,j,k,bit],codes[k])^(self.correction(i,j,k) if bit else 0) for k,bit in enumerate(e)]
            tup=b''.join(labels[j*self.w:(j+1)*self.w]);data=[self.raw(4,[i,q,j,l,c],tup)^self.correction(i,j,490+l*29+c) for c in range(29)]
            rows.append((data,masks))
        return i,rows
    def verify_all(self,q,M,ops,sig):
        self.load(q);d=digest(self.I,q,bytes(32),M);cut=digits(d,self.w);xs=[self.opening(q,d,cut,x) for x in ops];ids=[i for i,_ in xs];assert len(ids)==self.t and len(set(ids))==self.t
        ws=weights(ids);wa=[mul(w,i,P9) for w,i in zip(ws,ids)];out=[]
        # Independent *direct* public computation: form each y_i, then interpolate.
        # Lookup table only in this public-only test oracle, not the secret Rust implementation.
        table=[[mul(i,j,P9) for j in range(512)] for i in range(512)]
        for j,l in enumerate(cut):
            if l==self.B:out.append(self.ends[j]);continue
            z=[0]*29
            for i,(_,rows),lam in zip(ids,xs,ws):
                data,masks=rows[j];y=[0]*29
                for k,v in enumerate(masks):
                    row=table[v]
                    for c,g in enumerate(self.g[k]):y[c]^=row[g]
                for c in range(29):z[c]^=table[lam][data[c]^table[i][y[c]]]
            # Cross-check fused identity independently.
            fused=[xors(table[w][rows[j][0][c]] for w,(_,rows) in zip(ws,xs)) for c in range(29)]
            for k in range(490):
                v=xors(table[w][rows[j][1][k]] for w,(_,rows) in zip(wa,xs));row=table[v]
                for c,g in enumerate(self.g[k]):fused[c]^=row[g]
            assert fused==z
            x=0
            for v in z:x=(x<<9)|v
            assert x&31==0;out.append(be(x>>5,32))
        T={self.L+i:leaf(self.I,self.L+i,self.records[3*i]) for i in range(self.L)}
        for i in range(self.L-1,0,-1):T[i]=node(self.I,i,T[2*i],T[2*i+1])
        assert T[1]==self.pk[24:];path=[];i=self.L+q
        while i>1:path.append(T[i^1]);i//=2
        expect=be(q,4)+self.pk[4:8]+bytes(32)+b''.join(out)+self.pk[:4]+b''.join(path)
        assert expect==sig and verify(self.pk,M,sig) and not verify(self.pk,M+b'!',sig)
        print(f'Independent Python: authenticated {len(xs)} coded openings, reconstructed {self.p} cut values (direct=fused), byte-exact {len(sig)}-byte native signature')
if __name__=='__main__':
    public,pin,q,message,signature,*openings=sys.argv[1:]
    Public(Path(public),pin).verify_all(int(q),Path(message).read_bytes(),[Path(x).read_bytes() for x in openings],Path(signature).read_bytes())
