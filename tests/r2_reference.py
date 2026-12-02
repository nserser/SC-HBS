#!/usr/bin/env python3
"""Independent R2 *public* artifact verification using Python integers and hashlib.
No use of Rust field, receipt, multiproof or LMS routines. Does not read private seed files.
"""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'reference'))
from reference import H,be,mul,P256,parameters,digits,digest,verify,leaf,node,compress

def chunks(b):
    assert len(b)%32==0
    return [b[i:i+32] for i in range(0,len(b),32)]
def uint(b):return int.from_bytes(b,'big')
def gf(a,b):return mul(a,b,P256)
def inverse(a):
    assert a
    # Extended Euclid in F2[X], independent of the Rust Fermat inverse.
    u,v=a,P256; x,y=1,0
    while u!=1:
        k=u.bit_length()-v.bit_length()
        if k<0:u,v=v,u;x,y=y,x;k=-k
        u^=v<<k;x^=y<<k
    from reference import poly_mod
    return poly_mod(x,P256)
def weights(ids):
    assert len(ids)==len(set(ids))
    out=[]
    for i in ids:
        num=den=1
        for j in ids:
            if i!=j:num=gf(num,j);den=gf(den,i^j)
        out.append(gf(num,inverse(den)))
    return out

def reconstruct(ids,values):
    from functools import reduce
    from operator import xor
    return be(reduce(xor,(gf(w,uint(v)) for w,v in zip(weights(ids),values)),0),32)

class Public:
    def __init__(self,path,pin):
        self.path=path
        m=(path/'manifest.bin').read_bytes();assert H(m).hex()==pin and m[:8]==b'SCHR2M01'
        self.sid=m[8:40];self.pk=m[40:96];self.I=self.pk[8:24];self.N,self.t,self.r,self.f,wr=[uint(m[96+i*4:100+i*4]) for i in range(5)]
        self.wr=1<<(wr-1);self.w=1<<(uint(self.pk[4:8])-1);self.L=1<<((uint(self.pk[:4])-4)*5);self.p,self.B,_=parameters(self.w);self.pr,self.Br,_=parameters(self.wr);self.records=chunks(m[116:]);assert len(self.records)==3*self.L
        self.prefix=bytes([self.I[0]^0x80])+self.I[1:]+b'SCHBS'+bytes([1,2])
    def h(self,dom,ix,x):return H(self.prefix,bytes([dom]),self.sid,*(be(i,4) for i in ix),x)
    def load(self,q):
        gate=(self.path/f'{q:08}.gate').read_bytes();data=(self.path/f'{q:08}.data').read_bytes();assert H(gate)==self.records[3*q+1] and H(data)==self.records[3*q+2];g=chunks(gate);d=chunks(data);self.commit=g[0];self.rr=g[1:1+self.N];self.tags=g[1+self.N:];a=self.N-self.r+1;self.rand=d[:a];self.cells=d[a:-self.p];self.ends=d[-self.p:];assert len(self.cells)==self.p*self.B*(self.N-self.t+1)
    def receipt(self,q,m,rec):
        i=uint(rec[:4]);assert 1<=i<=self.N and uint(rec[4:8])==(1,2,4,8).index(self.wr)+1 and len(rec)==8+32*(1+self.pr)
        s=rec[8:40];statement=self.sid+be(i,4)+be(q,4)+be(len(m),8)+m;ds=self.h(25,[i,q],s+statement);a=digits(ds,self.wr);ends=[]
        for j,z in enumerate(chunks(rec[40:])):
            for k in range(a[j],self.Br):z=self.h(24,[i,q,j,k],z)
            ends.append(z)
        V=self.h(26,[i,q],b''.join(ends));tag=self.h(27,[i,q],s);assert self.h(28,[i,q],V+tag)==self.rr[i-1]
        v=uint(self.h(18,[i,q],s));return i,be(v^(uint(self.rand[i-self.r]) if i>=self.r else 0),32)
    def opening(self,q,a,op):
        i=uint(op[:4]);assert 1<=i<=self.N;s=uint(op[4:8]);pos=[j*self.B+l for j,l in enumerate(a) if l<self.B];assert s==len(pos);seeds=chunks(op[8:8+32*s]);k=uint(op[8+32*s:12+32*s]);proof=chunks(op[12+32*s:]);assert len(proof)==k
        S=1<<((self.p*self.B-1).bit_length());table={S+x:self.h(20,[i,q,x//self.B,x%self.B],z) for x,z in zip(pos,seeds)};it=iter(proof)
        while table and 1 not in table:
            # Independently enumerate parents in order; one missing sibling at most per parent.
            new={}
            for parent in sorted({x//2 for x in table}):
                l,r=2*parent,2*parent+1
                lv=table[l] if l in table else next(it);rv=table[r] if r in table else next(it)
                new[parent]=self.h(21,[i,q,parent],lv+rv)
            table=new
        assert next(it,None) is None and (not pos or table[1]==self.tags[i-1])
        out=self.ends.copy()
        for x,z in zip(pos,seeds):
            v=uint(self.h(19,[i,q,x//self.B,x%self.B],z));corr=uint(self.cells[x*(self.N-self.t+1)+i-self.t]) if i>=self.t else 0;out[x//self.B]=be(v^corr,32)
        return i,out
    def verify_all(self,ctx,ops,sig):
        assert ctx[:8]==b'SCHR2C01';q=uint(ctx[8:12]);n=uint(ctx[12:16]);M=ctx[16:16+n];R=ctx[16+n:48+n];count=uint(ctx[48+n:52+n]);assert count==self.t
        self.load(q);assert self.h(22,[q],R)==self.commit
        width=8+32*(1+self.pr);assert len(ctx)==52+n+count*width
        rs=[self.receipt(q,M,ctx[52+n+i*width:52+n+(i+1)*width]) for i in range(count)];ids=[i for i,_ in rs];assert ids==sorted(set(ids));assert len(ids)>=self.r # this checker exercises r<=t profiles
        assert reconstruct(ids[:self.r],[v for _,v in rs[:self.r]])==R
        a=digits(digest(self.I,q,R,M),self.w);xs=[self.opening(q,a,x) for x in ops];ids=[i for i,_ in xs];assert len(ids)==self.t and len(set(ids))==self.t
        # Precompute public Lagrange weights once, reconstruct every chain cut independently.
        from functools import reduce
        from operator import xor
        ws=weights(ids);cut=[self.ends[j] if a[j]==self.B else be(reduce(xor,(gf(w,uint(v[j])) for w,(_,v) in zip(ws,xs)),0),32) for j in range(self.p)]
        T={self.L+i:leaf(self.I,self.L+i,self.records[3*i]) for i in range(self.L)}
        for i in range(self.L-1,0,-1):T[i]=node(self.I,i,T[2*i],T[2*i+1])
        assert T[1]==self.pk[24:];path=[];i=self.L+q
        while i>1:path.append(T[i^1]);i//=2
        expect=be(q,4)+self.pk[4:8]+R+b''.join(cut)+self.pk[:4]+b''.join(path)
        assert expect==sig and verify(self.pk,M,sig) and not verify(self.pk,M+b'!',sig)
        print(f'Independent Python: authenticated {len(rs)} receipts, {len(xs)} multiproofs, reconstructed R and {self.p} cut values, byte-exact {len(sig)}-byte native signature')

if __name__=='__main__':
    public,pin,context,signature,*openings=sys.argv[1:]
    Public(Path(public),pin).verify_all(Path(context).read_bytes(),[Path(x).read_bytes() for x in openings],Path(signature).read_bytes())
