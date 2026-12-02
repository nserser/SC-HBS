"""Independent Python mathematical oracle. Public test fixtures only; not constant time."""
from hashlib import sha256
from functools import reduce
from operator import xor

P9 = (1 << 9) | 0x11
P256 = (1 << 256) | 0x425

def H(*parts): return sha256(b''.join(parts)).digest()
def be(x,n): return x.to_bytes(n,'big')
def poly_mod(a,p):
    while a.bit_length() >= p.bit_length():
        a ^= p << (a.bit_length()-p.bit_length())
    return a

def poly_mul(a,b):
    z=0
    while b:
        k=(b & -b).bit_length()-1
        z ^= a << k
        b ^= 1<<k
    return z

def mul(a,b,p): return poly_mod(poly_mul(a,b),p)
def gcd(a,b):
    while b: a,b=b,poly_mod(a,b)
    return a

def irreducible(p):
    n=p.bit_length()-1
    # Rabin criterion: divisibility by X^(2^n)-X and gcd checks at n/q.
    prime_divisors=[q for q in range(2,n+1) if n%q==0 and all(q%d for d in range(2,int(q**0.5)+1))]
    check={n//q for q in prime_divisors}
    a=2
    for k in range(1,n+1):
        a=mul(a,a,p)
        if k in check and gcd(a^2,p)!=1:return False
    return a==2

def bch_generator():
    powers=[1]
    for _ in range(1,511):powers.append(mul(powers[-1],2,P9))
    assert len(set(powers))==511
    roots={i*(2**j)%511 for i in range(1,57) for j in range(9)}
    assert len(roots)==234
    g=[1]
    for k in sorted(roots):
        g=[mul(powers[k],g[j] if j<len(g) else 0,P9)^(g[j-1] if j else 0) for j in range(len(g)+1)]
    assert len(g)==235 and set(g)<={0,1}
    return sum(v<<i for i,v in enumerate(g))

def encode(d,g):
    # Digest bit j is coefficient j of the systematic information polynomial.
    information=sum(((d[i//8]>>(7-i%8))&1)<<i for i in range(256))
    shifted=information<<234
    c=shifted^poly_mod(shifted,g)
    return ''.join(str((c>>i)&1) for i in range(490))

def parameters(w):
    u=256//w; b=(1<<w)-1; v=( (u*b).bit_length()+w-1)//w
    return u+v,b,16-v*w

def digits(d,w):
    p,b,_=parameters(w)
    # Direct base-2^w expansion; checksum appended as a fixed-width digit string.
    v=int.from_bytes(d,'big'); u=256//w
    a=[(v>>(w*(u-1-i)))&b for i in range(u)]
    c=sum(b-x for x in a)
    return a+[(c>>(w*(p-u-1-i)))&b for i in range(p-u)]

def digest(I,q,R,M):return H(I,be(q,4),b'\x81\x81',R,M)
def step(I,q,j,k,z):return H(I,be(q,4),be(j,2),be(k,1),z)
def chain(I,q,j,a,b,z):
    for k in range(a,b):z=step(I,q,j,k,z)
    return z

def compress(I,q,ends):return H(I,be(q,4),b'\x80\x80',*ends)
def leaf(I,i,k):return H(I,be(i,4),b'\x82\x82',k)
def node(I,i,l,r):return H(I,be(i,4),b'\x83\x83',l,r)

def fixture(w):
    I=bytes([0x42])*16; h=5; q=7; R=bytes([0x99])*32; M=b'SC-HBS public test fixture only'
    p,b,_=parameters(w); ots=(1,2,4,8).index(w)+1
    T={}; cut=[]
    a=digits(digest(I,q,R,M),w)
    for l in range(1<<h):
        ends=[]
        for j in range(p):
            x=H(b'PUBLIC TEST START',be(l,4),be(j,2))
            if l==q:
                x=chain(I,l,j,0,a[j],x); cut.append(x);x=chain(I,l,j,a[j],b,x)
            else:x=chain(I,l,j,0,b,x)
            ends.append(x)
        T[(1<<h)+l]=leaf(I,(1<<h)+l,compress(I,l,ends))
    for l in reversed(range(1,1<<h)):T[l]=node(I,l,T[2*l],T[2*l+1])
    path=[]; k=(1<<h)+q
    while k>1:path.append(T[k^1]);k//=2
    return be(5,4)+be(ots,4)+I+T[1],M,be(q,4)+be(ots,4)+R+b''.join(cut)+be(5,4)+b''.join(path)

def verify(pk,M,s):
    if len(pk)!=56:return False
    h=(int.from_bytes(pk[:4],'big')-4)*5; o=int.from_bytes(pk[4:8],'big')
    if h not in [5,10,15,20,25] or o not in [1,2,3,4]:return False
    w=1<<(o-1);p,b,_=parameters(w);I=pk[8:24]
    if len(s)!=12+32*(1+p+h):return False
    q=int.from_bytes(s[:4],'big');off=40+32*p
    if q>=1<<h or s[4:8]!=pk[4:8] or s[off:off+4]!=pk[:4]:return False
    a=digits(digest(I,q,s[8:40],M),w)
    ends=[chain(I,q,j,a[j],b,s[40+32*j:72+32*j]) for j in range(p)]
    k=(1<<h)+q; v=leaf(I,k,compress(I,q,ends))
    for j in range(h):
        sibling=s[off+4+32*j:off+36+32*j]
        v=node(I,k//2,sibling,v) if k%2 else node(I,k//2,v,sibling);k//=2
    return v==pk[24:]
