#!/usr/bin/env python3
import pathlib,sys,subprocess,tempfile,struct,random
ROOT=pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'reference'))
import reference as r
CLI=ROOT/'target/release/schbs-cli'
def run(*args,check=True):return subprocess.run([str(CLI),*map(str,args)],check=check,capture_output=True)
assert r.irreducible(r.P9) and r.irreducible(r.P256)
print('PASS: independent Rabin irreducibility certificates for both field polynomials')
# Exhaustive 9-bit field multiplication versus independent long-division reference.
table=run('f9-table').stdout
assert len(table)==2*512*512
for k,(v,) in enumerate(struct.iter_unpack('>H',table)):
    assert v==r.mul(k//512,k%512,r.P9),(k,v)
print('PASS: 262144 exhaustive GF(512) products')
g=r.bch_generator(); counts={}
for line in run('vectors').stdout.decode().splitlines():
    kind,*a=line.split();counts[kind]=counts.get(kind,0)+1
    if kind=='mul256':
        x,y,v,p=map(lambda x:int(x,16),a);assert v==p==r.mul(x,y,r.P256)
    elif kind=='bch':
        d=bytes.fromhex(a[0]);assert a[1]==r.encode(d,g)
        assert a[1].count('1')>=57
    elif kind=='digits':assert list(bytes.fromhex(a[2]))==r.digits(bytes.fromhex(a[1]),int(a[0]))
    elif kind=='domain':
        ix,d,h=a;expected=r.H(bytes([0x83])+bytes([3])*15,b'SCHBS',bytes([1,1,1]),bytes([4])*32,r.be(1,4),r.be(2,4),r.be(int(ix),4),bytes.fromhex(d));assert expected.hex()==h
    elif kind=='generator':assert a[0]==''.join(str((g>>i)&1)for i in range(235))
    elif kind=='acceleration':print('Runtime x86 PCLMULQDQ:',a[0])
    else:raise AssertionError(kind)
# Check generator roots by direct evaluation, then every basis codeword has zero syndrome.
for exponent in range(1,57):
    z=1
    for _ in range(exponent):z=r.mul(z,2,r.P9)
    v=0
    for j in reversed(range(235)):v=r.mul(v,z,r.P9)^((g>>j)&1)
    assert v==0
rows=[r.encode((1<<(255-i)).to_bytes(32,'big'),g)for i in range(256)]
assert all(row[234+i]=='1' and row[234:].count('1')==1 for i,row in enumerate(rows))
assert all(any(row[j]=='1' for row in rows) for j in range(490))
assert all(row.count('1')>=57 for row in rows)
print('PASS: BCH 234-degree binary generator, 56 roots, 256 independent systematic rows, no zero columns')
print('PASS: Rust/Python differential vectors',counts)
expected='0000000600000003d08fabd4a2091ff0a8cb4ed834e7453432a58885cd9ba0431235466bff9651c6c92124404d45fa53cf161c28f1ad5a8e'
assert run('rfc-root').stdout.decode().strip()==expected
print('PASS: RFC 8554 Appendix F Test Case 2 full top-level LMS public key, h=10,w=4')
with tempfile.TemporaryDirectory() as td:
    p=pathlib.Path(td)
    for w in [1,2,4,8]:
        run('fixture',w,p)
        pk,m,s=[(p/n).read_bytes() for n in ('pk.bin','msg.bin','sig.bin')]
        assert r.verify(pk,m,s)
        assert (pk,m,s)==r.fixture(w) # independent complete generation; byte-for-byte both directions
        assert run('verify',p/'pk.bin',p/'msg.bin',p/'sig.bin').returncode==0
        for i in [0,4,8,40,len(s)-1]:
            b=bytearray(s);b[i]^=128;(p/'bad.bin').write_bytes(b)
            assert not r.verify(pk,m,b)
            assert run('verify',p/'pk.bin',p/'msg.bin',p/'bad.bin',check=False).returncode!=0
        for b in [s[:-1],s+b'\x00',b'',s[:4]+b'\xff'*4+s[8:]]:
            (p/'bad.bin').write_bytes(b);assert run('verify',p/'pk.bin',p/'msg.bin',p/'bad.bin',check=False).returncode!=0
        (p/'badmsg.bin').write_bytes(m+b'!');assert run('verify',p/'pk.bin',p/'badmsg.bin',p/'sig.bin',check=False).returncode!=0
        print(f'PASS: w={w}, complete Rust/Python identical key and signature ({len(s)} bytes); both verify, tampering rejected')
print('ALL DIFFERENTIAL CHECKS PASSED')
