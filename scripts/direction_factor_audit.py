#!/usr/bin/env python3
"""Independent polynomial multiplication and exact public direction-factor audit."""
from collections import Counter
from math import comb
import json

def mul(a,b):
    z=0
    for bit in range(9):
        if (b>>bit)&1:
            z ^= a<<bit
    for bit in range(16,8,-1):
        if (z>>bit)&1:
            z ^= 0x211<<(bit-9)
    assert 0<=z<512
    return z

def power(x,c):
    y=1
    for _ in range(c):
        y=mul(y,x)
    return y

def subset_zeta(a):
    a=a[:]
    for bit in range(9):
        for k in range(512):
            if k&(1<<bit):
                a[k]^=a[k^(1<<bit)]
    return a

def main():
    counts=[]; support=set()
    for c in range(29):
        v=[power(k,c) for k in range(512)]
        a=subset_zeta(v)
        nz={s for s,x in enumerate(a) if x}
        expect={0} if c==0 else {s for s in range(1,512) if s.bit_count()<=c.bit_count()}
        assert nz==expect
        assert subset_zeta(a)==v
        # Explicit basis reconstruction without reusing the fast transform.
        for k in range(512):
            s=k; y=0
            while True:
                y^=a[s]
                if s==0:break
                s=(s-1)&k
            assert y==v[k]
        counts.append(len(nz)); support.update(nz)
    assert sum(counts)==2551 and len(support)==256
    print(json.dumps({'field_polynomial':'0x211','row_nonzero_counts':counts,
        'degree_histogram':dict(Counter(c.bit_count() for c in range(29))),
        'dense_coefficients':490*29,'nonzero_coefficients':sum(counts),
        'group_products':sum(counts)-1,'moment_support':len(support),
        'zeta_additions_per_vector':9*256,'basis_checks':29*512},indent=2))
if __name__=='__main__':main()
