#!/usr/bin/env python3
from math import comb
print('N,t,f,L,coalitions,haystack_min_per_coalition,haystack_min_D_for_L_each,smallest_RFC_height,prawns_per_leaf_keys_bytes,prawns_indexed_keys_bytes,prawns_independent_keys_bytes,aspen_private_bytes')
for n in (4,8,12,16,24,40):
 t=n*3//4;f=n//4;C=comb(n,t)
 for L in (32,1024):
    D=C*L; h=next((x for x in (5,10,15,20,25) if 2**x>=D),'outside-RFC-profile'); P=32*n*(comb(n-1,t-1)+2*n-1)
    print(n,t,f,L,C,L//C,D,h,P,P,P*L,32*n*67*15*L,sep=',')
