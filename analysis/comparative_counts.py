#!/usr/bin/env python3
"""Published-representation normalizations for Section 7; no crypto experiments."""
from math import comb, log2, ceil
from fractions import Fraction
from resource_counts import profile
N,t,L=40,30,1024
M=2**20; G=2**30
p,B=67,15

def cores(N,t,L,p=67,B=15):
    a=N-t+1
    return (Fraction(L*(a*p*9*(490+B*29)+N*256),8),32*L*(a*p*B+a+2*N+1))
def hay(D,t,p=67,B=15):
    return 32*D*(p*(B+1)+(D-1).bit_length()+t+1)
def keys(N,t): return 32*(comb(N-1,t-1)+2*N-1)
def prawns(L,p=67,B=15): return 32*L*p*B
S1,S2=cores(N,t,L)
A=N*keys(N,t)
print('public scaling MiB: L Haystack PRAWNS SC R2')
for l in (32,1024,32768,1048576):
    s1,s2=cores(N,t,l)
    print(l,*(round(float(x/M),4) for x in (hay(l,t),prawns(l),s1,s2)))
print('aggregate GiB: L PRAWNS ASPEN shares SC R2')
for l in (32,1024,32768,1048576):
    s1,s2=cores(N,t,l)
    print(l,*(round(float(x/G),6) for x in (A+prawns(l),N*prawns(l),s1+32*N,s2+32*N)))
print('committee: N,t,f,coalitions,Haystack MiB,SC MiB,R2 MiB,PRAWNS key MiB per trustee')
for N0,t0,f0 in [(4,3,1),(8,6,2),(10,8,2),(16,12,4),(20,15,5),(40,30,10)]:
    c=comb(N0,t0); s1,s2=cores(N0,t0,L)
    print(N0,t0,f0,c,*(round(float(x/M),4) for x in (hay(c*L,t0),s1,s2,keys(N0,t0))))
print('crossovers:',float(Fraction(A-32*N,1)/(S1/L-32160)),float(Fraction(A-32*N,1)/(S2/L-32160)))
print('Haystack matched chain PiB:',L*comb(N,t)*32*p*(B+1)/2**50)
print('PRAWNS base evaluations per signature:',p*comb(N,t-1))
print('width: w Haystack MiB PRAWNS MiB SC MiB R2 MiB')
for w in (1,2,4,8):
    z=profile(w); p0,B0=z['p'],z['B']; print(w,*(round(float(x/M),4) for x in (hay(L,t,p0,B0),prawns(L,p0,B0),z['S1'],z['S2'])))
print('traffic bytes Haystack PRAWNS:',t*32*(t+1+2+p+10),t*p*32)
print('selected correction payload SC/R2 bytes:',ceil(Fraction(11*p*(490+29)*9,8)),(11*p+11)*32)
assert S1==786657920 and S2==365264896
print('committee aggregate MiB: N,t,PRAWNS,ASPEN')
for j,k in [(4,3),(8,6),(10,8),(16,12),(20,15),(40,30)]:
    print(j,k,(j*keys(j,k)+prawns(L))/M,j*prawns(L)/M)
print('Haystack dealer PRF words:',L*t*(p*(B+1)+t+10+2))
print('PRAWNS dealer base PRFs:',L*p*B*comb(N,t-1))
print('online work (Haystack PRF words, PRAWNS base PRF calls, lattice inner products, ASPEN reads, SC hashes, R2 hashes):',t*(p*(B+1)+t+10+2),p*comb(N,t-1),2*t*p,t*p,t*profile(4)['trustee1'],t*(profile(4)['trustee21']+profile(4)['trustee22']))
