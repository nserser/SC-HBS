#!/usr/bin/env python3
"""Deterministic arithmetic for Section 7 and Appendix H; no cryptographic experiments."""
from math import comb, ceil, log2, sqrt
from fractions import Fraction
N,t,r,f,L,n,kappa,lamH,b,v,m,h = 40,30,30,10,1024,256,256,256,9,29,490,10
a,ar=N-t+1,N-r+1
K=r//(r+t-N-f)
MIB=2**20

def profile(w,wr=4):
    p={1:265,2:133,4:67,8:34}[w]; B=2**w-1
    pr={1:265,2:133,4:67,8:34}[wr]; Br=2**wr-1
    u=p*w; P=1 << (p*B-1).bit_length(); d=P.bit_length()-1
    mask=L*a*p*m*b//8; data=L*a*p*B*v*b//8
    roots1=L*N*lamH//8; cells=L*a*p*B*n//8
    rc=L*ar*n//8; roots2=2*L*N*n//8; commitments=L*n//8
    S1=mask+data+roots1; S2=cells+rc+roots2+commitments
    Sn=n//8*(L*p+2*L-1); Sf=L*(a*p*n*(n+B)+N*lamH)//8
    C1=u*(kappa+lamH)//8; Cr=4+(1+pr)*n//8
    s=p; sp=2+sum(min(s,P//(2**ell)) for ell in range(1,d))
    # all reference widths have p <= pB, hence bound valid; may be loose
    C2=sp*n//8; V=p*B+h+3; Vr=pr*Br+4
    D1=u+2+s*(m+v); D2=2*s+sp-1; prep=t*Vr+r+1
    Hn=L*(p*B+2)+L-1
    Hs1=N*L*(3*u+2+2*p*m+p*B*v)
    Hs2=N*L*(2*(p*B+1)+p*B+P-1+pr*(Br+1)+3)+L
    return dict(w=w,wr=wr,p=p,B=B,signature=12+(1+p+h)*n//8,mask=mask,data=data,roots1=roots1,cells=cells,rc=rc,roots2=roots2,commitments=commitments,S1=S1,S2=S2,Sn=Sn,Sf=Sf,aligned=L*(a*p*16*(m+B*v)+N*lamH)//8,C1=C1,Cr=Cr,sp=sp,C2=C2,traffic1=t*C1,traffic2=t*(Cr+C2+t*Cr+n//8),logical2=t*(Cr+C2)+t*Cr+n//8,wire1=t*C1+t*13,wire2=t*(Cr+C2+t*Cr+n//8)+2*t*13+t*t,verify=V,rec_verify=Vr,trustee1=2*u+2,trustee21=2+pr*(Br+1),trustee22=2+t*Vr+2*p*B+P-1,combine1=t*D1+1+V,combine2=prep+t*(2+t*Vr+D2)+V,cached2=prep+1+t*D2+V,setup1=Hs1,setup2=Hs2,native_setup=Hn,field1=t*s*v*(m+1),field2=r+t*s,setup_field1=L*(a*p*m*(t-1)+a*p*B*v*t+N*p*m*v),setup_field2=L*(a*p*B*t+ar*r))

if __name__ == '__main__':
    R=profile(4)
    for key,value in R.items(): print(f'{key}: {value}')
    print('coded ablation saving:',float(1-Fraction(R['S1'],R['Sf'])))
    print('R2 core saving:',float(1-Fraction(R['S2'],R['S1'])))
    print('Native widths (w,signature,SC MiB,R2 MiB)')
    for w in (1,2,4,8):
        x=profile(w); print(w,x['signature'],x['S1']/MIB,x['S2']/MIB)
    print('Receipt widths (w,receipt,certificate,verification)')
    for wr in (1,2,4,8):
        x=profile(4,wr); print(wr,x['Cr'],t*x['Cr'],x['rec_verify'])
    print('QROM exponents (logQ,SC,R2)')
    for q in (32,39,40,48,60,61,62,64):
        Q=2**q; print(q,n-log2(347*(Q+1)**3+24*Q**2),n-2*log2(2*(1+sqrt(K))*Q+sqrt(L*comb(K,2))))
    print('BCH (b,v,c,m,cost)')
    for width in range(9,17):
        dim=ceil(n/width); mod=2**width-1
        c=len({e*2**j%mod for e in range(1,2*dim-1) for j in range(width)})
        print(width,dim,c,n+c,width*(n+c+15*dim))
    print('Haystack coalition count, leaves, normalized CRV MiB:',comb(N,t),L*comb(N,t),L*n//8*(67*16+h+t+1)/MIB)
    print('PRAWNS base keys, GiB:',comb(N-1,t-1),comb(N-1,t-1)*32/2**30)
    assert R['S1']==786657920 and R['S2']==365264896
    assert R['traffic2']==2344200 and R['cached2']==45180
    assert R['setup1']+R['native_setup']==3917258751
    assert R['setup2']+R['native_setup']==210543615
