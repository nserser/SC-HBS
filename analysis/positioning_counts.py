#!/usr/bin/env python3
"""Exact resource-normalized positioning calculations (no cryptographic experiments).
Run with --figures to regenerate the two-panel figure (matplotlib required).
"""
from fractions import Fraction as F
from math import comb, ceil, log2
from pathlib import Path
import sys
M=2**20
p,B,b,v,m,n=67,15,9,29,490,256
cp=32*p*B
L=1024

def coeff(N,t,r=None):
    r=t if r is None else r
    a,ar=N-t+1,N-r+1
    return F(a*p*b*(m+B*v)+N*n,8),32*(a*p*B+ar+2*N+1)
def private(N,t): return 32*N*(comb(N-1,t-1)+2*N-1)
def totals(N,t,L):
    c1,c2=coeff(N,t)
    return private(N,t)+cp*L,c1*L+32*N,c2*L+32*N

def cross(N,t):
    return tuple(F(private(N,t)-32*N)/(c-cp) for c in coeff(N,t))

if __name__=='__main__':
    print('N t f | PRAWNS SC R2 (MiB) | crossover leaves SC R2')
    for N in range(4,41,4):
        t=3*N//4
        print(N,t,N-t,*(f'{float(x/M):.4f}' for x in totals(N,t,L)),*(f'{float(x):.4f}' for x in cross(N,t)))
    print('threshold slack K | SC R2 MiB | PRAWNS MiB')
    for t in range(26,31):
        g=2*t-50; x=totals(40,t,L)
        print(t,30-t,t//g,*(f'{float(c*L/M):.4f}' for c in coeff(40,t)),f'{float(x[0]/M):.4f}',f'{32*L*comb(40,t)*(p*(B+1)+(L*comb(40,t)-1).bit_length()+t+1)/2**50:.4f} Haystack PiB')
    print('weighted explicit-share break-even rho/d:',*(float(c*L/(40*cp*L-40*32)) for c in coeff(40,30)))
    print('quorum choices:',comb(30,28))
    print('PRAWNS first trustee base calls:',p*comb(39,29))
    print('logical read bounds:',ceil(F(11*p*(m+v)*b,8))+30*32+(p+10)*32, 32*(11*p+11+30+30+1+p+10))
    assert totals(40,30,L)[1]-32*40==786657920
    assert totals(40,30,L)[2]-32*40==365264896
    assert totals(24,18,L)[0]<totals(24,18,L)[2]
    assert totals(28,21,L)[0]>totals(28,21,L)[1]
    if '--figures' in sys.argv:
        import matplotlib
        matplotlib.use('Agg')
        import matplotlib.pyplot as plt
        from matplotlib.ticker import FixedLocator, FuncFormatter
        Ns=list(range(4,41,4)); ts=[3*N//4 for N in Ns]
        xs=[totals(N,t,L) for N,t in zip(Ns,ts)]
        fig,axs=plt.subplots(1,2,figsize=(6.1,2.85),layout='constrained')
        colors=['#aa6622','#245782','#22765c']; styles=['--','-','-.']
        for j,name in enumerate(['PRAWNS-Hash','SC-HBS','SC-HBS-R2']):
            axs[0].plot(Ns,[float(x[j]/M) for x in xs],label=name,color=colors[j],linestyle=styles[j],marker=['s','o','^'][j],markersize=3)
        axs[0].set_yscale('log',base=2); axs[0].set_ylabel('Enumerated storage (MiB)'); axs[0].set_xlabel('Trustees $N$'); axs[0].set_title('(a) Fixed capacity $L=1024$',fontsize=10)
        axs[0].legend(fontsize=8,loc='upper left',frameon=False)
        for j,name in enumerate(['SC-HBS equality','SC-HBS-R2 equality']):
            axs[1].plot(Ns,[float(cross(N,t)[j]) for N,t in zip(Ns,ts)],label=name,color=colors[j+1],linestyle=styles[j+1],marker=['o','^'][j],markersize=3)
        axs[1].set_yscale('log',base=2); axs[1].axhline(1024,color='0.5',linewidth=.8,linestyle=':'); axs[1].text(5,1300,'$L=1024$',fontsize=8,color='0.35')
        axs[1].set_xlabel('Trustees $N$'); axs[1].set_ylabel('Crossover capacity (leaves)'); axs[1].set_title('(b) Capacity at equal storage',fontsize=10)
        axs[1].legend(fontsize=8,loc='upper left',frameon=False)
        for ax in axs:
            ax.set_xticks([4,12,20,28,36,40]); ax.grid(axis='y',alpha=.2); ax.tick_params(labelsize=8); ax.xaxis.label.set_size(9); ax.yaxis.label.set_size(9)
        Path('figures').mkdir(exist_ok=True); fig.savefig('figures/storage-regimes.pdf',bbox_inches='tight'); plt.close(fig)
