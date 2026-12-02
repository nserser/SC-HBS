/* Research-only AVX-512F SHA-256 compression experiment, public synthetic inputs.
 * NOT linked to signers. Standard SHA-256 FIPS 180-4; independent equal-length jobs.
 * Build with gcc -O3 -mavx512f mb16.c -lcrypto -o mb16. Runtime check before executing.
 * Do not use this prototype with production secrets. No formal constant-time audit. */
#define _POSIX_C_SOURCE 200809L
#include <immintrin.h>
#include <openssl/evp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <assert.h>
static const uint32_t K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
static const uint32_t IV[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
#define ADD(a,b) _mm512_add_epi32(a,b)
#define XOR(a,b) _mm512_xor_si512(a,b)
#define AND(a,b) _mm512_and_si512(a,b)
#define RR(x,n) _mm512_ror_epi32(x,n)
#define X3(a,b,c) XOR(XOR(a,b),c)
static uint32_t read32(const uint8_t*p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
static void block(__m512i st[8],const uint8_t in[16][64]){
 __m512i w[64];for(int j=0;j<16;j++){uint32_t x[16];for(int i=0;i<16;i++)x[i]=read32(in[i]+4*j);w[j]=_mm512_loadu_si512((const __m512i*)x);}
 for(int j=16;j<64;j++){__m512i x=w[j-15],y=w[j-2];w[j]=ADD(ADD(w[j-16],X3(RR(x,7),RR(x,18),_mm512_srli_epi32(x,3))),ADD(w[j-7],X3(RR(y,17),RR(y,19),_mm512_srli_epi32(y,10))));}
 __m512i a=st[0],b=st[1],c=st[2],d=st[3],e=st[4],f=st[5],g=st[6],h=st[7];
 for(int j=0;j<64;j++){__m512i s1=X3(RR(e,6),RR(e,11),RR(e,25)),ch=_mm512_ternarylogic_epi32(e,f,g,0xca);__m512i t1=ADD(ADD(ADD(h,s1),ch),ADD(_mm512_set1_epi32((int)K[j]),w[j]));__m512i s0=X3(RR(a,2),RR(a,13),RR(a,22)),maj=_mm512_ternarylogic_epi32(a,b,c,0xe8);__m512i t2=ADD(s0,maj);h=g;g=f;f=e;e=ADD(d,t1);d=c;c=b;b=a;a=ADD(t1,t2);}
 __m512i v[8]={a,b,c,d,e,f,g,h};for(int j=0;j<8;j++)st[j]=ADD(st[j],v[j]);
}
static void prefix_state(const uint8_t p[64],__m512i st[8]){uint8_t b[16][64];for(int i=0;i<16;i++)memcpy(b[i],p,64);for(int i=0;i<8;i++)st[i]=_mm512_set1_epi32((int)IV[i]);block(st,b);}
/* Independent suffixes of equal length, bound <= 268 bytes (all coded raw domains). */
static void hash16(const __m512i pre[8],const uint8_t suffix[16][268],size_t n,uint8_t out[16][32]){
 assert(n<=268);__m512i st[8];memcpy(st,pre,sizeof st);uint8_t b[16][64];size_t blocks=(n+9+63)/64;uint64_t bits=(64+n)*8;
 for(size_t k=0;k<blocks;k++){for(int i=0;i<16;i++){memset(b[i],0,64);for(int j=0;j<64;j++){size_t pos=64*k+j;if(pos<n)b[i][j]=suffix[i][pos];else if(pos==n)b[i][j]=0x80;}if(k==blocks-1)for(int j=0;j<8;j++)b[i][56+j]=(uint8_t)(bits>>(56-8*j));}block(st,b);}
 for(int j=0;j<8;j++){uint32_t a[16];_mm512_storeu_si512((__m512i*)a,st[j]);for(int i=0;i<16;i++)for(int k=0;k<4;k++)out[i][4*j+k]=(uint8_t)(a[i]>>(24-8*k));}
}
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC_RAW,&t);return t.tv_sec+1e-9*t.tv_nsec;}
static uint64_t rng=0x5a5a12348765ULL;static uint8_t rnd(void){rng^=rng<<13;rng^=rng>>7;rng^=rng<<17;return rng;}
static void evp_hash(EVP_MD_CTX*c,EVP_MD_CTX*p,const uint8_t*s,size_t n,uint8_t*out){unsigned z=0;assert(EVP_MD_CTX_copy_ex(c,p)==1);assert(EVP_DigestUpdate(c,s,n)==1);assert(EVP_DigestFinal_ex(c,out,&z)==1&&z==32);}
int main(void){
#if defined(__GNUC__) && defined(__x86_64__)
 __builtin_cpu_init();if(!__builtin_cpu_supports("avx512f")){puts("AVX-512F unavailable; skip");return 77;}
#endif
 EVP_MD* md=EVP_MD_fetch(NULL,"SHA256",NULL);EVP_MD_CTX *ctx=EVP_MD_CTX_new(),*pctx=EVP_MD_CTX_new();assert(md&&ctx&&pctx);uint8_t pre[64],s[16][268],out[16][32],ref[32];__m512i st[8];
 int count=0;for(int trial=0;trial<32;trial++){for(int i=0;i<64;i++)pre[i]=rnd();prefix_state(pre,st);assert(EVP_DigestInit_ex(pctx,md,NULL)==1&&EVP_DigestUpdate(pctx,pre,64)==1);for(size_t n=0;n<=268;n++){for(int i=0;i<16;i++)for(size_t j=0;j<n;j++)s[i][j]=rnd();hash16(st,s,n,out);for(int i=0;i<16;i++){evp_hash(ctx,pctx,s[i],n,ref);assert(memcmp(ref,out[i],32)==0);count++;}}}printf("PASS %d independent full digests vs EVP, all suffix lengths 0..268\n",count);
 size_t sizes[]={40,44,140,268};volatile uint8_t sink=0;for(int k=0;k<4;k++){size_t n=sizes[k];for(int t=0;t<5;t++){for(int i=0;i<16;i++)for(size_t j=0;j<n;j++)s[i][j]=rnd();for(int backend=0;backend<2;backend++){const int batch=20000;double start=now();for(int r=0;r<batch;r++){s[0][0]=(uint8_t)r;s[1][1]=(uint8_t)(r>>8);if(backend==0){for(int i=0;i<16;i++)evp_hash(ctx,pctx,s[i],n,out[i]);}else hash16(st,s,n,out);sink^=out[r&15][r&31];}printf("suffix=%zu trial=%d backend=%s ns_per_hash=%.2f\n",n,t,backend?"avx512f-mb16":"evp-prefix",(now()-start)*1e9/(16*batch));}}}printf("sink=%u\n",sink);EVP_MD_CTX_free(ctx);EVP_MD_CTX_free(pctx);EVP_MD_free(md);return 0;
}
