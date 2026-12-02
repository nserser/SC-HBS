#define _POSIX_C_SOURCE 200809L
#include <openssl/evp.h>
#include <openssl/crypto.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
/* Exact v0.5 coded/raw and receipt-chain input lengths, synthetic public bytes.
 * Benchmarks full digest, cached algorithm, and copying a 64-byte-prefix context.
 * NOT a protocol implementation or side-channel test. */
#define CHECK(x) do { if(!(x)) abort(); } while(0)
static double now(void){struct timespec t; CHECK(clock_gettime(CLOCK_MONOTONIC,&t)==0);return t.tv_sec+1e-9*t.tv_nsec;}
static void be32(unsigned char *p,uint32_t x){p[0]=x>>24;p[1]=x>>16;p[2]=x>>8;p[3]=x;}
static void digest(EVP_MD_CTX *ctx, EVP_MD_CTX *pre, const EVP_MD *md, unsigned char *b, size_t len, int mode, unsigned char out[32]){
 unsigned int n=0;
 if(mode==2){CHECK(EVP_MD_CTX_copy_ex(ctx,pre)==1);CHECK(EVP_DigestUpdate(ctx,b+64,len-64)==1);}
 else {CHECK(EVP_DigestInit_ex(ctx,mode==0?EVP_sha256():md,NULL)==1);CHECK(EVP_DigestUpdate(ctx,b,len)==1);}
 CHECK(EVP_DigestFinal_ex(ctx,out,&n)==1);CHECK(n==32);
}
int main(void){
 EVP_MD *md=EVP_MD_fetch(NULL,"SHA256",NULL); CHECK(md); EVP_MD_CTX *ctx=EVP_MD_CTX_new(),*pre=EVP_MD_CTX_new();CHECK(ctx&&pre);
 const unsigned long count=500000; const int sizes[]={108,204,104}; const char *names[]={"coded-mask","coded-data-w4","r2-receipt-step"};
 printf("OpenSSL %s; %lu digests/trial; 5 trials, rotated order\n",OpenSSL_version(OPENSSL_VERSION),count);
 for(int s=0;s<3;s++){
   unsigned char b[332],o[32],ref[32];unsigned int n; for(size_t j=0;j<sizeof b;j++)b[j]=(unsigned char)(j*31+17*s); memcpy(b+16,"SCHBS",5);b[21]=1;b[22]=(s==2?2:1);b[23]=(s==0?3:s==1?4:24);
   CHECK(EVP_DigestInit_ex(pre,md,NULL)==1);CHECK(EVP_DigestUpdate(pre,b,64)==1);
   for(uint32_t k=0;k<2000;k++){be32(b+64,k);be32(b+68,k*17);CHECK(EVP_Digest(b,sizes[s],ref,&n,md,NULL)==1);for(int mode=0;mode<3;mode++){digest(ctx,pre,md,b,sizes[s],mode,o);CHECK(!memcmp(o,ref,32));}}
   unsigned char sink[32]={0};for(int trial=0;trial<5;trial++)for(int k=0;k<3;k++){
     int mode=(trial+k)%3; double start=now();for(uint32_t i=0;i<count;i++){be32(b+64,i);be32(b+68,i*17);digest(ctx,pre,md,b,sizes[s],mode,o);sink[i%32]^=o[i%32];} double elapsed=now()-start;
     printf("%s,%d,%s,%.2f\n",names[s],trial+1,(const char*[]){"legacy","fetched","prefix-copy"}[mode],elapsed*1e9/count);
   }
   printf("# check %s 2000x3 full-digest comparisons passed; checksum %02x\n",names[s],sink[0]);
 }
 EVP_MD_CTX_free(pre);EVP_MD_CTX_free(ctx);EVP_MD_free(md);return 0;
}
