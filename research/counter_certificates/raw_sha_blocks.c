/* Continue the original SHA-256 computation at an integral 64-byte boundary. */
#include <openssl/sha.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>

static uint32_t load_be(const unsigned char *p) {
    return (uint32_t)p[0]<<24 | (uint32_t)p[1]<<16 | (uint32_t)p[2]<<8 | p[3];
}
static void put_be(unsigned char *p,uint32_t w) {
    p[0]=w>>24;p[1]=w>>16;p[2]=w>>8;p[3]=w;
}
int raw_sha_segment(const unsigned char *initial,uint64_t previous_bytes,
                    const unsigned char *data,size_t size,int final,unsigned char out[32]) {
    if(previous_bytes%64 || previous_bytes>UINT64_MAX/8 ||
       size>UINT64_MAX/8-previous_bytes || (!final && size%64)) return -1;
    SHA256_CTX s;
    if(!SHA256_Init(&s)) return -1;
    if(initial)
        for(size_t i=0;i<8;i++) s.h[i]=load_be(initial+4*i);
    else if(previous_bytes) return -1;
    s.Nl=(uint32_t)(previous_bytes<<3);
    s.Nh=(uint32_t)(previous_bytes>>29);
    if(!SHA256_Update(&s,data,size)) return -1;
    if(final) return SHA256_Final(out,&s) ? 0:-1;
    for(size_t i=0;i<8;i++) put_be(out+4*i,s.h[i]);
    return 0;
}
