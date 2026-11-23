/* Compare the same SHA-256 node, applied edits and final roots with zero, one or all writer prefix states. */
#define _POSIX_C_SOURCE 200809L
#include <openssl/sha.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

typedef struct {
    uint32_t length, last_cut, edits;
    int replace;
    const unsigned char *body, *expected;
} Step;

static void fail(const char *message) { fprintf(stderr,"%s\n",message); exit(1); }
static uint32_t direct_u32(const unsigned char *p) {
    return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];
}
static const unsigned char *take(const unsigned char **p,const unsigned char *end,size_t n) {
    if ((size_t)(end-*p)<n) fail("truncated native benchmark input");
    const unsigned char *v=*p; *p+=n;return v;
}
static uint32_t read_u32(const unsigned char **p,const unsigned char *end) {
    return direct_u32(take(p,end,4));
}
static double now(clockid_t which) {
    struct timespec t;
    if(clock_gettime(which,&t)) fail("clock error");
    return (double)t.tv_sec+(double)t.tv_nsec*1e-9;
}
static void restore(SHA256_CTX *s,const unsigned char *cv,uint32_t blocks) {
    SHA256_Init(s);
    if(blocks) {
        memcpy(s->h,cv,32);
        uint64_t bits=(uint64_t)blocks*512;
        s->Nl=(uint32_t)bits;s->Nh=(uint32_t)(bits>>32);
    }
}

static uint64_t evaluate(const Step *steps,uint32_t count,unsigned char *message,unsigned char *cvs,
                         int mode,int check,unsigned char digest[32]) {
    SHA256_CTX s;
    uint32_t old_length=0,old_cut=UINT32_MAX;
    uint64_t work=0;
    for(uint32_t t=0;t<count;t++) {
        const Step *v=steps+t;
        uint32_t length=v->length,first=length;
        if(v->replace) {
            memcpy(message,v->body,length);
            first=0;
        } else {
            if(old_length!=length) fail("wrong stable node length");
            for(uint32_t i=0;i<v->edits;i++) {
                const unsigned char *patch=v->body+36*i;
                uint32_t off=direct_u32(patch);
                if(off>length || length-off<32) fail("child edit past node");
                for(uint32_t j=0;j<32;j++) {
                    if(message[off+j]!=patch[4+j]) {
                        if(off+j<first) first=off+j;
                        break;
                    }
                }
                memcpy(message+off,patch+4,32);
            }
        }
        if(first<length || v->replace) {
            uint32_t start=0;
            if(mode==1 && old_cut==v->last_cut && first/64>=old_cut) start=old_cut;
            if(mode==2) start=first/64;
            if(start>length/64) fail("invalid SHA resume boundary");
            restore(&s,mode==2?cvs+(size_t)32*start:cvs,start);
            uint32_t current=start;
            if(mode==1 && current<v->last_cut) {
                SHA256_Update(&s,message+64*current,64*(v->last_cut-current));
                memcpy(cvs,s.h,32);current=v->last_cut;
            } else if(mode==2) {
                for(;current<length/64;current++) {
                    SHA256_Update(&s,message+64*current,64);
                    memcpy(cvs+(size_t)32*(current+1),s.h,32);
                }
            }
            SHA256_Update(&s,message+64*current,length-64*current);
            SHA256_Final(digest,&s);
            work+=(length+72)/64-start;
            old_length=length;old_cut=v->last_cut;
        }
        if(check && memcmp(digest,v->expected,32)) fail("different existing SHA-256 node root");
    }
    return work;
}

int main(int argc,char **argv) {
    if(argc!=4) fail("expected tape, mode, iteration count");
    int mode=atoi(argv[2]),repeats=atoi(argv[3]);
    if(mode<0 || mode>2 || repeats<1 || repeats>100000) fail("wrong native benchmark arguments");
    FILE *f=fopen(argv[1],"rb");if(!f) fail("cannot open input");
    if(fseek(f,0,SEEK_END)) fail("seek error");
    long length=ftell(f);
    if(length<12 || length>1000000000 || fseek(f,0,SEEK_SET)) fail("wrong input extent");
    unsigned char *file=malloc((size_t)length);
    if(!file || fread(file,1,(size_t)length,f)!=(size_t)length) fail("read error");
    fclose(f);
    const unsigned char *p=file,*end=file+length;
    if(memcmp(take(&p,end,8),"FSbench1",8)) fail("wrong benchmark format");
    uint32_t count=read_u32(&p,end),maximum=1;
    if(!count || count>(unsigned long)length/45) fail("invalid release count");
    Step *steps=calloc(count,sizeof(*steps));if(!steps) fail("allocation failed");
    for(uint32_t i=0;i<count;i++) {
        Step *v=steps+i;
        v->replace=*take(&p,end,1);v->length=read_u32(&p,end);v->last_cut=read_u32(&p,end);
        v->edits=read_u32(&p,end);
        if(v->replace>1 || (i==0 && !v->replace) || v->length>1000000 || v->last_cut>v->length/64 ||
           (v->replace && v->edits)) fail("invalid patch record");
        v->body=take(&p,end,v->replace?v->length:(size_t)v->edits*36);
        v->expected=take(&p,end,32);
        if(v->length>maximum) maximum=v->length;
    }
    if(p!=end) fail("trailing input");
    unsigned char *buffer=malloc(maximum), *states=calloc(mode==2?maximum/64+1:1,32), digest[32]={0};
    if(!buffer || !states) fail("allocation failed");
    uint64_t charged=evaluate(steps,count,buffer,states,mode,1,digest);
    double cpu=now(CLOCK_PROCESS_CPUTIME_ID),wall=now(CLOCK_MONOTONIC);
    for(int i=0;i<repeats;i++) {
        if(evaluate(steps,count,buffer,states,mode,0,digest)!=charged) fail("changed native work");
    }
    wall=now(CLOCK_MONOTONIC)-wall;cpu=now(CLOCK_PROCESS_CPUTIME_ID)-cpu;
    printf("%llu %.10f %.10f ",(unsigned long long)charged,cpu/repeats,wall/repeats);
    for(unsigned i=0;i<32;i++) printf("%02x",digest[i]);
    puts("");
    free(states);free(buffer);free(steps);free(file);
    return 0;
}
