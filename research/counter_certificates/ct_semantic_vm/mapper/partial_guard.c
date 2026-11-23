/* Byte provenance for the checked single-memory Wasm translation. Bulk copies preserve provenance. */
#include "partial_guard.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MEMORY (64u << 20)
#define MAX_ROW ((4u << 20) - 12)
#define LIMIT (1u << 29)

static uint32_t mark[MEMORY];
static uint8_t *observed, *available;
static uint32_t total, record_start;
static int checking, active;
int ct_guard_in_call;

void ct_mapper_start(void);
uint32_t ct_mapper_record(const uint8_t *, uint32_t, const uint8_t **);
void ct_mapping_abort(uint32_t code) {
    fprintf(stderr, "partial input validation stopped (%u)\n", code);
    exit(1);
}
static void range(uint64_t a,uint64_t n) {
    if(a>MEMORY || n>MEMORY-a) ct_mapping_abort(91);
}
void ct_guard_read(uint64_t a,uint64_t n) {
    if(!active || !n) return;
    range(a,n);
    for(uint64_t i=a;i<a+n;i++) {
        uint32_t token=mark[i];
        if(token) {
            if(checking) ct_mapping_abort(92);
            observed[(token-1)>>3] |= (uint8_t)(1u<<((token-1)&7));
        }
    }
}
void ct_guard_clear(uint64_t a,uint64_t n) {
    if(!active || !n) return;
    range(a,n);
    memset(mark+a,0,n*sizeof(*mark));
}
void ct_guard_copy(uint64_t d,uint64_t s,uint64_t n) {
    if(!active || !n) return;
    range(d,n); range(s,n);
    memmove(mark+d,mark+s,n*sizeof(*mark));
}
void ct_guard_ingest(uint32_t a,uint32_t n) {
    active=1;
    range(a,12ull+n);
    memset(mark+a,0,12*sizeof(*mark));
    for(uint32_t i=0;i<n;i++) {
        if(checking) mark[a+12+i] = !available[(1+i)>>6];
        else mark[a+12+i] = record_start+i+1;
    }
}
static void input(void *dst,size_t size) {
    if(size && fread(dst,1,size,stdin)!=size) ct_mapping_abort(93);
}
static void output(const void *src,size_t size) {
    if(size && fwrite(src,1,size,stdout)!=size) ct_mapping_abort(94);
}
int main(int argc,char **argv) {
    if(argc!=2 || (strcmp(argv[1],"check") && strcmp(argv[1],"profile"))) return 2;
    checking=!strcmp(argv[1],"check");
    uint32_t count;
    input(&count,4); input(&total,4);
    if(total>LIMIT || count>LIMIT/4) return 2;
    if(!checking) {
        observed=calloc(((uint64_t)total+7)/8+1,1);
        if(!observed) return 2;
    }
    ct_mapper_start();
    for(uint32_t j=0;j<count;j++) {
        uint32_t n; input(&n,4);
        if(n>MAX_ROW || n>total-record_start) ct_mapping_abort(95);
        uint8_t *v=malloc(n?n:1);
        if(!v) return 2;
        input(v,n);
        if(checking) {
            uint32_t nblocks=(n+64)/64;
            available=malloc(nblocks);
            if(!available) return 2;
            input(available,nblocks);
            for(uint32_t k=0;k<nblocks;k++) if(available[k]>1) ct_mapping_abort(95);
        }
        const uint8_t *result;
        uint32_t size=ct_mapper_record(v,n,&result);
        output(&size,4);output(result,size);
        record_start+=n;
        free(available);available=NULL;
        free(v);
    }
    if(record_start!=total || fgetc(stdin)!=EOF || ferror(stdin)) ct_mapping_abort(96);
    if(!checking) output(observed,(total+7)/8);
    free(observed);
    return fflush(stdout)!=0;
}
