/* Single-instance WASI profile for the pinned VIndex CT mapping module. */
#include "ctmap.h"
#include <stdint.h>
#include <string.h>

#define PAGE_BYTES 65536u
#define MAX_PAGES 1024u
#define SLAB_BYTES (4u * 1024u * 1024u)
#define WASI_FAULT 21u
#define WASI_BADF 8u
#define WASI_INVAL 28u

extern void ct_mapping_abort(uint32_t code) __attribute__((noreturn));
#ifdef CT_SNAPSHOT
#include "ct_snapshot.h"
extern uint8_t ct_wasm_seed[];
#define wasm_pages ct_wasm_seed
#else
static uint8_t wasm_pages[MAX_PAGES * PAGE_BYTES] __attribute__((aligned(16)));
#endif
#ifndef CT_TABLE_CAPACITY
#define CT_TABLE_CAPACITY 5793
#endif
static wasm_rt_funcref_t table_space[CT_TABLE_CAPACITY];
#ifdef CT_FIXED_TABLE
w2c_ctmap ct_single_instance;
#define CT_INSTANCE ct_single_instance
#else
static w2c_ctmap module;
#define CT_INSTANCE module
#endif
struct w2c_wasi__snapshot__preview1 { w2c_ctmap *module; };
typedef struct w2c_wasi__snapshot__preview1 wasi;
static wasi host;
static uint32_t input_pointer;
static int initialized;
static uint32_t open_stdio = 7;

bool wasm_rt_is_initialized(void) { return true; }
void wasm_rt_trap(wasm_rt_trap_t code) { ct_mapping_abort(100u + code); }
void wasm_rt_allocate_memory(wasm_rt_memory_t *m, uint64_t min, uint64_t max, bool wide) {
    if (wide || min > MAX_PAGES || m->data) ct_mapping_abort(1);
    m->data = wasm_pages;
    m->pages = min;
    m->max_pages = max < MAX_PAGES ? max : MAX_PAGES;
    m->size = min * PAGE_BYTES;
    m->is64 = false;
}
#ifdef CT_SNAPSHOT
void ct_seed_memory(wasm_rt_memory_t *m) {
    wasm_rt_allocate_memory(m,CT_PAGES,MAX_PAGES,false);
}
#endif
uint64_t wasm_rt_grow_memory(wasm_rt_memory_t *m, uint64_t pages) {
    if (pages > m->max_pages - m->pages) return UINT64_MAX;
    uint64_t old = m->pages;
    m->pages += pages;
    m->size = m->pages * PAGE_BYTES;
    /* A newly visible part of this one-shot zero-initialized arena has never been written. */
    return old;
}
void wasm_rt_free_memory(wasm_rt_memory_t *m) { (void)m; }
void wasm_rt_allocate_funcref_table(wasm_rt_funcref_table_t *t, uint32_t count, uint32_t max) {
    if (count > sizeof(table_space)/sizeof(table_space[0]) || t->data) ct_mapping_abort(2);
    t->data = table_space;
    t->size = count;
    t->max_size = max;
}
void wasm_rt_free_funcref_table(wasm_rt_funcref_table_t *t) { (void)t; }

static uint8_t *span(wasi *s, uint32_t offset, uint32_t length) {
    wasm_rt_memory_t *m = &s->module->w2c_memory;
    if ((uint64_t)offset + length > m->size) return 0;
    return m->data + offset;
}

static uint32_t no_strings(wasi *s, uint32_t size, uint32_t bytes) {
    uint32_t zero = 0;
    uint8_t *count = span(s,size,4), *length = span(s,bytes,4);
    if (!count || !length) return WASI_FAULT;
    memcpy(count,&zero,4);
    memcpy(length,&zero,4);
    return 0;
}

#define WASI(fn) w2c_wasi__snapshot__preview1_##fn
uint32_t WASI(args_sizes_get)(wasi *s, uint32_t a, uint32_t b) { return no_strings(s,a,b); }
uint32_t WASI(environ_sizes_get)(wasi *s, uint32_t a, uint32_t b) { return no_strings(s,a,b); }
uint32_t WASI(args_get)(wasi *s, uint32_t a, uint32_t b) {
    return span(s,a,0) && span(s,b,0) ? 0 : WASI_FAULT;
}
uint32_t WASI(environ_get)(wasi *s, uint32_t a, uint32_t b) { return WASI(args_get)(s,a,b); }
uint32_t WASI(clock_time_get)(wasi *s, uint32_t id, uint64_t precision, uint32_t out) {
    (void)precision;
    if (id > 1) return WASI_INVAL;
    uint8_t *ptr = span(s,out,8);
    if (!ptr) return WASI_FAULT;
    uint64_t ns = id == 0 ? 1000000000ull : 1000000ull;
    memcpy(ptr,&ns,8);
    return 0;
}
uint32_t WASI(random_get)(wasi *s, uint32_t out, uint32_t length) {
    uint8_t *ptr = span(s,out,length);
    if (!ptr) return WASI_FAULT;
    memset(ptr,0,length);
    return 0;
}
uint32_t WASI(sched_yield)(wasi *s) { (void)s; return 0; }
static int open_fd(uint32_t fd) { return fd < 3 && (open_stdio & (1u << fd)); }
uint32_t WASI(fd_prestat_get)(wasi *s, uint32_t fd, uint32_t out) {
    if (!open_fd(fd)) return WASI_BADF;
    uint8_t *ptr = span(s,out,8);
    if (!ptr) return WASI_FAULT;
    memset(ptr,0,8);
    return 0;
}
uint32_t WASI(fd_prestat_dir_name)(wasi *s, uint32_t fd, uint32_t out, uint32_t len) {
    if (!open_fd(fd)) return WASI_BADF;
    if (len) return 37; /* ENAMETOOLONG for wazero's empty stdio preopen name */
    return span(s,out,0) ? 0 : WASI_FAULT;
}
void WASI(proc_exit)(wasi *s, uint32_t code) { (void)s; ct_mapping_abort(200u+code); }
uint32_t WASI(fd_close)(wasi *s, uint32_t fd) {
    (void)s;
    if (!open_fd(fd)) return WASI_BADF;
    open_stdio &= ~(1u << fd);
    return 0;
}
uint32_t WASI(fd_fdstat_get)(wasi *s, uint32_t fd, uint32_t out) {
    uint8_t *ptr = span(s,out,24);
    if (!ptr) return WASI_FAULT;
    if (!open_fd(fd)) return WASI_BADF;
    /* Pinned wazero stdio stream metadata: block-device type and fileRightsBase. */
    static const uint8_t state[24] = {1,0,0,0,0,0,0,0,255,1,224,8};
    memcpy(ptr,state,sizeof(state));
    return 0;
}
uint32_t WASI(fd_fdstat_set_flags)(wasi *s, uint32_t fd, uint32_t flags) {
    (void)s;
    if (flags & (2u|8u|16u)) return WASI_INVAL;
    if (!open_fd(fd)) return WASI_BADF;
    return flags & 4u ? 52u : 0u; /* ENOSYS for nonblocking on the configured streams */
}
uint32_t WASI(fd_write)(wasi *s,uint32_t fd,uint32_t vec,uint32_t count,uint32_t out) {
    if (!open_fd(fd)) return WASI_BADF;
    if (!fd || count > UINT32_MAX/8) ct_mapping_abort(304);
    uint8_t *items = span(s,vec,8*count);
    if (!items) return WASI_FAULT;
    uint32_t total = 0;
    for (uint32_t i=0;i<count;++i) {
        uint32_t pair[2];
        memcpy(pair,items+8*i,8);
        if (!span(s,pair[0],pair[1])) return WASI_FAULT;
        total += pair[1];
    }
    uint8_t *result = span(s,out,4);
    if (!result) return WASI_FAULT;
    memcpy(result,&total,4);
    return 0;
}
/* No successful proof can rely on a polling host interaction. */
uint32_t WASI(poll_oneoff)(wasi *s,uint32_t in,uint32_t out,uint32_t count,uint32_t used) {
    (void)s; (void)in; (void)out; (void)count; (void)used; ct_mapping_abort(305);
}

void ct_mapper_start(void) {
    if (initialized) ct_mapping_abort(3);
    initialized = 1;
    host.module = &CT_INSTANCE;
    wasm2c_ctmap_instantiate(&CT_INSTANCE,&host);
#ifdef CT_SNAPSHOT
    CT_INSTANCE.w2c_g0 = CT_G0; CT_INSTANCE.w2c_g1 = CT_G1;
    CT_INSTANCE.w2c_g2 = CT_G2; CT_INSTANCE.w2c_g3 = CT_G3;
    CT_INSTANCE.w2c_g4 = CT_G4; CT_INSTANCE.w2c_g5 = CT_G5;
    CT_INSTANCE.w2c_g6 = CT_G6; CT_INSTANCE.w2c_g7 = CT_G7;
    open_stdio = CT_OPEN_FDS;
#endif
#if defined(CT_SNAPSHOT) && CT_BOOT_READY
    input_pointer = CT_INPUT_PTR;
#else
    w2c_ctmap_0x5Finitialize(&CT_INSTANCE);
    input_pointer = w2c_ctmap_input_buffer(&CT_INSTANCE);
#endif
    if (!input_pointer || !span(&host,input_pointer,SLAB_BYTES)) ct_mapping_abort(4);
}

uint32_t ct_mapper_record(const uint8_t *raw, uint32_t length, const uint8_t **output) {
    if (!initialized || length > SLAB_BYTES-12) ct_mapping_abort(5);
    uint32_t header[3] = {1, 0, length};
    uint8_t *buf = span(&host,input_pointer,12+length);
    if (!buf) ct_mapping_abort(6);
    memcpy(buf,header,12);
    if (length) memcpy(buf+12,raw,length);
    uint64_t packed = w2c_ctmap_map_bundle(&CT_INSTANCE,input_pointer,12+length);
    uint32_t ptr = packed >> 32, size = (uint32_t)packed;
    if (!ptr || !size || size > SLAB_BYTES || !span(&host,ptr,size)) ct_mapping_abort(7);
    *output = span(&host,ptr,size);
    return size;
}
