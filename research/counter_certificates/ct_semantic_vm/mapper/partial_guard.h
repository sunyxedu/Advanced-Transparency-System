#ifndef CT_PARTIAL_GUARD_H
#define CT_PARTIAL_GUARD_H
#include <stdint.h>
extern int ct_guard_in_call;
void ct_guard_read(uint64_t addr, uint64_t size);
void ct_guard_clear(uint64_t addr, uint64_t size);
void ct_guard_copy(uint64_t dest, uint64_t src, uint64_t size);
void ct_guard_ingest(uint32_t input, uint32_t size);
void ct_guard_move(unsigned char *memory,uint32_t dest,uint32_t src,uint32_t size);
void ct_guard_payload(unsigned char *dest,const unsigned char *raw,uint32_t size);
#endif
