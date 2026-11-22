// Verification control for the public LtHash16_1024 profile with unkeyed BLAKE2Xb.
#include <stddef.h>
#include <stdint.h>
#include "blake2.h"

int reorder_lthash_add(uint16_t *state, const void *data, size_t length) {
    uint8_t block[2048];
    if (blake2xb(block, sizeof block, data, length, NULL, 0) != 0) return -1;
    for (size_t i = 0; i < 1024; ++i) {
        uint16_t v = (uint16_t)block[2*i] | ((uint16_t)block[2*i+1] << 8);
        state[i] = (uint16_t)(state[i] + v);
    }
    return 0;
}
