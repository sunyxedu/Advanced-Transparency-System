/* Exact byte provenance except at the single statically checked, read-only Wasm memchr. */
#include "partial_guard.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MEM_BYTES (64u << 20)
#define INPUT_LIMIT (1u << 29)
#define EXACT 128u

static uint32_t shadow[MEM_BYTES], offset;
static uint8_t *source, *classes, *row_classes, permitted[256], replacement;
static uint64_t occurrences[256];
static uint32_t needle;
static int inside, live, checking;
int ct_guard_in_call;

void ct_mapper_start(void);
uint32_t ct_mapper_record(const uint8_t *, uint32_t, const uint8_t **);

void ct_mapping_abort(uint32_t code) {
    fprintf(stderr, "comparison-aware source validation stopped (%u)\n", code);
    exit(1);
}

static void check_bounds(uint64_t addr, uint64_t size) {
    if (addr > MEM_BYTES || size > MEM_BYTES - addr) ct_mapping_abort(41);
}

void ct_compare_enter(uint32_t value) {
    if (inside) ct_mapping_abort(42);
    inside = 1;
    needle = value;
}

void ct_compare_leave(void) {
    if (!inside) ct_mapping_abort(43);
    inside = 0;
}

void ct_guard_read(uint64_t addr, uint64_t size) {
    if (!live || !size) return;
    check_bounds(addr, size);
    for (uint64_t i = addr; i < addr + size; ++i) {
        uint32_t token = shadow[i];
        if (!token) continue;
        uint8_t license = (inside && needle < 256) ? permitted[needle] : 0;
        if (checking) {
            if (!((token - 1) & license)) ct_mapping_abort(44);
        } else {
            if (inside && needle < 256) occurrences[needle]++;
            if (!license || source[token - 1] == needle) classes[token - 1] = EXACT;
            else if (classes[token - 1] != EXACT) classes[token - 1] |= license;
        }
    }
}

void ct_guard_clear(uint64_t addr, uint64_t size) {
    if (!live || !size) return;
    check_bounds(addr, size);
    memset(shadow + addr, 0, size * sizeof(*shadow));
}

void ct_guard_copy(uint64_t dst, uint64_t src, uint64_t size) {
    if (!live || !size) return;
    check_bounds(dst, size);
    check_bounds(src, size);
    memmove(shadow + dst, shadow + src, size * sizeof(*shadow));
}

void ct_guard_move(uint8_t *mem, uint32_t dest, uint32_t src, uint32_t n) {
    ct_guard_copy(dest, src, n);
    memmove(mem + dest, mem + src, n);
}

void ct_guard_payload(uint8_t *dest, const uint8_t *raw, uint32_t n) {
    if (n) memcpy(dest, raw, n);
}

void ct_guard_ingest(uint32_t addr, uint32_t n) {
    check_bounds(addr, (uint64_t)n + 12);
    live = 1;
    memset(shadow + addr, 0, 12 * sizeof(*shadow));
    for (uint32_t j = 0; j < n; ++j) {
        if (!checking) shadow[addr + 12 + j] = offset + j + 1;
        else shadow[addr + 12 + j] = row_classes[j] == EXACT ? 0 : row_classes[j] + 1;
    }
}

static void get(void *p, size_t size) {
    if (size && fread(p, 1, size, stdin) != size) ct_mapping_abort(45);
}

static void put(const void *p, size_t size) {
    if (size && fwrite(p, 1, size, stdout) != size) ct_mapping_abort(46);
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    checking = !strcmp(argv[1], "check") || !strcmp(argv[1], "check-final");
    int final = !strcmp(argv[1], "check-final") || !strcmp(argv[1], "profile-final");
    if (!checking && !final && strcmp(argv[1], "profile")) return 2;
    uint32_t nr, total;
    uint8_t count, letter;
    get(&nr, 4); get(&total, 4); get(&count, 1);
    if (total >= INPUT_LIMIT || nr >= INPUT_LIMIT / 2 || count > 7) return 2;
    for (uint8_t j = 0; j < count; ++j) {
        get(&letter, 1);
        if (permitted[letter]) return 2;
        permitted[letter] = 1u << j;
    }
    while (permitted[replacement]) ++replacement;
    if (!checking) {
        source = malloc(total ? total : 1);
        classes = calloc(total ? total : 1, 1);
        if (!source || !classes) return 2;
    }
    ct_mapper_start();
    for (uint32_t j = 0; j < nr; ++j) {
        uint32_t n;
        get(&n, 4);
        if (n > (4u << 20) - 12 || n > total - offset) return 2;
        uint8_t *row = malloc(n ? n : 1);
        if (!row) return 2;
        get(row, n);
        if (checking) {
            row_classes = malloc(n ? n : 1);
            if (!row_classes) return 2;
            get(row_classes, n);
            for (uint32_t i = 0; i < n; ++i) {
                if (row_classes[i] == EXACT) continue;
                if (row_classes[i] >= (1u << count)) ct_mapping_abort(47);
                row[i] = replacement;
            }
        } else if (n) memcpy(source + offset, row, n);
        const uint8_t *out;
        uint32_t size = ct_mapper_record(row, n, &out);
        put(&size, 4); put(out, size);
        free(row); free(row_classes); row_classes = NULL;
        offset += n;
    }
    if (inside || offset != total || fgetc(stdin) != EOF || ferror(stdin)) return 2;
    if (final) ct_guard_read(0, MEM_BYTES);
    if (!checking) {
        put(classes, total);
        put(occurrences, sizeof(occurrences));
    }
    free(source); free(classes);
    return fflush(stdout) != 0;
}
