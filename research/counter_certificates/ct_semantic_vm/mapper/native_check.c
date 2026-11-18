/* Exercise the translated mapper with length-prefixed opaque records. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

void ct_mapper_start(void);
uint32_t ct_mapper_record(const uint8_t *, uint32_t, const uint8_t **);
void ct_mapping_abort(uint32_t code) {
    fprintf(stderr, "mapping stopped at code %u\n", code);
    exit(1);
}

int main(void) {
    ct_mapper_start();
    uint32_t size;
    size_t got;
    while ((got = fread(&size, 1, sizeof(size), stdin)) != 0) {
        if (got != sizeof(size) || size > 4u*1024u*1024u-12u) return 1;
        uint8_t *raw = malloc(size ? size : 1);
        if (!raw || fread(raw,1,size,stdin) != size) return 1;
        const uint8_t *out;
        uint32_t len = ct_mapper_record(raw,size,&out);
        if (fwrite(&len,sizeof(len),1,stdout) != 1 || fwrite(out,1,len,stdout) != len) return 1;
        free(raw);
    }
    return ferror(stdin) || fflush(stdout) != 0;
}
