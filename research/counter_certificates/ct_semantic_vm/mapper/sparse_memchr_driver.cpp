/* One verified contiguous literal/class stream, one persistent original Wasm instance. */
#include "sparse_memchr_shadow.hpp"
#include <cstdio>
#include <cstdlib>
#include <limits>

namespace {
constexpr uint32_t memory_cap = 64u << 20;
constexpr uint8_t exact = 128;
sparse_cmp::Shadow shadow;
uint8_t licenses[256];
bool active = false;
struct Run { uint32_t start, length; uint8_t mask; std::vector<uint8_t> literal; };
std::vector<Run> row;

uint32_t checked_end(uint64_t a, uint64_t n) {
    if (a > memory_cap || n > memory_cap - a) ct_mapping_abort(66);
    return static_cast<uint32_t>(a + n);
}
void get(void *p, size_t n) { if (n && std::fread(p, 1, n, stdin) != n) ct_mapping_abort(67); }
void put(const void *p, size_t n) { if (n && std::fwrite(p, 1, n, stdout) != n) ct_mapping_abort(68); }
uint32_t number() { uint32_t v; get(&v, sizeof(v)); return v; }
}

extern "C" {
int ct_guard_in_call;
void ct_mapper_start();
uint32_t ct_mapper_record(const uint8_t *, uint32_t, const uint8_t **);
void ct_mapping_abort(uint32_t code) {
    std::fprintf(stderr, "sparse comparison validation stopped (%u)\n", code);
    std::exit(1);
}
void ct_guard_read(uint64_t a, uint64_t n) {
    if (active && n) shadow.require_literal(static_cast<uint32_t>(a), checked_end(a, n));
}
void ct_guard_clear(uint64_t a, uint64_t n) {
    if (active && n) shadow.clear(static_cast<uint32_t>(a), checked_end(a, n));
}
void ct_guard_copy(uint64_t dest, uint64_t src, uint64_t n) {
    if (!active || !n) return;
    checked_end(dest, n); checked_end(src, n);
    shadow.move(nullptr, dest, src, n);
}
void ct_guard_move(uint8_t *mem, uint32_t dest, uint32_t src, uint32_t n) {
    checked_end(dest, n); checked_end(src, n);
    shadow.move(mem, dest, src, n);
}
void ct_guard_payload(uint8_t *dest, const uint8_t *, uint32_t) {
    for (const auto &r : row) if (r.mask == exact) {
        std::memcpy(dest + r.start, r.literal.data(), r.length);
        shadow.work.installed_visible += r.length;
    }
}
void ct_guard_ingest(uint32_t a, uint32_t n) {
    uint32_t z = checked_end(a, 12ull + n);
    active = true;
    shadow.clear(a, z);
    for (const auto &r : row) if (r.mask != exact) {
        shadow.insert(a + 12 + r.start, a + 12 + r.start + r.length, r.mask);
        shadow.work.installed_hidden += r.length;
    }
}
uint32_t ct_fast_match(const uint8_t *mem, uint32_t addr, uint32_t n, uint32_t needle) {
    if (needle > 255) ct_mapping_abort(69);
    uint32_t last = checked_end(addr, n);
    return shadow.scan(mem, addr, last, needle, licenses[needle]);
}
uint32_t ct_sparse_fallback(const uint8_t *mem, uint64_t addr, uint32_t width, uint32_t needle) {
    if (width != 1 && width != 4) ct_mapping_abort(69);
    checked_end(addr, width);
    return shadow.fallback(mem, static_cast<uint32_t>(addr), width, needle, needle < 256 ? licenses[needle] : 0);
}
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    bool final = !std::strcmp(argv[1], "check-final");
    if (!final && std::strcmp(argv[1], "check")) return 2;
    uint32_t nr = number(), total = number();
    uint8_t count; get(&count, 1);
    if (nr >= (1u << 27) || total >= (1u << 29) || count > 7) return 2;
    for (uint8_t i = 0; i < count; ++i) {
        uint8_t value; get(&value, 1);
        if (licenses[value]) return 2;
        licenses[value] = 1u << i;
    }
    ct_mapper_start();
    uint32_t done = 0;
    for (uint32_t j = 0; j < nr; ++j) {
        uint32_t n = number(), groups = number();
        if (n > (4u << 20) - 12 || n > total - done || groups > n) return 2;
        row.clear();
        uint32_t at = 0;
        for (uint32_t k = 0; k < groups; ++k) {
            uint8_t mask; get(&mask, 1);
            uint32_t length = number();
            if (!length || length > n - at || (mask != exact && mask >= (1u << count))) return 2;
            Run r{at, length, mask, {}};
            if (mask == exact) {
                r.literal.resize(length);
                get(r.literal.data(), length);
            }
            row.emplace_back(std::move(r));
            at += length;
        }
        if (at != n) return 2;
        const uint8_t *output;
        uint32_t size = ct_mapper_record(nullptr, n, &output);
        put(&size, sizeof(size)); put(output, size);
        done += n;
    }
    if (done != total || std::fgetc(stdin) != EOF || std::ferror(stdin)) return 2;
    if (final) ct_guard_read(0, memory_cap);
    const auto &s = shadow.work;
    const uint64_t stats[] = {s.compressed_scans, s.known_scan_offered, s.skipped_bytes, s.skipped_intervals,
                              s.fallback_loads, s.copied_visible, s.omitted_from_copy, s.installed_visible,
                              s.installed_hidden, s.peak_labels};
    put(stats, sizeof(stats));
    return std::fflush(stdout) != 0;
}
