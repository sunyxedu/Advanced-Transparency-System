// The same native Goldilocks and geometric-evaluation code is used by both modes.
#include "prefix_moment_kernel.cpp"

extern "C" int laminar_power_groups(const Word* source, std::size_t n, const Word* groups,
                                    std::size_t group_count, Word base, Word* out,
                                    std::size_t output_size, int direct) {
    if (!base || base >= P) return -1;
    for (std::size_t i = 0; i < n; ++i)
        if (source[i] >= P) return -1;
    std::size_t offset = 0;
    int fast_groups = 0;
    for (std::size_t j = 0; j < group_count; ++j) {
        const Word* group = groups + 4*j;
        const Word lo = group[0], hi = group[1], low = group[2], count = group[3];
        if (lo >= hi || hi > n || count > output_size-offset) return -1;
        const int used = geometric(source + lo, hi-lo, 0, low, out+offset, count, direct, base);
        if (used < 0) return -1;
        fast_groups += used;
        offset += count;
    }
    return offset == output_size ? fast_groups : -1;
}
