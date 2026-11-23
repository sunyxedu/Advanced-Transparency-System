#pragma once

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <map>
#include <vector>

extern "C" void ct_mapping_abort(uint32_t);

namespace sparse_cmp {
struct Label { uint32_t end; uint8_t mask; };
struct Range { uint32_t start, end; uint8_t mask; };
struct Work {
    uint64_t compressed_scans = 0;
    uint64_t known_scan_offered = 0;
    uint64_t skipped_bytes = 0;
    uint64_t skipped_intervals = 0;
    uint64_t fallback_loads = 0;
    uint64_t copied_visible = 0;
    uint64_t omitted_from_copy = 0;
    uint64_t installed_visible = 0;
    uint64_t installed_hidden = 0;
    uint64_t peak_labels = 0;
};

class Shadow {
    using Map = std::map<uint32_t, Label>;
    Map ranges;

    Map::iterator first(uint32_t a) {
        auto it = ranges.upper_bound(a);
        if (it != ranges.begin() && std::prev(it)->second.end > a) --it;
        return it;
    }
    bool untouched(uint32_t a, uint32_t z) const {
        return a == z || ranges.empty() || z <= ranges.begin()->first || a >= ranges.rbegin()->second.end;
    }
    void add_disjoint(uint32_t a, uint32_t z, uint8_t mask) {
        if (a == z) return;
        auto next = ranges.lower_bound(a);
        if (next != ranges.begin()) {
            auto prev = std::prev(next);
            if (prev->second.end > a) ct_mapping_abort(61);
            if (prev->second.end == a && prev->second.mask == mask) {
                a = prev->first;
                ranges.erase(prev);
            }
        }
        if (next != ranges.end()) {
            if (next->first < z) ct_mapping_abort(61);
            if (next->first == z && next->second.mask == mask) {
                z = next->second.end;
                next = ranges.erase(next);
            }
        }
        ranges.emplace_hint(next, a, Label{z, mask});
        work.peak_labels = std::max<uint64_t>(work.peak_labels, ranges.size());
    }

public:
    Work work;
    void require_literal(uint32_t a, uint32_t z) {
        if (untouched(a, z)) return;
        auto it = first(a);
        if (it != ranges.end() && it->first < z) ct_mapping_abort(62);
    }
    void clear(uint32_t a, uint32_t z) {
        if (untouched(a, z)) return;
        auto it = first(a);
        while (it != ranges.end() && it->first < z) {
            uint32_t left = it->first;
            Label old = it->second;
            it = ranges.erase(it);
            if (left < a) ranges.emplace_hint(it, left, Label{a, old.mask});
            if (old.end > z) {
                ranges.emplace_hint(it, z, old);
                break;
            }
        }
        work.peak_labels = std::max<uint64_t>(work.peak_labels, ranges.size());
    }
    void insert(uint32_t a, uint32_t z, uint8_t mask) {
        clear(a, z);
        add_disjoint(a, z, mask);
    }
    void move(uint8_t *memory, uint32_t d, uint32_t s, uint32_t n) {
        if (!n || d == s) return;
        std::vector<Range> hidden;
        uint32_t end = s + n;
        if (!untouched(s, end)) {
            for (auto it = first(s); it != ranges.end() && it->first < end; ++it) {
                hidden.push_back({std::max(s, it->first) - s, std::min(end, it->second.end) - s, it->second.mask});
            }
        }
        auto copy = [&](uint32_t a, uint32_t b) {
            if (a < b && memory) {
                std::memmove(memory + d + a, memory + s + a, b - a);
                work.copied_visible += b - a;
            }
        };
        if (s < d && d < end) {
            uint32_t at = n;
            for (auto it = hidden.rbegin(); it != hidden.rend(); ++it) {
                copy(it->end, at);
                at = it->start;
            }
            copy(0, at);
        } else {
            uint32_t at = 0;
            for (auto item : hidden) {
                copy(at, item.start);
                at = item.end;
            }
            copy(at, n);
        }
        clear(d, d + n);
        for (auto item : hidden) {
            if (memory) work.omitted_from_copy += item.end - item.start;
            add_disjoint(d + item.start, d + item.end, item.mask);
        }
    }
    uint32_t scan(const uint8_t *memory, uint32_t a, uint32_t z, uint8_t needle, uint8_t permission) {
        ++work.compressed_scans;
        auto available = [&](uint32_t l, uint32_t r) -> const uint8_t* {
            work.known_scan_offered += r - l;
            return l == r ? nullptr : static_cast<const uint8_t*>(std::memchr(memory + l, needle, r - l));
        };
        if (!untouched(a, z)) {
            for (auto it = first(a); it != ranges.end() && it->first < z; ++it) {
                uint32_t first_unknown = std::max(a, it->first);
                if (auto hit = available(a, first_unknown)) return static_cast<uint32_t>(hit - memory);
                if (!(it->second.mask & permission)) ct_mapping_abort(63);
                a = std::min(z, it->second.end);
                work.skipped_bytes += a - first_unknown;
                ++work.skipped_intervals;
            }
        }
        auto hit = available(a, z);
        return hit ? static_cast<uint32_t>(hit - memory) : 0;
    }
    uint32_t fallback(const uint8_t *memory, uint32_t a, uint32_t width, uint32_t needle, uint8_t permission) {
        ++work.fallback_loads;
        uint32_t result = 0;
        for (uint32_t j = 0; j < width; ++j) {
            uint32_t addr = a + j;
            auto it = first(addr);
            uint8_t v;
            if (it != ranges.end() && it->first <= addr && addr < it->second.end) {
                if (!(it->second.mask & permission)) ct_mapping_abort(64);
                v = needle == 0 ? 1 : 0;
            } else {
                v = memory[addr];
            }
            result |= static_cast<uint32_t>(v) << (8 * j);
        }
        return result;
    }
};
}
