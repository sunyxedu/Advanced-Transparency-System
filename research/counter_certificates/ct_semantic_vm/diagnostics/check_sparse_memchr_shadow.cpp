#include "../mapper/sparse_memchr_shadow.hpp"
#include <array>
#include <cassert>
#include <cstdio>
#include <stdexcept>

extern "C" void ct_mapping_abort(uint32_t) { throw std::invalid_argument("unlicensed"); }

int main() {
    constexpr uint32_t n = 128;
    const std::array<uint8_t, 3> needles{0, 10, 32};
    uint32_t rng = 6129341;
    auto random = [&]() { rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng; };
    uint64_t scans = 0, copies = 0, invalid = 0, fallbacks = 0;
    for (int trial = 0; trial < 120; ++trial) {
        sparse_cmp::Shadow shadow;
        std::array<uint8_t, n> real{}, physical{};
        std::array<int, n> labels;
        labels.fill(-1);
        for (uint32_t i = 0; i < n; ++i) real[i] = physical[i] = random() & 255;
        for (int op = 0; op < 360; ++op) {
            uint32_t a = random() % n, length = random() % (n - a + 1);
            switch (random() % 3) {
            case 0: {
                uint8_t flag = random() % 8;
                shadow.insert(a, a + length, flag);
                for (auto j = a; j < a + length; ++j) {
                    uint8_t original = random() & 255;
                    for (size_t h = 0; h < needles.size(); ++h)
                        if ((flag & (1u << h)) && original == needles[h]) original = 255;
                    real[j] = original;
                    physical[j] = needles[random() % needles.size()];
                    labels[j] = flag;
                }
                break;
            }
            case 1:
                shadow.clear(a, a + length);
                for (auto j = a; j < a + length; ++j) {
                    labels[j] = -1;
                    real[j] = physical[j] = random() % 3 ? (random() & 255) : needles[random() % needles.size()];
                }
                break;
            default: {
                uint32_t target = random() % (n - length + 1);
                shadow.move(physical.data(), target, a, length);
                std::memmove(real.data() + target, real.data() + a, length);
                std::memmove(labels.data() + target, labels.data() + a, length * sizeof(int));
                ++copies;
            }
            }
            for (size_t j = 0; j < n; ++j) {
                bool exact = true;
                try { shadow.require_literal(j, j + 1); } catch (const std::invalid_argument&) {exact = false;}
                assert(exact == (labels[j] < 0) && (!exact || real[j] == physical[j]));
            }
            uint32_t lo = random() % n, hi = lo + random() % (n - lo + 1);
            uint32_t k = random() % needles.size();
            uint8_t find = needles[k], permit = 1u << k;
            bool valid = true;
            uint32_t expected = 0;
            for (uint32_t j = lo; j < hi; ++j) {
                if (labels[j] >= 0 && !(labels[j] & permit)) { valid = false; break; }
                if (real[j] == find) { expected = j; break; }
            }
            try {
                auto result = shadow.scan(physical.data(), lo, hi, find, permit);
                assert(valid && result == expected);
            } catch (const std::invalid_argument&) { assert(!valid); ++invalid; }
            ++scans;
            uint32_t width = random() % 2 ? 1 : 4;
            lo = random() % (n - width + 1);
            valid = true;
            for (uint32_t j = lo; j < lo + width; ++j)
                valid = valid && (labels[j] < 0 || (labels[j] & permit));
            try {
                auto word = shadow.fallback(physical.data(), lo, width, find, permit);
                assert(valid);
                for (uint32_t j = 0; j < width; ++j) {
                    uint8_t value = (word >> (8 * j)) & 255;
                    assert((value == find) == (real[lo + j] == find));
                    if (labels[lo + j] < 0) assert(value == real[lo + j]);
                }
            } catch (const std::invalid_argument&) {assert(!valid); ++invalid;}
            ++fallbacks;
        }
    }
    sparse_cmp::Shadow giant;
    constexpr uint32_t virtual_length = 1 << 26;
    giant.insert(0, virtual_length, 1);
    // A null storage pointer is safe for an entirely skipped virtual span; any backing load would fault.
    assert(giant.scan(nullptr, 0, virtual_length, 10, 1) == 0 && giant.work.skipped_intervals == 1);
    assert(giant.work.known_scan_offered == 0 && giant.work.skipped_bytes == virtual_length);
    std::printf("{\"scans\":%llu,\"fallbacks\":%llu,\"overlap_copies\":%llu,\"rejections\":%llu,\"single_sparse_skip\":%u}\n",
                static_cast<unsigned long long>(scans), static_cast<unsigned long long>(fallbacks),
                static_cast<unsigned long long>(copies), static_cast<unsigned long long>(invalid), virtual_length);
}
