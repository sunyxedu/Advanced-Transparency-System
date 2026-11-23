// Reuse the actual sparse guard functions and their interval state while exercising the generated entry directly.
#define main unused_sparse_application_main
#include "../mapper/sparse_memchr_driver.cpp"
#undef main
#include <array>
#include <cassert>

struct NativeTrap { uint32_t value; };
extern "C" void relay_observed_trap(uint32_t code) { throw NativeTrap{code}; }
extern "C" void ct_mapper_start() {}
extern "C" uint32_t ct_mapper_record(const uint8_t *, uint32_t, const uint8_t **) {std::abort();}
extern "C" uint32_t original_or_sparse(unsigned, uint8_t *, uint32_t, uint32_t, uint32_t, uint32_t);

int main() {
    constexpr uint32_t n = 65536;
    std::array<uint8_t,n> real{}, partial{};
    uint32_t rng = 9128551, cases = 0, trapped = 0, oob_hit = 0;
    uint64_t all_fallback = 0;
    auto random = [&]() {rng ^= rng << 13; rng ^= rng >> 17; rng ^= rng << 5; return rng;};
    const uint32_t tail[] = {0,1,2,3,4,n-8,n-3,n-1,n,n+1,0xffffffffu};
    const uint32_t lengths[] = {0,1,2,3,4,5,8,13,33};
    for (uint32_t key : {0u,1u,10u,32u,46u,47u,127u,128u,254u,255u,256u,0xffff0001u,0xffffffffu}) {
        shadow = sparse_cmp::Shadow{};
        if (key < 256) licenses[key] = 1;
        for (uint32_t j = 0; j < n; ++j) {
            real[j] = random() % 11 == 0 && key < 256 ? key : random() & 255;
            partial[j] = real[j];
            if (key < 256 && real[j] != key && random() % 3) {
                shadow.insert(j, j + 1, 1);
                partial[j] = key;  // any accidental backing read changes a negative equality.
            }
        }
        auto execute = [&](bool fast, uint32_t p, uint32_t len) -> std::pair<uint32_t,uint32_t> {
            active = fast;
            try {return {0, original_or_sparse(fast, fast ? partial.data() : real.data(), n, p, key, len)};}
            catch (NativeTrap t) {return {static_cast<uint32_t>(t.value), 0};}
        };
        for (uint32_t k = 0; k < 5000; ++k) {
            uint32_t p = k < 99 ? tail[k % 11] : random() % (n + 4);
            uint32_t len = k < 99 ? lengths[k / 11] : random() % 73;
            if (k % 149 == 100) {p = n - random() % 30; len = 0xffffffffu;}
            auto lit = execute(false, p, len);
            assert(lit == execute(true, p, len));
            ++cases;
            trapped += lit.first > 0;
            if (p <= n && len > n-p && lit.first == 0 && lit.second != 0) ++oob_hit;
        }
        all_fallback += shadow.work.fallback_loads;
    }
    assert(trapped && oob_hit && all_fallback);
    std::printf("{\"cases\":%u,\"real_wasm_traps\":%u,\"found_before_oob\":%u,\"actual_fallback_loads\":%llu}\n",
                cases, trapped, oob_hit, static_cast<unsigned long long>(all_fallback));
}
