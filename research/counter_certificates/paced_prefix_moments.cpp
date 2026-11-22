// Fixed-size, resumable geometric multipoint evaluations in the Goldilocks field.
#include <algorithm>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <limits>
#include <new>
#include <stdexcept>
#include <vector>
#include <unistd.h>

namespace {
using Word = std::uint64_t;
constexpr Word P = 0xffffffff00000001ULL;
constexpr Word G = 7;

Word add(Word a, Word b) { return a >= P - b ? a - (P - b) : a + b; }
Word sub(Word a, Word b) { return a >= b ? a - b : P - (b - a); }
Word mul(Word a, Word b) { return Word(__uint128_t(a) * b % P); }
Word power(Word a, Word n) {
    Word v = 1;
    while (n) {
        if (n & 1) v = mul(v, a);
        a = mul(a, a);
        n >>= 1;
    }
    return v;
}

bool save_word(int fd, Word index, Word value) {
    if (index > Word(std::numeric_limits<off_t>::max()) / 8) return false;
    std::uint8_t bytes[8];
    for (unsigned i = 0; i < 8; ++i) bytes[i] = std::uint8_t(value >> (8 * i));
    std::size_t count = 0;
    while (count != sizeof(bytes)) {
        auto wrote = pwrite(fd, bytes + count, sizeof(bytes) - count, off_t(8 * index + count));
        if (wrote < 0 && errno == EINTR) continue;
        if (wrote <= 0) return false;
        count += std::size_t(wrote);
    }
    return true;
}

class Band {
public:
    const Word width, low, degree;
    Word length = 1, height = 0;
    Word slots, quota, setup_butterflies = 0;
    Word rows = 0, completed = 0, total_slots = 0, last_slots = 0, last_writes = 0;
    int fd;
    bool eager;
    std::vector<Word> incoming, block, weights, rev, twiddle, kernel;
    std::vector<Word> a, b, phase, advance, prefix;
    enum Phase { idle, prepare, forward, multiply, inverse, output } stage = idle;
    Word i = 0, span = 2;

    Band(Word w, Word first, Word d, int target, bool immediately)
        : width(w), low(first), degree(d), fd(target), eager(immediately) {
        if (!w || (w & (w-1)) || !d || w > (Word(1)<<32) || d > 2*w ||
                d - 1 > (Word(1)<<32) - w || first >= P-1 || d > P-1-first)
            throw std::invalid_argument("inadmissible geometric transform");
        while (length < w + d - 1) { length *= 2; ++height; }
        slots = 2 * length + height * length + degree;
        quota = (slots + width - 1) / width;
        incoming.resize(w); block.resize(w); weights.resize(w);
        rev.resize(length); twiddle.resize(length); kernel.resize(length);
        a.resize(length); b.resize(length);
        prefix.resize(d); phase.resize(d); advance.resize(d);
        if (length > 1) {
            for (Word j = 1; j < length; ++j)
                rev[j] = (rev[j >> 1] >> 1) | ((j & 1) << (height - 1));
        }
        Word root = power(G, (P - 1) / length);
        twiddle[0] = 1;
        for (Word j = 1; j < length; ++j) twiddle[j] = mul(twiddle[j-1], root);
        Word factor = 1, tri = 1;
        for (Word j = 0; j < w + d - 1; ++j) {
            kernel[rev[j]] = tri;
            tri = mul(tri, factor); factor = mul(factor, G);
        }
        for (Word t = 2; t <= length; t *= 2)
            for (Word j = 0; j < length / 2; ++j) {
                butterfly(kernel, t, j, false);
                ++setup_butterflies;
            }
        // NTT normalization is constant across all jobs.
        Word scale = power(length, P-2);
        for (Word& v : kernel) v = mul(v, scale);
        Word ginv = power(G, P-2), inverse_tri = 1, p = 1;
        factor = 1;
        for (Word j = 0, base = power(G, first); j < w; ++j) {
            weights[j] = mul(p, inverse_tri);
            inverse_tri = mul(inverse_tri, factor); factor = mul(factor, ginv);
            p = mul(p, base);
        }
        inverse_tri = 1; factor = 1;
        Word stride = power(G, w), start = power(stride, first);
        for (Word j = 0; j < d; ++j) {
            phase[j] = inverse_tri; advance[j] = start;
            inverse_tri = mul(inverse_tri, factor); factor = mul(factor, ginv);
            start = mul(start, stride);
        }
    }

    void butterfly(std::vector<Word>& v, Word t, Word z, bool inv) const {
        const Word half = t / 2, j = z & (half - 1);
        const Word pos = (z / half) * t + j, angle = (length / t) * j;
        Word left = v[pos];
        Word right = mul(v[pos + half], twiddle[inv ? (-angle & (length - 1)) : angle]);
        v[pos] = add(left, right); v[pos + half] = sub(left, right);
    }

    void begin() {
        if (stage != idle) throw std::logic_error("missed band deadline");
        incoming.swap(block);
        stage = prepare; i = 0; span = 2;
    }

    void tick() {
        switch (stage) {
        case prepare:
            if (i < width) a[rev[width - 1 - i]] = mul(block[i], weights[i]);
            else a[rev[i]] = 0;
            if (++i == length) { i = 0; stage = length == 1 ? multiply : forward; }
            break;
        case forward:
        case inverse: {
            bool inv = stage == inverse;
            butterfly(inv ? b : a, span, i, inv);
            if (++i == length / 2) {
                i = 0;
                if (span == length) { stage = inv ? output : multiply; span = 2; }
                else span *= 2;
            }
            break;
        }
        case multiply:
            b[rev[i]] = mul(a[i], kernel[i]);
            if (++i == length) { i = 0; stage = length == 1 ? output : inverse; }
            break;
        case output:
            prefix[i] = add(prefix[i], mul(b[width-1+i], phase[i]));
            phase[i] = mul(phase[i], advance[i]);
            if (!save_word(fd, completed * degree + i, prefix[i]))
                throw std::runtime_error("write historical moment");
            ++last_writes;
            if (++i == degree) { i = 0; ++completed; stage = idle; }
            break;
        case idle:
            throw std::logic_error("unissued job");
        }
        ++last_slots; ++total_slots;
    }

    void append(Word value) {
        last_slots = 0; last_writes = 0;
        incoming[rows & (width - 1)] = value;
        if (!eager)
            while (last_slots < quota && stage != idle) tick();
        ++rows;
        if (!(rows & (width - 1))) {
            begin();
            if (eager) while (stage != idle) tick();
        }
    }
};
}

extern "C" void* paced_moment_new(std::uint64_t w, std::uint64_t low, std::uint64_t d, int fd, int eager) {
    try {return new Band(w, low, d, fd, eager != 0);} catch (...) {return nullptr;}
}
extern "C" void paced_moment_free(void* handle) {delete static_cast<Band*>(handle);}
extern "C" int paced_moment_add(void* handle, std::uint64_t row, std::uint64_t value) {
    auto b = static_cast<Band*>(handle);
    if (!b || value >= P || row != b->rows || row >= P-2) return -1;
    try {b->append(value); return 0;} catch (...) {return -1;}
}
extern "C" void paced_moment_metrics(void* handle, std::uint64_t* out) {
    auto b = static_cast<Band*>(handle);
    out[0] = b->length; out[1] = b->slots; out[2] = b->quota;
    out[3] = b->completed; out[4] = b->last_slots; out[5] = b->last_writes;
    out[6] = b->total_slots; out[7] = b->setup_butterflies;
    out[8] = 3*b->width + 5*b->length + 3*b->degree;
}
