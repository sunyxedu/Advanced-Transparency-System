// C++20/OpenSSL comparison with every root checked against an external oracle.
// Build: c++ -O3 -std=c++20 -Wno-deprecated-declarations bench_realtime_forward_mmb.cpp -lcrypto -o bench
#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>
#include <openssl/sha.h>

using Word = std::uint64_t;
using Hash = std::array<unsigned char,32>;
using Clock = std::chrono::steady_clock;

Word lowbit(Word x) { return x & -x; }

Hash join(const Hash& left, const Hash& right) {
    unsigned char input[64];
    std::memcpy(input,left.data(),32);
    std::memcpy(input+32,right.data(),32);
    SHA256_CTX ctx;
    Hash result;
    SHA256_Init(&ctx);
    SHA256_Update(&ctx,input,sizeof input);
    SHA256_Final(result.data(),&ctx);
    return result;
}

class Slots {
    struct Slot { Word tag = ~Word(0); Hash digest{}; };
    std::array<Slot,4*65> slots{};
    static size_t index(Word start, Word width) {
        const unsigned level = std::countr_zero(width);
        return 4*level+((start>>level)&3);
    }
public:
    const Hash& get(Word start, Word width) const {
        const auto& slot = slots[index(start,width)];
        if (slot.tag != start) throw std::runtime_error("expired native word");
        return slot.digest;
    }
    void put(Word start, Word width, const Hash& value) {
        slots[index(start,width)] = {start,value};
    }
};

class Ordinary {
    std::array<Hash,66> peaks{}, folds{};
    unsigned count = 0;
    Word n = 0;
public:
    Hash append(const Hash& atom) {
        ++n;
        const Word target = n+1;
        unsigned first = count;
        peaks[count++] = atom;
        if (!std::has_single_bit(target)) {
            const unsigned tail = std::countr_zero(target);
            first = count-2-tail;
            peaks[first] = join(peaks[first],peaks[first+1]);
            if (tail) std::memmove(peaks.data()+first+1,peaks.data()+first+2,tail*sizeof(Hash));
            --count;
        }
        for (unsigned i=first;i<count;++i) folds[i+1] = join(folds[i],peaks[i]);
        return folds[count];
    }
};

class Prepared {
    Word n=0, bags=0, mountains=0;
    Slots native, prefix;
    Hash head{}, empty{};
    const Hash& prior(Word end, Word width) const {
        if (end==width) return empty;
        if (!std::has_single_bit(end)) return prefix.get(end,width);
        return prefix.get(end-width/2,width/2);
    }
public:
    Hash append(const Hash& atom) {
        native.put(n,1,atom);
        const Word low = lowbit(++n);
        Word add = 2*low-1;
        if (low!=1 && std::has_single_bit(n+low)) add ^= low;
        bags |= add;
        mountains |= low-1;
        for (unsigned count=0; count<3; ++count) {
            const Word ready = mountains|bags;
            if (!ready) break;
            const Word least = lowbit(ready);
            const Word target = (n & ~(least-1)) + least;
            const Word width = std::bit_floor(ready & (2*lowbit(target)-1));
            if (mountains & width) {
                const Word start = target-3*width;
                native.put(start,2*width,join(native.get(start,width),native.get(start+width,width)));
                mountains ^= width;
            } else {
                Hash word;
                if (std::has_single_bit(target))
                    word = join(head,native.get(target-2,1));
                else if (width==lowbit(target))
                    word = join(prior(target-width,2*width),native.get(target-3*width,2*width));
                else
                    word = join(prefix.get(target,2*width),native.get(target-2*width,width));
                prefix.put(target,width,word);
                bags ^= width;
            }
        }
        head = prefix.get(n+1,1);
        return head;
    }
};

std::vector<Hash> read_file(const char* name) {
    std::ifstream in(name,std::ios::binary|std::ios::ate);
    const auto bytes = in.tellg();
    if (!in || bytes<=0 || bytes%32) throw std::runtime_error("invalid digest file");
    std::vector<Hash> result(bytes/32);
    in.seekg(0);
    in.read(reinterpret_cast<char*>(result.data()),bytes);
    if (!in) throw std::runtime_error("short digest file");
    return result;
}

template<class Engine>
void trial(const char* label, unsigned round, const std::vector<Hash>& leaves,
           const std::vector<Hash>& oracle) {
    Engine engine;
    std::vector<Word> all, heavy;
    all.reserve(leaves.size());
    Word total=0;
    for (size_t i=0; i<leaves.size(); ++i) {
        const auto start = Clock::now();
        const Hash actual = engine.append(leaves[i]);
        const Word ns = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-start).count();
        if (actual!=oracle[i]) throw std::runtime_error("root differs from upstream geometry");
        total += ns;
        all.push_back(ns);
        // Same old-root high-work calendar for both algorithms, selected without using timings.
        const Word target=i+2;
        if (!std::has_single_bit(target) && std::countr_zero(target)>=8) heavy.push_back(ns);
    }
    std::sort(all.begin(),all.end());
    std::sort(heavy.begin(),heavy.end());
    auto quantile = [](const std::vector<Word>& v, unsigned p, unsigned q) {
        return v.empty() ? Word(0) : v[(p*v.size()-1)/q];
    };
    std::cout<<label<<' '<<round<<' '<<all.size()<<' '<<total<<' '<<quantile(all,99,100)
             <<' '<<quantile(all,999,1000)<<' '<<quantile(all,1,1)<<' '<<heavy.size()
             <<' '<<quantile(heavy,1,2)<<' '<<quantile(heavy,99,100)<<'\n';
}

int main(int argc,char** argv) {
    if (argc!=4) return 2;
    const auto leaves=read_file(argv[1]), oracle=read_file(argv[2]);
    if (leaves.size()!=oracle.size()) return 3;
    const unsigned rounds=std::stoul(argv[3]);
    for(unsigned r=0; r<rounds; ++r) {
        if (r%2) trial<Prepared>("prepared",r,leaves,oracle);
        trial<Ordinary>("ordinary",r,leaves,oracle);
        if (!(r%2)) trial<Prepared>("prepared",r,leaves,oracle);
    }
}
