// Exact undefined-byte intervals for a single independently installed linear memory.
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <iterator>
#include <map>
#include <utility>
#include <vector>

extern "C" void ct_mapping_abort(uint32_t);
namespace {
using Span=std::pair<uint32_t,uint32_t>;
using Map=std::map<uint32_t,uint32_t>;
Map holes;
constexpr uint64_t memory_limit=64u<<20;

uint32_t end_at(uint64_t a,uint64_t n) {
    if(a>memory_limit || n>memory_limit-a) ct_mapping_abort(91);
    return static_cast<uint32_t>(a+n);
}
Map::iterator first(uint32_t a) {
    auto i=holes.upper_bound(a);
    if(i!=holes.begin() && std::prev(i)->second>a) --i;
    return i;
}
void clear(uint32_t a,uint32_t z) {
    if(a==z || holes.empty()) return;
    auto i=first(a);
    while(i!=holes.end() && i->first<z) {
        auto [l,r]=*i;
        i=holes.erase(i);
        if(l<a) holes.emplace_hint(i,l,a);
        if(r>z) {holes.emplace_hint(i,z,r);break;}
    }
}
void mark(uint32_t a,uint32_t z) {
    if(a==z)return;
    auto i=holes.lower_bound(a);
    if(i!=holes.begin() && std::prev(i)->second>=a) --i;
    while(i!=holes.end() && i->first<=z) {
        a=std::min(a,i->first);z=std::max(z,i->second);i=holes.erase(i);
    }
    holes.emplace_hint(i,a,z);
}
}

extern "C" void ct_sparse_read(uint64_t a,uint64_t n) {
    auto z=end_at(a,n);
    if(!n || holes.empty() || z<=holes.begin()->first || a>=holes.rbegin()->second) return;
    auto it=first(a);
    if(it!=holes.end() && it->first<z) ct_mapping_abort(92);
}
extern "C" void ct_sparse_clear(uint64_t a,uint64_t n) {
    auto z=end_at(a,n);
    if(holes.empty() || z<=holes.begin()->first || a>=holes.rbegin()->second)return;
    clear(a,z);
}
extern "C" void ct_sparse_mark(uint64_t a,uint64_t n) {mark(a,end_at(a,n));}

extern "C" void ct_sparse_move(unsigned char *mem,uint32_t dest,uint32_t src,uint32_t n) {
    auto end=end_at(src,n);end_at(dest,n);
    if(!n || dest==src)return;
    std::vector<Span> hidden;
    for(auto i=first(src); i!=holes.end() && i->first<end; ++i)
        hidden.emplace_back(std::max(i->first,src)-src,std::min(i->second,end)-src);
    auto copy=[&](uint32_t a,uint32_t b) {
        if(a<b) std::memmove(mem+dest+a,mem+src+a,b-a);
    };
    if(dest>src && dest<end) {
        uint32_t stop=n;
        for(auto i=hidden.rbegin();i!=hidden.rend();++i) {copy(i->second,stop);stop=i->first;}
        copy(0,stop);
    } else {
        uint32_t start=0;
        for(auto [a,b]:hidden) {copy(start,a);start=b;}
        copy(start,n);
    }
    clear(dest,dest+n);
    for(auto [a,b]:hidden)mark(dest+a,dest+b);
}
