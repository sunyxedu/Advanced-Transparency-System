// Geometric evaluation of a row interval at consecutive Goldilocks-field frequencies.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <new>
#include <vector>
using Word = std::uint64_t;
using Wide = __uint128_t;
constexpr Word P = 0xffffffff00000001ULL;
constexpr Word G = 7;

static Word add(Word a, Word b) { return a >= P-b ? a-(P-b) : a+b; }
static Word sub(Word a, Word b) { return a >= b ? a-b : P-(b-a); }
static Word mul(Word a, Word b) { return Word(Wide(a)*b % P); }
static Word power(Word a, Word e) {
    Word r=1;
    while (e) { if (e&1) r=mul(r,a); a=mul(a,a); e>>=1; }
    return r;
}
static void transform(std::vector<Word>& v, bool inverse) {
    const auto n=v.size();
    for (std::size_t i=1,j=0;i<n;++i) {
        std::size_t bit=n>>1;
        while (j&bit) { j^=bit; bit>>=1; }
        j^=bit;
        if (i<j) std::swap(v[i],v[j]);
    }
    for (std::size_t width=2;width<=n;width*=2) {
        Word e=(P-1)/width;
        const Word root=power(G,inverse ? P-1-e : e);
        for (std::size_t start=0;start<n;start+=width) {
            Word tw=1;
            for (std::size_t j=0;j<width/2;++j) {
                Word a=v[start+j], b=mul(tw,v[start+j+width/2]);
                v[start+j]=add(a,b);
                v[start+j+width/2]=sub(a,b);
                tw=mul(tw,root);
            }
        }
    }
    if (inverse) {
        Word scale=power(n,P-2);
        for (auto& x:v) x=mul(x,scale);
    }
}
extern "C" int prefix_moments(const Word* rows, std::size_t n, Word start, Word low,
                              Word* out, std::size_t count, int force_direct) {
    if (!count) return 0;
    if (!n) { std::fill(out,out+count,0); return 0; }
    if (n>Word(1)<<32 || count>Word(1)<<32 || n+count-1>(Word(1)<<32) ||
        start>=P-1 || n>P-1-start || low>=P-1 || count>P-1-low) return -1;
    try {
        std::size_t size=1; unsigned height=0;
        while (size<n+count-1) { size*=2; ++height; }
        if (force_direct || Wide(n)*count<=Wide(4)*size*(1+height)) {
            Word step=power(G,low), begin=power(step,start), stride=power(G,start);
            for (std::size_t j=0;j<count;++j) {
                Word value=0;
                for (std::size_t i=n;i>0;--i) value=add(rows[i-1],mul(value,step));
                out[j]=mul(value,begin);
                step=mul(step,G); begin=mul(begin,stride);
            }
            return 0;
        }
        // T(i+j)/(T(i)T(j))=G^(i*j) with T(i)=G^(i*(i-1)/2).
        std::vector<Word> a(size,0), b(size,0);
        Word ginv=power(G,P-2), invtri=1, factor=1, progression=1, delta=power(G,low);
        for (std::size_t i=0;i<n;++i) {
            a[n-1-i]=mul(rows[i],mul(progression,invtri));
            invtri=mul(invtri,factor); factor=mul(factor,ginv);progression=mul(progression,delta);
        }
        Word tri=1;factor=1;
        for (std::size_t i=0;i<n+count-1;++i) {
            b[i]=tri;tri=mul(tri,factor);factor=mul(factor,G);
        }
        transform(a,false); transform(b,false);
        for (std::size_t i=0;i<size;++i) a[i]=mul(a[i],b[i]);
        transform(a,true);
        Word phase=power(delta,start), stride=power(G,start);
        invtri=1;factor=1;
        for (std::size_t j=0;j<count;++j) {
            out[j]=mul(a[n-1+j],mul(phase,invtri));
            invtri=mul(invtri,factor);factor=mul(factor,ginv);phase=mul(phase,stride);
        }
    } catch (const std::bad_alloc&) { return -1; }
    return 1;
}
