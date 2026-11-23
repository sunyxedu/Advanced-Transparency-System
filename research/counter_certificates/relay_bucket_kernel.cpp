#include <algorithm>
#include <array>
#include <cstdint>
#include <limits>
#include <map>
#include <memory>
#include <numeric>
#include <stdexcept>
#include <vector>

namespace relay_bucket {
using Box = std::array<int,4>;

static Box bounding(const std::vector<int>& ranks, const std::vector<int>& points) {
    Box b{points.front(),points.front(),ranks[points.front()],ranks[points.front()]};
    for (int x : points) {
        b[0]=std::min(b[0],x); b[1]=std::max(b[1],x);
        b[2]=std::min(b[2],ranks[x]); b[3]=std::max(b[3],ranks[x]);
    }
    return b;
}

// Each map key is the lower y boundary of an interval. Insertions preserve interval
// membership until a bucket of 2w points splits. The w points at birth survive until then.
static void sweep(const std::vector<int>& ranks, int begin, int stop, int direction,
                  int width, std::vector<Box>& out) {
    if ((stop-begin)*direction < width) return;
    std::map<int,std::vector<int>> buckets;
    buckets[0] = {};
    for (int x=begin;x!=stop;x+=direction) {
        auto it=std::prev(buckets.upper_bound(ranks[x]));
        auto& points=it->second;
        points.push_back(x);
        if (points.size()==static_cast<std::size_t>(width)) {
            out.push_back(bounding(ranks,points));
        } else if (points.size()==2*static_cast<std::size_t>(width)) {
            std::sort(points.begin(),points.end(),[&](int a,int b){return ranks[a]<ranks[b];});
            std::vector<int> upper(points.begin()+width,points.end());
            points.resize(width);
            out.push_back(bounding(ranks,points));
            out.push_back(bounding(ranks,upper));
            int separator=ranks[upper.front()];
            buckets.emplace_hint(std::next(it),separator,std::move(upper));
        }
    }
}

static void divide(const std::vector<int>& ranks,int lo,int hi,int width,std::vector<Box>& out) {
    if (hi-lo<=width) return;
    int mid=lo+(hi-lo)/2;
    // A rectangle crossing this median uses a prefix on the right or a suffix on the left.
    sweep(ranks,mid-1,lo-1,-1,width,out);
    sweep(ranks,mid,hi,1,width,out);
    divide(ranks,lo,mid,width,out);
    divide(ranks,mid,hi,width,out);
}

std::vector<Box> candidates(const std::vector<int>& ranks,int width) {
    const int n=static_cast<int>(ranks.size());
    if (n==0 || width<=0 || width>n) throw std::invalid_argument("invalid bucket width");
    std::vector<bool> seen(n);
    for (int y:ranks) {
        if (y<0 || y>=n || seen[y]) throw std::invalid_argument("not a permutation");
        seen[y]=true;
    }
    std::vector<Box> out;
    if (width==1) {
        out.reserve(n);
        for (int x=0;x<n;++x) out.push_back({x,x,ranks[x],ranks[x]});
    } else {
        // Covers the case where neither half of the root contains a full first bucket.
        std::vector<int> first(width);
        std::iota(first.begin(),first.end(),0);
        out.push_back(bounding(ranks,first));
        divide(ranks,0,n,width,out);
    }
    return out;
}

struct Collection {
    std::vector<Box> boxes;
    std::size_t raw;
    int n;
    explicit Collection(const int* input,int count,int width) :
        boxes(candidates(std::vector<int>(input,input+count),width)),raw(boxes.size()),n(count) {
        std::sort(boxes.begin(),boxes.end());
        boxes.erase(std::unique(boxes.begin(),boxes.end()),boxes.end());
        if (boxes.size()>static_cast<std::size_t>(std::numeric_limits<int>::max()/2))
            throw std::length_error("too many candidate rectangles");
    }
};

} // namespace relay_bucket

extern "C" void* rb_candidates(const int* ranks,int n,int width,std::uint64_t* raw,std::uint64_t* unique) {
    if (!ranks || n<=0 || width<=0 || width>n || !raw || !unique) return nullptr;
    try {
        auto p=std::make_unique<relay_bucket::Collection>(ranks,n,width);
        *raw=p->raw;*unique=p->boxes.size();
        return p.release();
    } catch (...) {return nullptr;}
}

extern "C" void rb_destroy(void* p) {delete static_cast<relay_bucket::Collection*>(p);}

extern "C" int rb_copy(const void* handle,int* out,std::uint64_t capacity) {
    auto* p=static_cast<const relay_bucket::Collection*>(handle);
    if (!p || !out || capacity<p->boxes.size()) return -1;
    for (const auto& b:p->boxes) out=std::copy(b.begin(),b.end(),out);
    return static_cast<int>(p->boxes.size());
}
