#include <algorithm>
#include <array>
#include <cstdint>
#include <numeric>
#include <queue>
#include <set>
#include <vector>

namespace {
using Box = std::array<int,4>; // min x, max x, min y, max y (inclusive)
using Best = std::pair<int,int>; // depth and original box index

struct Planner {
    const std::vector<int>& rank;
    int w, step;
    std::vector<Box> boxes;

    void cell(const std::vector<int>& points, int lo_y, int hi_y) {
        if (static_cast<int>(points.size()) < w) return;
        for (bool back : {false, true}) {
            std::priority_queue<int> lowest;
            std::priority_queue<int,std::vector<int>,std::greater<int>> highest;
            int old_low = rank.size(), old_high = -1;
            int used = 0;
            for (int t=0; t<static_cast<int>(points.size()); ++t) {
                int i = back ? points[points.size()-1-t] : points[t];
                int y = rank[i];
                if (used<w) {lowest.push(y); highest.push(y);}
                else {
                    if (y<lowest.top()) {lowest.pop(); lowest.push(y);}
                    if (y>highest.top()) {highest.pop(); highest.push(y);}
                }
                ++used;
                if (used<w || ((used-w)%step && used!=static_cast<int>(points.size()))) continue;
                int a = back ? i : points.front(), b = back ? points.back() : i;
                // An unchanged y threshold only expands x and is dominated by the earlier candidate.
                if (lowest.top()<old_low) {
                    old_low=lowest.top();
                    boxes.push_back({a,b,lo_y,old_low});
                }
                if (highest.top()>old_high) {
                    old_high=highest.top();
                    boxes.push_back({a,b,old_high,hi_y});
                }
            }
        }
    }

    void split_y(const std::vector<int>& by_x, const std::vector<int>& by_y, int first, int last) {
        if (last-first<w) return;
        cell(by_x,rank[by_y[first]],rank[by_y[last-1]]);
        if (last-first==1) return;
        int mid=first+(last-first)/2;
        int pivot=rank[by_y[mid]];
        std::vector<int> a,b;
        a.reserve(mid-first); b.reserve(last-mid);
        for (int i:by_x) (rank[i]<pivot ? a : b).push_back(i);
        split_y(a,by_y,first,mid);
        split_y(b,by_y,mid,last);
    }

    void split_x(int lo, int hi) {
        if (hi-lo<w) return;
        std::vector<int> x(hi-lo);
        std::iota(x.begin(),x.end(),lo);
        auto y=x;
        std::sort(y.begin(),y.end(),[&](int a,int b){return rank[a]<rank[b];});
        split_y(x,y,0,hi-lo);
        if (hi-lo>1) {
            int mid=lo+(hi-lo)/2;
            split_x(lo,mid); split_x(mid,hi);
        }
    }

    std::vector<Box> chain(bool reversed, const std::vector<int>& ends) const {
        int n=rank.size();
        std::vector<Best> bit(n+1,{0,-1});
        std::vector<int> depth(boxes.size()), parent(boxes.size());
        Best winner={0,-1};
        size_t done=0;
        for (size_t j=0; j<boxes.size(); ++j) {
            const auto& b=boxes[j];
            while (done<ends.size() && boxes[ends[done]][1]<b[0]) {
                int k=ends[done++];
                int top=reversed ? n-1-boxes[k][2] : boxes[k][3];
                for (int t=top+1;t<=n;t+=t&-t) bit[t]=std::max(bit[t],{depth[k],k});
            }
            int bottom=reversed ? n-1-b[3] : b[2];
            Best old={0,-1};
            for (int t=bottom;t;t-=t&-t) old=std::max(old,bit[t]);
            depth[j]=old.first+1;parent[j]=old.second;
            winner=std::max(winner,{depth[j],static_cast<int>(j)});
        }
        std::vector<Box> path;
        for (int k=winner.second;k>=0;k=parent[k]) path.push_back(boxes[k]);
        std::reverse(path.begin(),path.end());
        return path;
    }
};
}

// Output is a chain of actual rectangle coordinates, permitting independent certificate checks.
extern "C" int relay_boxes(const int* data,int n,int width,int step,int* output,int* direction,
                           uint64_t* raw_count,uint64_t* distinct_count) {
    if(n<=0 || width<1 || width>n || step<1) return -1;
    try {
        std::vector<int> ranks(data,data+n);
        std::vector<bool> seen(n);
        for (int x:ranks) {if (x<0 || x>=n || seen[x]) return -1;seen[x]=true;}
        Planner p{ranks,width,step,{}};
        if(width==1) {
            for (int i=0;i<n;++i) p.boxes.push_back({i,i,ranks[i],ranks[i]});
        } else p.split_x(0,n);
        *raw_count=p.boxes.size();
        std::sort(p.boxes.begin(),p.boxes.end());
        p.boxes.erase(std::unique(p.boxes.begin(),p.boxes.end()),p.boxes.end());
        *distinct_count=p.boxes.size();
        if(p.boxes.size()>=INT32_MAX) return -1;
        std::vector<int> ends(p.boxes.size());
        std::iota(ends.begin(),ends.end(),0);
        std::sort(ends.begin(),ends.end(),[&](int a,int b){return p.boxes[a][1]<p.boxes[b][1];});
        auto up=p.chain(false,ends), down=p.chain(true,ends);
        *direction=down.size()>up.size();
        const auto& path=*direction ? down : up;
        for (size_t i=0;i<path.size();++i)
            for(int j=0;j<4;++j) output[4*i+j]=path[i][j];
        return path.size();
    } catch (...) {return -1;}
}
