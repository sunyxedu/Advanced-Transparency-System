// Included inside relay_bucket. Freeze counts, while retaining the actual extremes of each bucket.
struct FrozenBucket {
    std::vector<int> points;
    int frozen=0;
    Box extent{};
    void add(int x,int y) {
        if(points.empty()) extent={x,x,y,y};
        else {
            extent[0]=std::min(extent[0],x);extent[1]=std::max(extent[1],x);
            extent[2]=std::min(extent[2],y);extent[3]=std::max(extent[3],y);
        }
        points.push_back(x);
    }
};

static Box hull(const Box& a,const Box& b) {
    return {std::min(a[0],b[0]),std::max(a[1],b[1]),
            std::min(a[2],b[2]),std::max(a[3],b[3])};
}

using Buckets=std::map<int,FrozenBucket>;

static void refresh_windows(Buckets& buckets,Buckets::iterator changed,int w,
                            int increased,std::vector<Box>& out) {
    // Every rechecked interval contains changed. Save prefix hulls of its right neighbors.
    std::vector<std::pair<int,Box>> right;
    Box span=changed->second.extent;
    int count=0;
    for(auto it=changed;it!=buckets.end() && count<w;++it) {
        count+=it->second.frozen;span=hull(span,it->second.extent);
        right.emplace_back(count,span);
    }
    size_t end=right.size()-1;
    int left_count=0;
    Box left_span=changed->second.extent;
    for(auto left=changed;;) {
        while(end>0 && left_count+right[end-1].first>=w) --end;
        int total=left_count+right[end].first;
        // A simple weight refresh preserves all earlier certificates. Splits have new boundaries.
        if(total>=w && (increased==0 || total-increased<w))
            out.push_back(hull(left_span,right[end].second));
        if(left==buckets.begin()) break;
        --left;left_count+=left->second.frozen;
        if(left_count>=w) break;
        left_span=hull(left_span,left->second.extent);
    }
}

static void frozen_sweep(const std::vector<int>& ranks,int start,int stop,int sign,
                         int w,int t,int period,std::vector<Box>& out) {
    if((stop-start)*sign<w) return;
    Buckets buckets;
    buckets.emplace(0,FrozenBucket{});
    for(int x=start;x!=stop;x+=sign) {
        auto slot=std::prev(buckets.upper_bound(ranks[x]));
        auto& bucket=slot->second;
        bucket.add(x,ranks[x]);
        const int size=bucket.points.size();
        if(size==2*t) {
            auto points=std::move(bucket.points);
            std::sort(points.begin(),points.end(),[&](int a,int b){return ranks[a]<ranks[b];});
            bucket=FrozenBucket{};
            auto upper=buckets.emplace_hint(std::next(slot),ranks[points[t]],FrozenBucket{});
            for(int j=0;j<t;++j) bucket.add(points[j],ranks[points[j]]);
            for(int j=t;j<size;++j) upper->second.add(points[j],ranks[points[j]]);
            bucket.frozen=upper->second.frozen=t;
            refresh_windows(buckets,slot,w,0,out);
            refresh_windows(buckets,upper,w,0,out);
        } else if(size>=t && (bucket.frozen==0 || size-bucket.frozen>=period)) {
            int change=size-bucket.frozen;
            bucket.frozen=size;
            refresh_windows(buckets,slot,w,change,out);
        }
    }
}

static void frozen_divide(const std::vector<int>& ranks,int lo,int hi,int w,int t,int q,
                          std::vector<Box>& out) {
    if(hi-lo<=w) return;
    int m=lo+(hi-lo)/2;
    frozen_sweep(ranks,m-1,lo-1,-1,w,t,q,out);
    frozen_sweep(ranks,m,hi,1,w,t,q,out);
    frozen_divide(ranks,lo,m,w,t,q,out);frozen_divide(ranks,m,hi,w,t,q,out);
}

static std::vector<Box> near_half(const std::vector<int>& ranks,int width,int precision) {
    if(precision<2 || precision>1000000) throw std::invalid_argument("invalid range precision");
    // Width-one atoms have exact longest chains.
    if(width==1) return candidates(ranks,1);
    const int n=ranks.size();
    std::vector<bool> seen(n);
    for(int y:ranks) {
        if(y<0 || y>=n || seen[y]) throw std::invalid_argument("not a permutation");
        seen[y]=true;
    }
    const int t=1+(width-1)/(4*precision);
    const int period=1+(t-1)/precision;
    std::vector<int> initial(width);std::iota(initial.begin(),initial.end(),0);
    std::vector<Box> out{bounding(ranks,initial)};
    frozen_divide(ranks,0,n,width,t,period,out);
    return out;
}
