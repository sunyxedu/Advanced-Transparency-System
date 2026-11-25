// Exact finite-field audit and floating evaluation for historical batches of arbitrary size.
#include "native_cache_gain_types.hpp"
using Id=std::uint32_t;
static constexpr U prime=(U(1)<<61)-1;
static U mul(U a,U b){auto x=static_cast<__uint128_t>(a)*b;U r=U(x&prime)+U(x>>61);return r>=prime?r-prime:r;}
static U add(U a,U b){U x=a+b;return x>=prime?x-prime:x;}
static U sub(U a,U b){return a>=b?a-b:prime-(b-a);}
struct Field {
    using V=U;std::vector<U> fact,inv;
    explicit Field(unsigned n):fact(n+1,1),inv(n+1,1){
        for(unsigned i=1;i<=n;++i)fact[i]=mul(fact[i-1],i);
        U a=fact[n],v=1;
        for(U k=prime-2;k;k>>=1){if(k&1)v=mul(v,a);a=mul(a,a);}
        inv[n]=v;for(unsigned i=n;i>0;--i)inv[i-1]=mul(inv[i],i);
    }
    U prob(unsigned n,unsigned s,unsigned k)const{
        if(k>n)k=n;
        if(n-s<k)return 0;
        return mul(mul(fact[n-s],fact[n-k]),mul(inv[n],inv[n-s-k]));
    }
    static U plus(U a,U b){return add(a,b);}
    static U minus(U a,U b){return sub(a,b);}
    static U scale(U a,U w){return mul(a,w);}
};
struct Floating {
    using V=Real;Vec fact;
    explicit Floating(unsigned n):fact(n+1){for(unsigned i=1;i<=n;++i)fact[i]=fact[i-1]+std::log(Real(i));}
    Real prob(unsigned n,unsigned s,unsigned k)const{
        k=std::min(n,k);if(n-s<k)return 0;
        if(k==1)return Real(n-s)/n;
        if(k<6){Real p=1;for(unsigned i=0;i<k;++i)p*=Real(n-s-i)/(n-i);return p;}
        return std::exp((fact[n-s]-fact[n-s-k])-(fact[n]-fact[n-k]));
    }
    static Real plus(Real a,Real b){return a+b;}
    static Real minus(Real a,Real b){return a-b;}
    static Real scale(Real a,U w){return a*w;}
};
static unsigned draws(unsigned k,unsigned date){return k?k:1u<<(date%10);}
struct Cost{U nodes=0,eval=0,events=0;};
template<class Math> static std::vector<typename Math::V> direct(const Dataset& d,const Math& math,unsigned k,Cost& cost){
    using V=typename Math::V;std::vector<V> demand(d.items.size());
    auto work=d.work();std::vector<std::pair<Id,V>> visits;
    for(unsigned e=0;e<d.roots.size();++e){auto root=d.roots[e];visits.emplace_back(root,0);
        while(!visits.empty()){
            auto [v,anc]=visits.back();visits.pop_back();++cost.nodes;++cost.eval;
            auto n=d.items[v];auto q=math.prob(d.pop[root],d.pop[v],draws(k,e));
            demand[v]=math.plus(demand[v],math.minus(q,anc));if(n.kept)anc=q;
            if(n.l){visits.emplace_back(n.l,anc);visits.emplace_back(n.r,anc);}
        }
    }
    for(unsigned i=1;i<d.items.size();++i)demand[i]=math.scale(demand[i],d.items[i].kept?0:U(work[i]));
    return demand;
}
struct Op{Id pop,date,output;bool begin;};
template<class Key> static void stable_by(std::vector<Op>& a,std::vector<Op>& temp,unsigned maximum,Key key){
    std::vector<U> offsets(size_t(maximum)+2);
    for(auto o:a)++offsets[key(o)+1];
    for(size_t i=1;i<offsets.size();++i)offsets[i]+=offsets[i-1];
    for(auto o:a)temp[offsets[key(o)]++]=o;
    a.swap(temp);
}
template<class Math> static std::vector<typename Math::V> sweep(const Dataset& d,const Math& math,unsigned k,Cost& cost){
    using V=typename Math::V;const unsigned n=d.items.size(),E=d.roots.size();
    test(n<UINT32_MAX/3,"too many native output positions");
    std::vector<Id> first(n,E),last(n),count(n),sizes(E);
    for(unsigned e=0;e<E;++e){
        Id v=d.roots[e];first[v]=std::min(e,first[v]);last[v]=e;++count[v];sizes[e]=d.pop[v];
    }
    std::vector<Op> ops;ops.reserve(3*size_t(n));
    unsigned maximum=0;
    for(unsigned v=n-1;v;--v){
        ++cost.nodes;maximum=std::max(maximum,d.pop[v]);
        test(count[v]&&last[v]+1-first[v]==count[v],"noncontiguous issued visibility");
        auto x=d.items[v];if(!x.l)continue;
        unsigned j=0;
        for(auto y:{v,x.l,x.r}){
            Id id=3*v+j++;ops.push_back({d.pop[y],first[v],id,true});ops.push_back({d.pop[y],last[v]+1,id,false});
            if(y!=v){first[y]=std::min(first[y],first[v]);last[y]=std::max(last[y],last[v]);count[y]+=count[v];}
        }
    }
    {std::vector<Op> temp(ops.size());stable_by(ops,temp,E,[](Op o){return o.date;});stable_by(ops,temp,maximum,[](Op o){return o.pop;});}
    std::vector<V> queries(size_t(3)*n);
    Id last_size=0,date=0;int active=0;V total=0;
    for(auto o:ops){
        ++cost.events;
        if(o.pop!=last_size){test(!active,"invalid incidence sweep");date=o.date;total=0;last_size=o.pop;}
        if(date!=o.date){
            if(active){for(;date<o.date;++date){total=math.plus(total,math.prob(sizes[date],o.pop,draws(k,date)));++cost.eval;}}
            else{total=0;date=o.date;}
        }
        if(o.begin){++active;queries[o.output]=math.minus(queries[o.output],total);}
        else{--active;queries[o.output]=math.plus(queries[o.output],total);}
    }
    test(!active,"partial native interval");
    std::vector<V> base(n);auto work=d.work();
    for(unsigned v=n-1;v;--v){
        auto x=d.items[v];if(!x.l)continue;
        auto g=math.minus(x.kept?V(0):base[v],queries[3*v]);
        base[x.l]=math.plus(base[x.l],math.plus(g,queries[3*v+1]));
        base[x.r]=math.plus(base[x.r],math.plus(g,queries[3*v+2]));
    }
    for(unsigned v=1;v<n;++v)base[v]=math.scale(base[v],d.items[v].kept?0:U(work[v]));
    return base;
}

// In the original RFC tree a completed aligned block lives in every later prefix.
// Every other internal node is a right fringe with a single actual terminal size.
template<class Math> static std::vector<typename Math::V> chronological(const Dataset& d,const Math& math,unsigned k,Cost& cost){
    using V=typename Math::V;unsigned n=d.items.size(),E=d.roots.size();
    std::vector<Id> first(n,E),last(n),visits(n),sizes(E);
    std::vector<V> need(n),suffix(E+1);auto work=d.work();
    for(unsigned e=0;e<E;++e){
        Id u=d.roots[e];first[u]=std::min(first[u],e);last[u]=e;++visits[u];sizes[e]=d.pop[u];
    }
    std::vector<std::vector<Id>> complete(1+std::bit_width(*std::max_element(d.pop.begin(),d.pop.end())));
    for(unsigned u=n-1;u>0;--u){
        ++cost.nodes;test(visits[u]>0&&last[u]+1-first[u]==visits[u],"noncontiguous chronological node");
        auto x=d.items[u];if(!x.l)continue;
        for(auto v:{x.l,x.r}){
            first[v]=std::min(first[v],first[u]);last[v]=std::max(last[v],last[u]);visits[v]+=visits[u];
        }
        auto s=d.pop[u];
        if(std::has_single_bit(s)&&d.pop[x.l]==s/2&&d.pop[x.r]==s/2&&last[u]+1==E){
            complete[std::countr_zero(s)].push_back(u);
        }else{
            test(visits[u]==1,"non-perfect immutable subtree at multiple distinct raw sizes");
            auto e=first[u],D=sizes[e],b=draws(k,e);auto q=math.prob(D,s,b);
            need[x.l]=math.plus(need[x.l],math.minus(math.prob(D,d.pop[x.l],b),q));
            need[x.r]=math.plus(need[x.r],math.minus(math.prob(D,d.pop[x.r],b),q));cost.eval+=3;
        }
    }
    for(unsigned j=1;j<complete.size();++j){
        auto& list=complete[j];if(list.empty())continue;
        unsigned width=1u<<j;
        for(unsigned e=E;e-->0 && sizes[e]>=width;){
            auto b=draws(k,e);auto x=math.minus(math.prob(sizes[e],width/2,b),math.prob(sizes[e],width,b));
            suffix[e]=math.plus(suffix[e+1],x);cost.eval+=2;
        }
        for(Id u:list){
            auto x=d.items[u];auto contribution=suffix[first[u]];
            need[x.l]=math.plus(need[x.l],contribution);need[x.r]=math.plus(need[x.r],contribution);
        }
    }
    for(unsigned u=n-1;u>0;--u){
        auto x=d.items[u];if(!x.kept&&x.l){
            need[x.l]=math.plus(need[x.l],need[u]);need[x.r]=math.plus(need[x.r],need[u]);
        }
    }
    for(unsigned u=1;u<n;++u)need[u]=math.scale(need[u],d.items[u].kept?0:U(work[u]));
    return need;
}
int main(int argc,char** argv)try{
    test(argc==5||argc==6,"expected original graph, width (0=vary), trials, arithmetic and optional RFC mode");Dataset d(argv[1]);
    unsigned k=std::stoul(argv[2]),rounds=std::stoul(argv[3]);std::string mode=argv[4];
    unsigned maximum=*std::max_element(d.pop.begin(),d.pop.end());
    bool rfc=argc==6&&std::string(argv[5])=="rfc";
    auto setup=clock_ns();
    auto run=[&](auto math){
        U prep=clock_ns()-setup;
        using M=decltype(math);using V=typename M::V;
        for(unsigned i=0;i<rounds+1;++i){
            std::vector<V> a,b,c;Cost ca,cb,cc;U ta=0,tb=0,tc=0;unsigned arms=rfc?3:2;
            for(unsigned j=0;j<arms;++j){
                auto which=(i+j)%arms;U t=clock_ns();
                if(which==0){a=direct(d,math,k,ca);ta=clock_ns()-t;}
                else if(which==1){b=sweep(d,math,k,cb);tb=clock_ns()-t;}
                else{c=chronological(d,math,k,cc);tc=clock_ns()-t;}
            }
            Real max_error=0,scale=0;
            for(unsigned u=1;u<a.size();++u){
                if constexpr(std::is_same_v<V,U>)test(a[u]==b[u]&&(!rfc||a[u]==c[u]),"exact native marginal disagrees");
                else{max_error=std::max(max_error,std::abs(a[u]-b[u]));if(rfc)max_error=std::max(max_error,std::abs(a[u]-c[u]));scale=std::max(scale,std::abs(a[u]));}
            }
            test(max_error<=1e-9L*std::max(Real(1),scale),"floating native marginal disagrees");
            if(i)std::cout<<ta<<" "<<tb<<" "<<ca.eval<<" "<<cb.eval<<" "<<cb.nodes<<" "<<cb.events<<" "<<double(max_error)<<" "<<tc<<" "<<cc.eval<<" "<<prep<<"\n";
        }
    };
    if(mode=="field")run(Field(maximum));else if(mode=="float")run(Floating(maximum));else throw std::runtime_error("unknown arithmetic");
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
