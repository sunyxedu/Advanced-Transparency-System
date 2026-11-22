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
static Word mul(Word a, Word b) {
    const Wide x=Wide(a)*b;
    const Word hi=Word(x>>64),lo=Word(x);
    // 2^64 = 2^32-1 in this field. Folding the high half gives
    // low32(hi)*(2^32-1)-high32(hi), with both terms already below P.
    return add(sub(lo>=P ? lo-P : lo,hi>>32),Word(std::uint32_t(hi))*0xffffffffULL);
}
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
static int geometric(const Word* rows, std::size_t n, Word start, Word low,
                     Word* out, std::size_t count, int force_direct, Word base) {
    if (!count) return 0;
    if (!n) { std::fill(out,out+count,0); return 0; }
    if (n>Word(1)<<32 || count>Word(1)<<32 || n+count-1>(Word(1)<<32) ||
        start>=P-1 || n>P-1-start || low>=P-1 || count>P-1-low) return -1;
    try {
        std::size_t size=1; unsigned height=0;
        while (size<n+count-1) { size*=2; ++height; }
        if (force_direct || Wide(n)*count<=Wide(4)*size*(1+height)) {
            Word step=power(base,low), begin=power(step,start), stride=power(base,start);
            for (std::size_t j=0;j<count;++j) {
                Word value=0;
                for (std::size_t i=n;i>0;--i) value=add(rows[i-1],mul(value,step));
                out[j]=mul(value,begin);
                step=mul(step,base); begin=mul(begin,stride);
            }
            return 0;
        }
        // T(i+j)/(T(i)T(j))=G^(i*j) with T(i)=G^(i*(i-1)/2).
        std::vector<Word> a(size,0), b(size,0);
        Word ginv=power(base,P-2), invtri=1, factor=1, progression=1, delta=power(base,low);
        for (std::size_t i=0;i<n;++i) {
            a[n-1-i]=mul(rows[i],mul(progression,invtri));
            invtri=mul(invtri,factor); factor=mul(factor,ginv);progression=mul(progression,delta);
        }
        Word tri=1;factor=1;
        for (std::size_t i=0;i<n+count-1;++i) {
            b[i]=tri;tri=mul(tri,factor);factor=mul(factor,base);
        }
        transform(a,false); transform(b,false);
        for (std::size_t i=0;i<size;++i) a[i]=mul(a[i],b[i]);
        transform(a,true);
        Word phase=power(delta,start), stride=power(base,start);
        invtri=1;factor=1;
        for (std::size_t j=0;j<count;++j) {
            out[j]=mul(a[n-1+j],mul(phase,invtri));
            invtri=mul(invtri,factor);factor=mul(factor,ginv);phase=mul(phase,stride);
        }
    } catch (const std::bad_alloc&) { return -1; }
    return 1;
}

extern "C" int prefix_moments(const Word* rows, std::size_t n, Word start, Word low,
                              Word* out, std::size_t count, int force_direct) {
    return geometric(rows,n,start,low,out,count,force_direct,G);
}

using Poly=std::vector<Word>;
static Poly product(const Poly& a,const Poly& b) {
    if (a.empty() || b.empty()) return {};
    const auto length=a.size()+b.size()-1;
    std::size_t n=1; unsigned h=0;
    while (n<length) { n*=2; ++h; }
    if (Wide(a.size())*b.size()<=Wide(2)*n*(1+h)) {
        Poly c(length);
        for (std::size_t i=0;i<a.size();++i)
            for (std::size_t j=0;j<b.size();++j) c[i+j]=add(c[i+j],mul(a[i],b[j]));
        return c;
    }
    Poly x(a),y(b);
    x.resize(n); y.resize(n);
    transform(x,false);transform(y,false);
    for (std::size_t i=0;i<n;++i)x[i]=mul(x[i],y[i]);
    transform(x,true);x.resize(length);return x;
}
static Poly reciproc(const Poly& a,std::size_t n) {
    Poly b{power(a[0],P-2)};
    while (b.size()<n) {
        const auto k=std::min(n,2*b.size());
        Poly low(a.begin(),a.begin()+std::min(k,a.size()));
        Poly err=product(low,b);err.resize(k);
        for (auto& x:err)x=sub(0,x);
        err[0]=add(err[0],2);
        b=product(b,err);b.resize(k);
    }
    return b;
}
static Poly remainder(const Poly& f,const Poly& g) {
    if (f.size()<g.size())return f;
    const auto count=f.size()-g.size()+1;
    if (g.size()<=24 || count<=6) {
        Poly a=f;const Word inv=power(g.back(),P-2);
        for (std::size_t q=count;q--;) {
            const Word lead=mul(a[q+g.size()-1],inv);
            for (std::size_t j=0;j+1<g.size();++j)a[j+q]=sub(a[j+q],mul(lead,g[j]));
        }
        a.resize(g.size()-1);return a;
    }
    Poly a(f.rbegin(),f.rbegin()+count);
    Poly b(g.rbegin(),g.rbegin()+std::min(count,g.size()));
    Poly quot=product(a,reciproc(b,count));quot.resize(count);
    std::reverse(quot.begin(),quot.end());
    auto v=product(quot,g);v.resize(g.size()-1);
    for (std::size_t i=0;i<v.size();++i)v[i]=sub(f[i],v[i]);
    return v;
}
static Poly inverses(const Poly& a) {
    Poly out(a.size());Word cumulative=1;
    for (std::size_t i=0;i<a.size();++i) {out[i]=cumulative;cumulative=mul(cumulative,a[i]);}
    Word inv=power(cumulative,P-2);
    for (std::size_t i=a.size();i--;) {Word val=mul(inv,out[i]);inv=mul(inv,a[i]);out[i]=val;}
    return out;
}
struct Cluster { Word first; std::size_t length,offset; };
struct Part { Poly divisor; int left,right; std::size_t run; };
struct RepairTree {
    const std::vector<Cluster>& runs;
    const Poly& powers;
    const Poly& inv_factors;
    Word base,inv_base;
    std::vector<Part> nodes;

    int build(std::size_t lo,std::size_t hi) {
        if (hi-lo==1) {
            const auto& r=runs[lo];Poly d(r.length+1);d[0]=1;
            const Word negative_base=sub(0,power(base,r.first));
            for (std::size_t j=1;j<=r.length;++j) {
                Word ratio=mul(negative_base,powers[j-1]);
                ratio=mul(mul(ratio,sub(1,powers[r.length-j+1])),inv_factors[j-1]);
                d[j]=mul(d[j-1],ratio);
            }
            nodes.push_back({std::move(d),-1,-1,lo});
        } else {
            const auto mid=lo+(hi-lo)/2;
            int a=build(lo,mid),b=build(mid,hi);
            nodes.push_back({product(nodes[a].divisor,nodes[b].divisor),a,b,0});
        }
        return int(nodes.size()-1);
    }

    void evaluate(int k,const Poly& f,Poly& result) const {
        const auto& node=nodes[k];
        if (node.left<0) {
            const auto& r=runs[node.run];
            if (r.length==1) {result[r.offset]=f.empty()?0:f[0];return;}
            if (geometric(f.data(),f.size(),0,r.first,result.data()+r.offset,r.length,0,inv_base)<0)
                throw std::bad_alloc();
        } else {
            evaluate(node.left,remainder(f,nodes[node.left].divisor),result);
            evaluate(node.right,remainder(f,nodes[node.right].divisor),result);
        }
    }
};
extern "C" int prefix_restore(const Word* ids,const Word* moments,std::size_t n,Word* out,int mode) {
    if (!n)return 0;
    if (n>Word(1)<<30)return -1;
    try {
        std::vector<Cluster> runs;
        for (std::size_t i=0;i<n;++i) {
            if (ids[i]>=P-1 || (i && ids[i]<=ids[i-1]))return -1;
            if (i && mode!=1 && ids[i]==ids[i-1]+1)++runs.back().length;
            else runs.push_back({ids[i],1,i});
        }
        std::size_t max_run=0;
        for (const auto& run:runs)max_run=std::max(max_run,run.length);
        Poly powers(max_run+1,1),factors(max_run);
        for (std::size_t i=1;i<=max_run;++i) {
            powers[i]=mul(powers[i-1],G);factors[i-1]=sub(1,powers[i]);
        }
        Poly inv=inverses(factors);
        RepairTree tree{runs,powers,inv,G,power(G,P-2),{}};
        const int root=tree.build(0,runs.size());
        const auto& d=tree.nodes[root].divisor;
        Poly num=product(d,Poly(moments,moments+n));num.resize(n);
        Poly derivative(n);
        for (std::size_t i=0;i<n;++i)derivative[i]=mul(i+1,d[i+1]);
        Poly y(n),dy(n);
        tree.evaluate(root,num,y);tree.evaluate(root,derivative,dy);
        dy=inverses(dy);
        for (const auto& r:runs) {
            Word a=sub(0,power(G,r.first));
            for (std::size_t j=r.offset;j<r.offset+r.length;++j) {
                out[j]=mul(mul(y[j],dy[j]),a);a=mul(a,G);
            }
        }
        return int(runs.size());
    } catch (const std::bad_alloc&) {return -1;}
}

extern "C" int prefix_eval_selected(const Word* input,std::size_t n,Word start,
                                    const Word* degrees,std::size_t count,Word* out) {
    if(!count)return 0;
    if(!n){std::fill(out,out+count,0);return 0;}
    if(n>Word(1)<<30 || count>Word(1)<<30 || start>=P-1 || n>P-1-start)return -1;
    for(std::size_t j=0;j<count;++j)
        if(degrees[j]>=P-1 || (j && degrees[j]<=degrees[j-1]))return -1;
    try {
        const Word width=degrees[count-1]-degrees[0]+1;
        if(width<=3*count && width+n-1<=(Word(1)<<32)){
            Poly v(width);
            if(geometric(input,n,start,degrees[0],v.data(),width,0,G)<0)return -1;
            for(std::size_t j=0;j<count;++j)out[j]=v[degrees[j]-degrees[0]];
            return 1;
        }
        if(count<=12 || n<=6){
            for(std::size_t j=0;j<count;++j){
                Word point=power(G,degrees[j]),v=0;
                for(std::size_t i=n;i--;)v=add(input[i],mul(point,v));
                out[j]=mul(v,power(point,start));
            }
            return 0;
        }
        std::vector<Cluster> runs;
        for(std::size_t j=0;j<count;++j){
            if(j && degrees[j]==degrees[j-1]+1)++runs.back().length;
            else runs.push_back({degrees[j],1,j});
        }
        std::size_t top=0;
        for(const auto& run:runs)top=std::max(top,run.length);
        const Word inverse=power(G,P-2);
        Poly powers(top+1,1),factors(top);
        for(std::size_t j=1;j<=top;++j){powers[j]=mul(powers[j-1],inverse);factors[j-1]=sub(1,powers[j]);}
        Poly inv=inverses(factors);
        RepairTree tree{runs,powers,inv,inverse,G,{}};
        int root=tree.build(0,runs.size());Poly v(count);
        tree.evaluate(root,remainder(Poly(input,input+n),tree.nodes[root].divisor),v);
        Word step=power(G,start);
        for(const auto& run:runs){
            Word phase=power(step,run.first);
            for(std::size_t j=run.offset;j<run.offset+run.length;++j){out[j]=mul(v[j],phase);phase=mul(phase,step);}
        }
        return 2;
    } catch(const std::bad_alloc&){return -1;}
}

// Gaussian-binomial coordinates of the linear functionals at a single end t=n-1.
// The same archived field words serve all retrospective prefixes.
extern "C" int prefix_qpascal(const Word* raw,std::size_t n,Word* out,int ordinary,int inverse_map){
    if(!n)return 0;
    if(n>(Word(1)<<30))return -1;
    try {
        Poly fact(n,1),invfac(n),a(n),kernel(n);
        Word q=power(G,P-2),qk=q;
        for(std::size_t i=1;i<n;++i){
            fact[i]=mul(fact[i-1],ordinary?i:sub(1,qk));qk=mul(qk,q);
        }
        invfac[n-1]=power(fact[n-1],P-2);qk=power(q,n-1);
        for(std::size_t i=n-1;i>0;--i){
            invfac[i-1]=mul(invfac[i],ordinary?i:sub(1,qk));qk=mul(qk,G);
        }
        Word tri=1,ratio=1;
        for(std::size_t i=0;i<n;++i){
            a[i]=mul(raw[i],invfac[i]);kernel[i]=invfac[i];
            if(inverse_map){
                kernel[i]=mul(kernel[i],ordinary?1:tri);
                if(i&1)kernel[i]=sub(0,kernel[i]);
            }
            tri=mul(tri,ratio);ratio=mul(ratio,q);
        }
        Poly c=product(a,kernel);
        for(std::size_t i=0;i<n;++i)out[i]=mul(c[i],fact[i]);
        return 0;
    } catch(const std::bad_alloc&){return -1;}
}

extern "C" int prefix_qweights(std::size_t n,Word* out){
    if(!n)return 0;
    if(n>(Word(1)<<32))return -1;
    try {
        const std::size_t t=n-1;const Word q=power(G,P-2);
        Word f=1,qi=1;
        for(std::size_t i=1;i<=t;++i){qi=mul(qi,q);f=mul(f,sub(1,qi));}
        Poly invfac(n);invfac[t]=power(f,P-2);
        for(std::size_t i=t;i>0;--i){invfac[i-1]=mul(invfac[i],sub(1,qi));qi=mul(qi,G);}
        for(std::size_t i=0;i<n;++i)out[i]=mul(f,mul(invfac[i],invfac[t-i]));
        return 0;
    } catch(const std::bad_alloc&){return -1;}
}

extern "C" int prefix_qunmix(std::size_t n,const Word* z,std::size_t r,Word* out){
    if(!r)return 0;
    if(r>n || r>(Word(1)<<30))return -1;
    try {
        const Word q=power(G,P-2),A=power(q,n-1);
        Poly H(r,1);
        Word vj=1;
        for(std::size_t j=1;j<r;++j){vj=mul(vj,G);H[j]=mul(H[j-1],sub(1,vj));}
        Poly invH=inverses(H),u(r),k(r),d(r);
        Word c=1,qterm=A,tri=1,v=1,signedA=1;
        for(std::size_t j=0;j<r;++j){
            u[j]=mul(z[j],mul(c,invH[j]));
            Word a=mul(tri,invH[j]);k[j]=j&1?sub(0,a):a;
            d[j]=mul(signedA,a);signedA=mul(signedA,sub(0,A));
            c=mul(c,sub(1,qterm));qterm=mul(qterm,G);
            tri=mul(tri,v);v=mul(v,G);
        }
        Poly result=product(u,k);d=inverses(d);
        for(std::size_t j=0;j<r;++j)out[j]=mul(result[j],d[j]);
        return 0;
    } catch(const std::bad_alloc&){return -1;}
}
