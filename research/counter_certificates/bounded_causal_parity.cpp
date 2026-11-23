// Append y[t] = sum_{i<=t} x[i] P_t(G^i) with P_t(z) = prod_{h=1}^{cap-1}(z-G^{t+h}).
// The newest r rows have a common factor and an invertible residual polynomial basis
// of degree < r. All recovered coordinates are original Goldilocks field elements.
#include "prefix_moment_kernel.cpp"
#include <stdexcept>

namespace causal {

static bool extent(std::size_t cap, Word n) {
    return cap && cap <= (Word(1)<<30) && n <= P-1-(cap-1);
}

static Word kernel_zero(std::size_t cap) {
    Word result=1, root=G;
    for (std::size_t j=1;j<cap;++j) { result=mul(result,sub(1,root));root=mul(root,G); }
    return result;
}

// Coefficients of D(z)=product_{j=0}^{cap-1}(1-G^j z), up to the requested degree.
static Poly denominator(std::size_t cap, std::size_t degree) {
    Poly den(degree);
    Word q=G;
    for (Word& x:den) { x=sub(1,q);q=mul(q,G); }
    den=inverses(den);
    Poly d(degree+1,1);
    Word top=power(G,cap),lo=1,back=power(G,P-2);
    for (std::size_t j=0;j<degree;++j) {
        d[j+1]=sub(0,mul(d[j],mul(lo,mul(sub(1,top),den[j]))));
        top=mul(top,back);lo=mul(lo,G);
    }
    return d;
}

struct LagBand { std::size_t lag; Poly coefficient; };

class Publisher {
public:
    std::size_t cap,block=1;
    Word count=0,scale=1,step,initial;
    bool blocked;
    Poly d,history,pending;
    std::vector<LagBand> bands;

    Publisher(std::size_t b,bool use_blocks) : cap(b),step(power(G,b-1)),initial(kernel_zero(b)),blocked(use_blocks),d(denominator(b,b)) {
        while(block<cap)block*=2;
        history.resize(block);
        for(std::size_t j=1;j<=cap;++j)d[j]=sub(0,d[j]);
        if(blocked) {
            pending.resize(2*block);
            for(std::size_t lag=1;lag<=cap;lag*=2) {
                const auto end=std::min(2*lag,cap+1);
                bands.push_back({lag,Poly(d.begin()+lag,d.begin()+end)});
            }
        }
    }

    Word append(Word value) {
        // The convolution kernel K_d = prod_{h=1}^{cap-1}(1-G^{d+h}) has rational
        // generating function K_0 / D(z). Each output is the scaled input plus
        // the preceding cap outputs weighted by the negated coefficients of D.
        Word y=mul(initial,mul(value,scale));scale=mul(scale,step);
        if(!blocked) {
            for(std::size_t j=1;j<=std::min<Word>(cap,count);++j)
                y=add(y,mul(d[j],history[(count-j)%block]));
        } else {
            auto& ready=pending[count%pending.size()];y=add(y,ready);ready=0;
        }
        history[count%block]=y;++count;
        if(blocked) {
            // At lag L, the last L finalized outputs contribute at delays [L,2L).
            // Write their linear convolution into the still-unpublished suffix.
            for(const auto& b:bands) {
                const auto lag=b.lag;
                if(count%lag)break;
                Poly h(lag);
                for(std::size_t i=0;i<lag;++i)h[i]=history[(count-lag+i)%block];
                auto v=product(h,b.coefficient);
                for(std::size_t i=0;i<v.size();++i) {
                    auto& x=pending[(count+i)%pending.size()];x=add(x,v[i]);
                }
            }
        }
        return y;
    }
};

class Kernel {
    Word offset=0, qd=1, shift, current;
public:
    explicit Kernel(std::size_t cap) : shift(power(G,cap-1)),current(kernel_zero(cap)) {}
    Poly next(std::size_t w) {
        Poly out(w),num,den;num.reserve(w);den.reserve(w);
        const std::size_t first=offset==0;
        if(first)out[0]=current;
        for(std::size_t i=first;i<w;++i) {
            qd=mul(qd,G);num.push_back(sub(1,mul(qd,shift)));den.push_back(sub(1,qd));
        }
        den=inverses(den);
        for(std::size_t i=first;i<w;++i) {
            const auto j=i-first;current=mul(current,mul(num[j],den[j]));out[i]=current;
        }
        offset+=w;return out;
    }
};

// Reverse chronological chunks keep only the r-1 kernel values preceding this
// chunk. Any erased coordinate is omitted even if its local slot holds garbage.
static void known_and_weights(const Word* values,std::size_t n,const Word* ids,
                              std::size_t r,std::size_t cap,Poly& known,Poly& anchor,Poly& weight) {
    Kernel k(cap),h(cap-r+1);
    Poly previous(r-1,0);
    const Word payload_step=power(G,cap-1),weight_step=power(G,cap-r);
    const Word preverse=power(payload_step,P-2),wreverse=power(weight_step,P-2);
    Word payload=power(payload_step,n-1),position_weight=power(weight_step,n-1);
    std::size_t hole=r;
    for(std::size_t start=0;start<n;start+=r) {
        const auto w=std::min(r,n-start);
        auto kk=k.next(w), hh=h.next(w);
        Poly window(previous);window.insert(window.end(),kk.begin(),kk.end());
        Poly x(w);
        for(std::size_t j=0;j<w;++j) {
            const auto i=n-1-start-j;
            if(hole && ids[hole-1]==i) {--hole;weight[hole]=mul(position_weight,hh[j]);}
            else x[w-1-j]=mul(values[i],payload);
            if(start==0)anchor[j]=hh[j];
            payload=mul(payload,preverse);position_weight=mul(position_weight,wreverse);
        }
        const auto conv=product(x,window);
        for(std::size_t j=0;j<r;++j)known[j]=add(known[j],conv[w+r-2-j]);
        previous.assign(window.end()-(r-1),window.end());
    }
    if(hole)throw std::invalid_argument("unconsumed native missing coordinate");
}

static int recover(const Word* values,std::size_t n,std::size_t cap,const Word* ids,std::size_t r,
                   const Word* newest,Word* result) {
    if(!extent(cap,n)||r>cap||r>n)return -1;
    if(!r)return 0;
    for(std::size_t j=0;j<r;++j)if(ids[j]>=n||(j&&ids[j-1]>=ids[j])||newest[j]>=P)return -1;
    for(std::size_t i=0;i<n;++i)if(values[i]>=P)return -1;
    Poly known(r),anchors(r),weights(r);
    known_and_weights(values,n,ids,r,cap,known,anchors,weights);
    // Divide by the common future-root factor H and use the newest r points as
    // interpolation anchors. Their triangular evaluation matrix is Toeplitz
    // after diagonal scaling, so multiplication by D/K_0 inverts it.
    Poly rhs(r);for(std::size_t j=0;j<r;++j)rhs[r-1-j]=sub(newest[j],known[j]);
    const auto d=denominator(cap,r-1);
    const auto scaled=product(rhs,d);
    const Word inz=power(kernel_zero(cap),P-2);
    const Word q=power(G,r-1);
    Word phase=power(power(q,P-2),n-1);
    Poly amplitude(r),moments(r);
    for(std::size_t j=0;j<r;++j) {
        amplitude[j]=mul(scaled[r-1-j],mul(inz,mul(anchors[j],phase)));
        phase=mul(phase,q);
    }
    // Geometric evaluation changes these anchor amplitudes into the monomial
    // moments of x_i H(G^i). The final division restores the original values.
    if(geometric(amplitude.data(),r,0,0,moments.data(),r,0,power(G,P-2))<0)return -1;
    Word u=1,step=power(G,n-1);
    for(auto& x:moments){x=mul(x,u);u=mul(u,step);}
    const int runs=prefix_restore(ids,moments.data(),r,result,0);
    if(runs<0)return -1;
    weights=inverses(weights);
    for(std::size_t j=0;j<r;++j)result[j]=mul(result[j],weights[j]);
    return runs;
}
}

extern "C" void* causal_new(std::size_t cap,int blocked) {
    if(!causal::extent(cap,0))return nullptr;
    try{return new causal::Publisher(cap,blocked!=0);}catch(const std::exception&){return nullptr;}
}
extern "C" void causal_destroy(void* state){delete static_cast<causal::Publisher*>(state);}
extern "C" int causal_append(void* state,const Word* in,std::size_t n,Word* out){
    if(!state)return -1;
    auto& p=*static_cast<causal::Publisher*>(state);
    if(n>P-1-p.count || !causal::extent(p.cap,p.count+n))return -1;
    for(std::size_t i=0;i<n;++i)if(in[i]>=P)return -1;
    try{for(std::size_t i=0;i<n;++i)out[i]=p.append(in[i]);return 0;}catch(const std::exception&){return -2;}
}
extern "C" int causal_recover(const Word* values,std::size_t n,std::size_t cap,const Word* ids,
                              std::size_t r,const Word* repair,Word* out){
    try{return causal::recover(values,n,cap,ids,r,repair,out);}catch(const std::exception&){return -1;}
}
