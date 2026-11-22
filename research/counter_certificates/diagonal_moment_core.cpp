// Online Goldilocks chirp convolution. Memory reservations are demand-paged;
// every block-sized initialization/transformation in the writer is sliced.
#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
#include <limits>
#include <stdexcept>
#include <vector>
#include <sys/mman.h>

namespace {
using W = std::uint64_t;
using Wide = __uint128_t;
constexpr W P = 0xffffffff00000001ULL, G = 7, MAX_NTT = W(1) << 32;
W add(W a, W b) {return a >= P-b ? a-(P-b) : a+b;}
W sub(W a, W b) {return a >= b ? a-b : P-(b-a);}
W mul(W a, W b) {return W(Wide(a)*b % P);}
W power(W a, W n) {
    W v=1;
    while (n) {if (n&1) v=mul(v,a); a=mul(a,a); n>>=1;}
    return v;
}
W invert_exp(W x) {return x ? P-1-x : 0;}
W power_tri(W n, bool inverse) {
    W e=W((Wide(n)*(n-1)/2) % (P-1));
    return power(G,inverse ? invert_exp(e) : e);
}
unsigned ilog(W n) {return 63u-unsigned(__builtin_clzll(n));}
enum Mode {chirp=0,qpascal=1,pascal=2};

#include "diagonal_moment_rns.hpp"

// Invert the next 64 nonzero factors while consuming the current 64. Each
// appended word receives exactly three lookahead slots. No boundary copying.
class Factors {
    static constexpr unsigned k=64;
    const Mode mode_;
    const W q_=power(G,P-2);
    W denominator_[2][k]{}, reciprocal_[2][k]{}, products_[k]{};
    W position_=0, qpower_=1, prod_=1, inv_=1;
    unsigned current_=0, at_=0, slot_=0;
    W next_denominator() {
        ++position_;
        // A speculative lookahead block may straddle the field period. Its
        // unused padding must not make earlier valid inverses vanish.
        if (position_>=P-1) return 1;
        if (mode_==pascal) return position_;
        qpower_=mul(qpower_,q_);
        return sub(1,qpower_);
    }
    void tick(unsigned dest) {
        if (slot_<k) {
            unsigned i=slot_;
            W d=next_denominator();
            denominator_[dest][i]=d;
            prod_=mul(prod_,d);
            products_[i]=prod_;
        } else if (slot_<2*k) {
            inv_=mul(inv_,inv_);
            if (((P-2)>>(2*k-1-slot_))&1) inv_=mul(inv_,prod_);
        } else {
            unsigned i=3*k-1-slot_;
            reciprocal_[dest][i]=mul(inv_,i?products_[i-1]:1);
            inv_=mul(inv_,denominator_[dest][i]);
        }
        if (++slot_==3*k) {slot_=0;prod_=inv_=1;}
    }
public:
    explicit Factors(Mode mode):mode_(mode) {
        for (unsigned j=0;j<3*k;++j) tick(0);
    }
    void advance(W& fact,W& ifact) {
        fact=mul(fact,denominator_[current_][at_]);
        ifact=mul(ifact,reciprocal_[current_][at_]);
        for (unsigned i=0;i<3;++i) tick(current_^1);
        if (++at_==k) {at_=0;current_^=1;}
    }
};

template<class T> class Mapped {
    T *ptr_;
    W size_;
public:
    explicit Mapped(W n) : ptr_(nullptr), size_(n) {
        if(n>std::numeric_limits<std::size_t>::max()/sizeof(T)) throw std::bad_alloc();
        void* p=mmap(nullptr,sizeof(T)*n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (p==MAP_FAILED) throw std::bad_alloc();
        ptr_=static_cast<T*>(p);
    }
    ~Mapped() {if (ptr_) munmap(ptr_,sizeof(T)*size_);}
    Mapped(const Mapped&)=delete;
    T& operator[](W i) {return ptr_[i];}
    const T& operator[](W i) const {return ptr_[i];}
};

using Array=Mapped<W>;

class Source {
    // Segment h covers input indices [2^h-1,2^(h+1)-1). Never moves old rows.
    std::array<std::unique_ptr<Array>,64> data_;
public:
    void append(W i,W x) {
        unsigned h=ilog(i+1); W size=W(1)<<h, off=i+1-size;
        if (!off) data_[h]=std::make_unique<Array>(size);
        (*data_[h])[off]=x;
    }
    W at(W i) const {unsigned h=ilog(i+1); return (*data_[h])[i+1-(W(1)<<h)];}
};

template<class Ring,class Data,class Table>
void butterfly(Data& v, const Table& tw, W l, W width, W i, bool inv) {
    W half=width/2, j=i&(half-1), at=(i/half)*width+j, angle=(l/width)*j;
    auto x=v[at], y=Ring::times(v[at+half],tw[inv ? (-angle&(l-1)):angle]);
    v[at]=Ring::plus(x,y); v[at+half]=Ring::minus(x,y);
}

class ScheduledBand {
public:
    W total=0, jobs=0, reserved=0;
    virtual ~ScheduledBand()=default;
    virtual W advance(W,const Source&,W&,W&)=0;
};

template<class Ring> class Band final : public ScheduledBand {
    using V=typename Ring::Value;
    enum Phase {plan, invert_factor, fill_factor, kernel_fft, load, forward, product, backward, scatter, idle};
    Phase phase_=plan;
    W i_=0, span_=2, start_=0, inverse_tri_, inverse_ratio_;
    V tw_next_=Ring::lift(1);
    const V root_,scale_;
    const W ginv_;
    const Mode mode_;
    W factorial_=1, qpower_=1, ifactor_=1;
    Array rev_,pending_;
    Mapped<V> tw_,kernel_,a_,v_;

    void fft_step(Mapped<V>& data,bool inv,Phase next) {
        butterfly<Ring>(data,tw_,l,span_,i_,inv);
        if (++i_==l/2) {
            i_=0;
            if (span_==l) {phase_=next; span_=2;}
            else span_*=2;
        }
    }
    void tick(const Source& raw) {
        switch (phase_) {
        case plan:
            if (!i_) rev_[i_]=0;
            else rev_[i_]=(rev_[i_>>1]>>1)|((i_&1)<<(height-1));
            tw_[i_]=tw_next_; tw_next_=Ring::times(tw_next_,root_);
            if (mode_==chirp && i_<2*b) {
                kernel_[rev_[i_]]=Ring::times(Ring::lift(inverse_tri_),scale_);
                inverse_tri_=mul(inverse_tri_,inverse_ratio_);
                inverse_ratio_=mul(inverse_ratio_,ginv_);
            } else if (mode_==chirp) kernel_[rev_[i_]]=Ring::lift(0);
            else if (i_ && i_<l-1) {
                if (mode_==qpascal) qpower_=mul(qpower_,ginv_);
                factorial_=mul(factorial_,mode_==qpascal ? sub(1,qpower_) : i_);
            }
            if (++i_==l) {i_=0; phase_=mode_==chirp ? kernel_fft : invert_factor;}
            break;
        case invert_factor:
            ifactor_=mul(ifactor_,ifactor_);
            if (((P-2)>>(63-i_))&1) ifactor_=mul(ifactor_,factorial_);
            if (++i_==64) {i_=0;phase_=fill_factor;}
            break;
        case fill_factor: {
            W lag=l-1-i_;
            kernel_[rev_[lag-2*b]]=Ring::times(Ring::lift(ifactor_),scale_);
            ifactor_=mul(ifactor_,mode_==qpascal ? sub(1,qpower_) : lag-1);
            if (mode_==qpascal) qpower_=mul(qpower_,G);
            if (++i_==2*b) {i_=0;phase_=kernel_fft;}
            break;
        }
        case kernel_fft: fft_step(kernel_,false,load);break;
        case load:
            a_[rev_[i_]]=Ring::lift(i_<b ? raw.at(start_+i_) : 0);
            if (++i_==l) {i_=0;phase_=forward;}
            break;
        case forward: fft_step(a_,false,product);break;
        case product:
            v_[rev_[i_]]=Ring::times(a_[i_],kernel_[i_]);
            if (++i_==l) {i_=0;phase_=backward;}
            break;
        case backward: fft_step(v_,true,scatter);break;
        case scatter: {
            W target=(start_+2*b+i_)&(l-1);
            pending_[target]=add(pending_[target],Ring::lower(v_[i_]));
            if (++i_==3*b-1) {i_=0;phase_=idle;}
            break;
        }
        case idle: throw std::logic_error("idle convolution tick");
        }
    }
public:
    // Initialization expressions use the constructor parameter, independent
    // of member declaration order.
    const W b,l,height,setup,job,first_quota,quota;
    explicit Band(W size,Mode mode) :
        inverse_tri_(mode==chirp ? power_tri(2*size,true) : 1),
        inverse_ratio_(mode==chirp ? power(G,invert_exp(2*size)) : 1),
        root_(Ring::omega(4*size)),scale_(Ring::normalize(4*size)),ginv_(power(G,P-2)),mode_(mode),
        rev_(4*size),pending_(4*size),tw_(4*size),kernel_(4*size),a_(4*size),v_(4*size),
        b(size),l(4*size),height(ilog(l)),setup(l+l/2*height+(mode==chirp ? 0 : 64+2*b)),job(2*l+l*height+3*b-1),
        first_quota((setup+job+b-1)/b),quota((job+b-1)/b) {reserved=l*(2+4*(sizeof(V)/sizeof(W)));}
    W advance(W n,const Source& raw,W& used,W& cap) {
        if (n==b) return 0; // First complete input block is already addressable.
        W limit=jobs ? quota : first_quota;
        cap+=limit;
        W run=0;
        while (run<limit&&phase_!=idle) {tick(raw);++run;}
        total+=run;used+=run;
        W result=pending_[n&(l-1)];
        pending_[n&(l-1)]=0;
        if (!(n&(b-1))) {
            if (phase_!=idle || n!=start_+2*b) throw std::logic_error("missed lag deadline");
            ++jobs;start_+=b;phase_=load;i_=0;span_=2;
        }
        return result;
    }
};

class Online {
    Source source_;
    std::array<std::unique_ptr<ScheduledBand>,64> bands_;
    const W small_limit_;
    W tri_=1, ratio_=1,fact_=1,ifact_=1;
    const Mode mode_;
    std::unique_ptr<Factors> factors_;
public:
    W n=0,count=0,slots=0,limit=0,total=0,maximum=0;
    bool failed=false;
    explicit Online(Mode mode,W limit=MAX_NTT):small_limit_(limit),mode_(mode) {
        if (mode!=chirp) factors_=std::make_unique<Factors>(mode);
    }
    W append(W x) {
        W row=n++;
        W weighted,output_scale;
        if (mode_==chirp) {
            tri_=mul(tri_,ratio_); ratio_=mul(ratio_,G);
            weighted=mul(x,tri_);output_scale=tri_;
        } else {
            weighted=mul(x,ifact_);output_scale=fact_;
            factors_->advance(fact_,ifact_);
        }
        source_.append(row,weighted);
        if (!(n&(n-1))) {
            if (n>std::numeric_limits<std::size_t>::max()/1024) throw std::bad_alloc();
            if (4*n<=small_limit_) bands_[count]=std::make_unique<Band<GoldNTT>>(n,mode_);
            else bands_[count]=std::make_unique<Band<TripleNTT>>(n,mode_);
            ++count;
        }
        slots=limit=0;
        W sum=weighted; // lag one, k[1]=1.
        for (W h=0;h<count;++h) sum=add(sum,bands_[h]->advance(n,source_,slots,limit));
        total+=slots; maximum=std::max(maximum,slots);
        return mul(output_scale,sum);
    }
    void metrics(W* out) const {
        W accounted=0,jobs=0,reserved=0;
        for (W i=0;i<count;++i) {accounted+=bands_[i]->total;jobs+=bands_[i]->jobs;reserved+=bands_[i]->reserved;}
        W source=n ? (W(2)<<ilog(n))-1 : 0;
        out[0]=n;out[1]=count;out[2]=slots;out[3]=limit;out[4]=total;out[5]=maximum;
        out[6]=reserved+source;out[7]=jobs;out[8]=accounted;
        out[9]=mode_==chirp ? 0 : 3*n;
        out[10]=mode_==chirp ? 0 : 5*64;
    }
};

template<class Ring> void plain_fft(std::vector<typename Ring::Value>& a,bool inv) {
    W n=a.size();
    for (W i=1,j=0;i<n;++i) {
        W bit=n>>1;while (j&bit){j^=bit;bit>>=1;}j^=bit;
        if (i<j) std::swap(a[i],a[j]);
    }
    for (W width=2;width<=n;width*=2) {
        auto step=Ring::omega(width,inv);
        for (W start=0;start<n;start+=width) {
            auto tw=Ring::lift(1);
            for (W j=0;j<width/2;++j) {
                auto x=a[start+j],y=Ring::times(a[start+j+width/2],tw);
                a[start+j]=Ring::plus(x,y);a[start+j+width/2]=Ring::minus(x,y);tw=Ring::times(tw,step);
            }
        }
    }
    if (inv) {auto s=Ring::normalize(n);for (auto& x:a)x=Ring::times(x,s);}
}
template<class Ring> void all_chirp(const W* raw,W n,W* out,W l) {
    std::vector<typename Ring::Value> a(l),b(l);
    W tri=1,ratio=1,neg=1,nratio=1,ginv=power(G,P-2);
    for (W i=0;i<=n;++i) {
        if (i) b[i]=Ring::lift(neg);
        neg=mul(neg,nratio);nratio=mul(nratio,ginv);
        if (i<n) {tri=mul(tri,ratio);ratio=mul(ratio,G);a[i]=Ring::lift(mul(raw[i],tri));}
    }
    plain_fft<Ring>(a,false);plain_fft<Ring>(b,false);
    for (W i=0;i<l;++i) a[i]=Ring::times(a[i],b[i]);
    plain_fft<Ring>(a,true);tri=ratio=1;
    for (W i=0;i<n;++i) {tri=mul(tri,ratio);ratio=mul(ratio,G);out[i]=mul(Ring::lower(a[i+1]),tri);}
}

template<class Ring> void all_pascal(const W* raw,W n,W* out,Mode mode,W l) {
    std::vector<typename Ring::Value> a(l),b(l);
    W q=power(G,P-2), qpower=1;
    out[0]=1;
    for (W i=1;i<n;++i) {
        if (mode==qpascal) qpower=mul(qpower,q);
        out[i]=mul(out[i-1], mode==qpascal ? sub(1,qpower) : i);
    }
    W inv=power(out[n-1],P-2);
    for (W i=n;i--;) {
        b[i]=Ring::lift(inv);a[i]=Ring::lift(mul(raw[i],inv));
        if (i) {
            inv=mul(inv,mode==qpascal ? sub(1,qpower) : i);
            if (mode==qpascal) qpower=mul(qpower,G);
        }
    }
    plain_fft<Ring>(a,false);plain_fft<Ring>(b,false);
    for (W i=0;i<l;++i) a[i]=Ring::times(a[i],b[i]);
    plain_fft<Ring>(a,true);
    for (W i=0;i<n;++i) out[i]=mul(out[i],Ring::lower(a[i]));
}

void all_diagonals(const W* raw,W n,W* out,Mode mode=chirp,W small_limit=MAX_NTT) {
    if (!n) return;
    if (n>std::numeric_limits<std::size_t>::max()/16) throw std::bad_alloc();
    W needed=mode==chirp ? 2*n : 2*n-1;
    W l=1;while(l<needed)l*=2;
    if(l<=small_limit) {
        if(mode==chirp) all_chirp<GoldNTT>(raw,n,out,l);
        else all_pascal<GoldNTT>(raw,n,out,mode,l);
    } else {
        if (l>std::numeric_limits<std::size_t>::max()/(2*sizeof(TripleNTT::Value))) throw std::bad_alloc();
        if(mode==chirp) all_chirp<TripleNTT>(raw,n,out,l);
        else all_pascal<TripleNTT>(raw,n,out,mode,l);
    }
}
}

extern "C" void* diagonal_new(int mode) {
    if (mode<chirp||mode>pascal) return nullptr;
    try {return new Online(Mode(mode));} catch (...) {return nullptr;}
}
extern "C" void* diagonal_test_new(int mode,W max_small) {
    if (mode<chirp||mode>pascal||max_small>MAX_NTT) return nullptr;
    try {return new Online(Mode(mode),max_small);} catch (...) {return nullptr;}
}
extern "C" void diagonal_free(void* v) {delete static_cast<Online*>(v);}
extern "C" int diagonal_append(void* v,W old,W input,W* out) {
    auto* a=static_cast<Online*>(v);
    if (!a || a->failed || old!=a->n || input>=P || old>=P-1) return -1;
    // A new band first activates when n reaches the next power of two.
    try {*out=a->append(input);return 0;} catch (...) {a->failed=true;return -1;}
}
extern "C" void diagonal_metrics(void* v,W* results) {static_cast<Online*>(v)->metrics(results);}
extern "C" int diagonal_offline(const W* raw,W n,W* out,int mode) {
    if (n>=P-1||mode<chirp||mode>pascal) return -1;
    try {all_diagonals(raw,n,out,Mode(mode));return 0;} catch (...) {return -1;}
}
extern "C" int diagonal_test_offline(const W* raw,W n,W* out,int mode,W max_small) {
    if (n>=P-1||mode<chirp||mode>pascal||max_small>MAX_NTT) return -1;
    try {all_diagonals(raw,n,out,Mode(mode),max_small);return 0;} catch (...) {return -1;}
}
extern "C" int diagonal_naive(const W* raw,W n,W* out,int mode) {
    if (n>=P-1 || mode<chirp||mode>pascal) return -1;
    try {
        if (mode==chirp) {
            W root=1;
            for (W t=0;t<n;++t) {
                root=mul(root,G);W v=0;
                for (W i=t+1;i--;) v=add(raw[i],mul(v,root));
                out[t]=v;
            }
        } else {
            std::vector<W> row(n+1),qp(n+1,1);
            row[0]=1;
            if (mode==qpascal) {
                W q=power(G,P-2);
                for (W i=1;i<=n;++i) qp[i]=mul(qp[i-1],q);
            }
            for (W t=0;t<n;++t) {
                W sum=0;
                for (W i=0;i<=t;++i) sum=add(sum,mul(raw[i],row[i]));
                out[t]=sum;
                for (W i=t+1;i>0;--i) row[i]=add(row[i-1],mode==qpascal ? mul(row[i],qp[i]) : row[i]);
            }
        }
        return 0;
    } catch (...) {return -1;}
}
extern "C" int diagonal_read(W n,W r,const W* ds,const W* reversed_rows,W* out) {
    if (n>=P-1 || r>n || r>std::numeric_limits<std::size_t>::max()/16) return -1;
    if (!r) return 0;
    try {
        out[0]=ds[0];
        if (r==1) return 0;
        std::vector<W> y(r-1),delta(r-1);
        W ratio=power(G,invert_exp(n)),factor=1;
        for (W j=0;j<r-1;++j) {y[j]=mul(reversed_rows[j],factor);factor=mul(factor,ratio);}
        all_diagonals(y.data(),r-1,delta.data());
        W phase=power(G,W((Wide(n)*(n-1))%(P-1)));
        W step=power(G,invert_exp(n-1));
        for (W j=1;j<r;++j) {phase=mul(phase,step);out[j]=add(ds[j],mul(phase,delta[j-1]));}
        return 0;
    } catch (...) {return -1;}
}
