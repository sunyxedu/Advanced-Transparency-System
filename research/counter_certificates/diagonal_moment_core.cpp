// Online Goldilocks chirp convolution. Memory reservations are demand-paged;
// every block-sized initialization/transformation in the writer is sliced.
#include <algorithm>
#include <array>
#include <cstdint>
#include <memory>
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

class Array {
    W *ptr_;
    W size_;
public:
    explicit Array(W n) : ptr_(nullptr), size_(n) {
        void* p=mmap(nullptr,8*n,PROT_READ|PROT_WRITE,MAP_PRIVATE|MAP_ANONYMOUS,-1,0);
        if (p==MAP_FAILED) throw std::bad_alloc();
        ptr_=static_cast<W*>(p);
    }
    ~Array() {if (ptr_) munmap(ptr_,8*size_);}
    Array(const Array&)=delete;
    W& operator[](W i) {return ptr_[i];}
    const W& operator[](W i) const {return ptr_[i];}
};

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

template<class Data,class Table>
void butterfly(Data& v, const Table& tw, W l, W width, W i, bool inv) {
    W half=width/2, j=i&(half-1), at=(i/half)*width+j, angle=(l/width)*j;
    W x=v[at], y=mul(v[at+half],tw[inv ? (-angle&(l-1)):angle]);
    v[at]=add(x,y); v[at+half]=sub(x,y);
}

class Band {
    enum Phase {plan, kernel_fft, load, forward, product, backward, scatter, idle};
    Phase phase_=plan;
    W i_=0, span_=2, start_=0, tw_next_=1, inverse_tri_, inverse_ratio_;
    const W root_, ginv_;
    Array rev_, tw_, kernel_, a_, v_, pending_;

    void fft_step(Array& data,bool inv,Phase next) {
        butterfly(data,tw_,l,span_,i_,inv);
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
            tw_[i_]=tw_next_; tw_next_=mul(tw_next_,root_);
            if (i_<2*b) {
                kernel_[rev_[i_]]=inverse_tri_;
                inverse_tri_=mul(inverse_tri_,inverse_ratio_);
                inverse_ratio_=mul(inverse_ratio_,ginv_);
            } else kernel_[rev_[i_]]=0;
            if (++i_==l) {i_=0; phase_=kernel_fft;}
            break;
        case kernel_fft: fft_step(kernel_,false,load);break;
        case load:
            a_[rev_[i_]]=i_<b ? raw.at(start_+i_) : 0;
            if (++i_==l) {i_=0;phase_=forward;}
            break;
        case forward: fft_step(a_,false,product);break;
        case product:
            v_[rev_[i_]]=mul(a_[i_],kernel_[i_]);
            if (++i_==l) {i_=0;phase_=backward;}
            break;
        case backward: fft_step(v_,true,scatter);break;
        case scatter: {
            W target=(start_+2*b+i_)&(l-1);
            pending_[target]=add(pending_[target],v_[i_]);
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
    W total=0, jobs=0;
    explicit Band(W size) :
        inverse_tri_(mul(power_tri(2*size,true),power(4*size,P-2))),
        inverse_ratio_(power(G,invert_exp(2*size))),root_(power(G,(P-1)/(4*size))),ginv_(power(G,P-2)),
        rev_(4*size),tw_(4*size),kernel_(4*size),a_(4*size),v_(4*size),pending_(4*size),
        b(size),l(4*size),height(ilog(l)),setup(l+l/2*height),job(2*l+l*height+3*b-1),
        first_quota((setup+job+b-1)/b),quota((job+b-1)/b) {}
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
    std::array<std::unique_ptr<Band>,64> bands_;
    W tri_=1, ratio_=1;
public:
    W n=0,count=0,slots=0,limit=0,total=0,maximum=0;
    bool failed=false;
    W append(W x) {
        W row=n++;
        tri_=mul(tri_,ratio_); ratio_=mul(ratio_,G);
        W weighted=mul(x,tri_);
        source_.append(row,weighted);
        if (!(n&(n-1))) {bands_[count]=std::make_unique<Band>(n);++count;}
        slots=limit=0;
        W sum=weighted; // lag one, k[1]=1.
        for (W h=0;h<count;++h) sum=add(sum,bands_[h]->advance(n,source_,slots,limit));
        total+=slots; maximum=std::max(maximum,slots);
        return mul(tri_,sum);
    }
    void metrics(W* out) const {
        W accounted=0,jobs=0;
        for (W i=0;i<count;++i) {accounted+=bands_[i]->total;jobs+=bands_[i]->jobs;}
        W geometric=n ? (W(2)<<ilog(n))-1 : 0;
        W source=n ? (W(2)<<ilog(n))-1 : 0;
        out[0]=n;out[1]=count;out[2]=slots;out[3]=limit;out[4]=total;out[5]=maximum;
        out[6]=geometric*24+source;out[7]=jobs;out[8]=accounted;
    }
};

void plain_fft(std::vector<W>& a,bool inv) {
    W n=a.size();
    for (W i=1,j=0;i<n;++i) {
        W bit=n>>1;while (j&bit){j^=bit;bit>>=1;}j^=bit;
        if (i<j) std::swap(a[i],a[j]);
    }
    for (W width=2;width<=n;width*=2) {
        W step=power(G,inv ? invert_exp((P-1)/width) : (P-1)/width);
        for (W start=0;start<n;start+=width) {
            W tw=1;
            for (W j=0;j<width/2;++j) {
                W x=a[start+j],y=mul(a[start+j+width/2],tw);
                a[start+j]=add(x,y);a[start+j+width/2]=sub(x,y);tw=mul(tw,step);
            }
        }
    }
    if (inv) {W s=power(n,P-2);for (W& x:a)x=mul(x,s);}
}
void all_diagonals(const W* raw,W n,W* out) {
    if (!n) return;
    W l=1;while (l<2*n) l*=2;
    if (l>MAX_NTT) throw std::invalid_argument("offline transform dimension");
    std::vector<W> a(l),b(l);
    W tri=1,ratio=1,neg=1,nratio=1,ginv=power(G,P-2);
    for (W i=0;i<=n;++i) {
        if (i) b[i]=neg;
        neg=mul(neg,nratio);nratio=mul(nratio,ginv);
        if (i<n) {tri=mul(tri,ratio);ratio=mul(ratio,G);a[i]=mul(raw[i],tri);}
    }
    plain_fft(a,false);plain_fft(b,false);
    for (W i=0;i<l;++i) a[i]=mul(a[i],b[i]);
    plain_fft(a,true);tri=ratio=1;
    for (W i=0;i<n;++i) {tri=mul(tri,ratio);ratio=mul(ratio,G);out[i]=mul(a[i+1],tri);}
}
}

extern "C" void* diagonal_new() {try {return new Online();} catch (...) {return nullptr;}}
extern "C" void diagonal_free(void* v) {delete static_cast<Online*>(v);}
extern "C" int diagonal_append(void* v,W old,W input,W* out) {
    auto* a=static_cast<Online*>(v);
    if (!a || a->failed || old!=a->n || input>=P || old>=MAX_NTT/2-1) return -1;
    // A new band first activates when n reaches the next power of two.
    try {*out=a->append(input);return 0;} catch (...) {a->failed=true;return -1;}
}
extern "C" void diagonal_metrics(void* v,W* results) {static_cast<Online*>(v)->metrics(results);}
extern "C" int diagonal_offline(const W* raw,W n,W* out) {
    if (n>MAX_NTT/2) return -1;
    try {all_diagonals(raw,n,out);return 0;} catch (...) {return -1;}
}
extern "C" int diagonal_read(W n,W r,const W* ds,const W* reversed_rows,W* out) {
    if (n>=P-1 || r>n || r>MAX_NTT/2) return -1;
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
