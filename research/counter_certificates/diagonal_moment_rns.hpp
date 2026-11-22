// Exact auxiliary transform rings for lengths exceeding Goldilocks's 2-adicity.
// This file is included after the original W, Wide, P and field operations.
struct GoldNTT {
    using Value=W;
    static W lift(W x){return x;}
    static W lower(W x){return x;}
    static W plus(W x,W y){return add(x,y);}
    static W minus(W x,W y){return sub(x,y);}
    static W times(W x,W y){return mul(x,y);}
    static W omega(W length,bool inv=false){
        W exponent=(P-1)/length;
        return power(G,inv ? P-1-exponent : exponent);
    }
    static W normalize(W length){return power(length,P-2);}
};

struct TripleNTT {
    struct Value {Wide x[3];};
    static constexpr Wide m[3]={ (Wide(12)<<64)+1, (Wide(25)<<64)+1, (Wide(27)<<64)+1 };
    static constexpr W g[3]={5,3,5};
    static Wide shift64(Wide x,Wide prime) {
        // prime=k*2^64+1, hence (kt+r)*2^64 = r*2^64-t mod prime.
        W k=W(prime>>64);
        Wide a=(x%k)<<64, b=x/k;
        return a>=b ? a-b : prime-(b-a);
    }
    static Wide multiply(Wide a,Wide b,Wide prime) {
        W lo_a=W(a),lo_b=W(b),hi_a=W(a>>64),hi_b=W(b>>64);
        Wide cross=Wide(lo_a)*hi_b+Wide(lo_b)*hi_a;
        Wide upper=(shift64(Wide(hi_a)*hi_b,prime)+cross)%prime;
        return (shift64(upper,prime)+(Wide(lo_a)*lo_b)%prime)%prime;
    }
    static Wide exponentiate(Wide a,Wide e,Wide prime) {
        Wide x=1;
        while(e){if(e&1)x=multiply(x,a,prime);a=multiply(a,a,prime);e>>=1;}
        return x;
    }
    static Value lift(W x) {return {{x,x,x}};}
    static Value plus(Value x,Value y) {
        for(unsigned i=0;i<3;++i){x.x[i]+=y.x[i];if(x.x[i]>=m[i])x.x[i]-=m[i];}return x;
    }
    static Value minus(Value x,Value y) {
        for(unsigned i=0;i<3;++i)x.x[i]=x.x[i]>=y.x[i]?x.x[i]-y.x[i]:m[i]-(y.x[i]-x.x[i]);
        return x;
    }
    static Value times(Value x,Value y) {
        for(unsigned i=0;i<3;++i)x.x[i]=multiply(x.x[i],y.x[i],m[i]);
        return x;
    }
    static Value omega(W l,bool inv=false) {
        Value out;
        for(unsigned i=0;i<3;++i){
            Wide e=(m[i]-1)/l;
            out.x[i]=exponentiate(g[i],inv ? m[i]-1-e : e,m[i]);
        }
        return out;
    }
    static Value normalize(W l) {
        Value out;
        for(unsigned i=0;i<3;++i)out.x[i]=exponentiate(l,m[i]-2,m[i]);
        return out;
    }
    static W lower(Value x) {
        // Garner's mixed-radix reconstruction. Every lag-band integer
        // coefficient is <2^64*(P-1)^2 < m[0]*m[1]*m[2].
        static const Wide inv1=exponentiate(m[0],m[1]-2,m[1]);
        static const Wide inv2=exponentiate(multiply(m[0],m[1],m[2]),m[2]-2,m[2]);
        static const W p0=W(m[0]%P),p01=mul(p0,W(m[1]%P));
        Wide c0=x.x[0];
        Wide c1=multiply((x.x[1]+m[1]-c0)%m[1],inv1,m[1]);
        Wide prefix=(c0+multiply(m[0],c1,m[2]))%m[2];
        Wide c2=multiply((x.x[2]+m[2]-prefix)%m[2],inv2,m[2]);
        return add(add(W(c0%P),mul(p0,W(c1%P))),mul(p01,W(c2%P)));
    }
};
