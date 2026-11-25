// Shared input for independent original Merkle proof-cache calculators.
#pragma once
#include "vindex_native_lifetime_reader.hpp"
#include <array>
#include <cmath>
#include <iomanip>
#include <iostream>
#include <time.h>
using namespace lifetime;
using Real=long double;
using Vec=std::vector<Real>;
struct Item{unsigned l,r,w;bool kept;};
struct Dataset{
    std::vector<Item> items{{0,0,0,false}};
    std::vector<unsigned> roots,pop{0};
    explicit Dataset(const char* path){
        File file(path);auto r=file.bytes;
        test(!std::memcmp(r.at(0,8),"NvGain01",8),"incorrect native history file");
        U n=be(r.at(8,8),8),epochs=be(r.at(16,8),8);
        test(n<UINT32_MAX && r.n==24+10*n+4*epochs,"invalid history extent");
        U p=24;
        for(U i=1;i<=n;++i,p+=10){
            unsigned l=be(r.at(p,4),4),rr=be(r.at(p+4,4),4);
            test(l<i&&rr<i&&(l?rr&&rr!=l:!rr),"non-topological gate");
            items.push_back({l,rr,*r.at(p+8,1),bool(*r.at(p+9,1))});
            pop.push_back(l?pop[l]+pop[rr]:1);
        }
        for(U i=0;i<epochs;++i,p+=4){unsigned root=be(r.at(p,4),4);test(root<=n,"invalid old pin");if(root)roots.push_back(root);}
    }
    Vec work()const{
        Vec w(items.size());
        for(unsigned i=1;i<items.size();++i){
            auto [l,r,c,keep]=items[i];(void)keep;
            w[i]=c+(items[l].kept?0:w[l])+(items[r].kept?0:w[r]);
        }
        return w;
    }
};
inline U clock_ns(){timespec t;clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t);return U(t.tv_sec)*1000000000+t.tv_nsec;}
inline Real power(Real x,unsigned k){
    if(k==1)return x;
    Real a=1;
    while(k){if(k&1)a*=x;x*=x;k>>=1;}return a;
}
struct Answer{Vec values;U visits=0;};
