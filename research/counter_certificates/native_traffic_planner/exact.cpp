// Exact all-present, unit-cost layout for distinct nonempty signatures of up to 64 observed releases.
#include <algorithm>
#include <bit>
#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <vector>
#include <gmpxx.h>

using Masks = std::vector<uint64_t>;
using Table = std::vector<uint32_t>;
using Coefficients = std::vector<mpz_class>;

struct Workload {
    unsigned r;
    uint32_t size;
    Table union_cost;
    std::vector<std::vector<uint32_t>> rank;
    std::vector<uint8_t> pop;

    explicit Workload(const Masks &events) : r(events.size()), size(1U<<r), union_cost(size), rank(r+1), pop(size) {
        Masks unions(size);
        for (uint32_t s=1; s<size; ++s) {
            uint32_t smaller=s&(s-1);
            pop[s]=pop[smaller]+1;
            unions[s]=unions[smaller] | events[std::countr_zero(s)];
            union_cost[s]=std::popcount(unions[s]);
            rank[pop[s]].push_back(s);
        }
    }
};

static Table direct(const Workload &w) {
    Table cost(w.size);
    for (uint32_t s=1; s<w.size; ++s) {
        uint32_t rest=s&(s-1);
        if (!rest) continue;
        uint32_t best=std::numeric_limits<uint32_t>::max();
        // Fix the first bit in the other child, so each unordered split is tested once.
        for (uint32_t part=rest; part; part=(part-1)&rest)
            best=std::min(best,cost[part]+cost[s^part]);
        cost[s]=w.union_cost[s]+best;
    }
    return cost;
}

static void transform(Coefficients &v,const Workload &w,bool inverse,unsigned max_rank) {
    for (uint32_t step=1; step<w.size; step<<=1) {
        for (uint32_t start=step; start<w.size; start+=2*step) {
            for (uint32_t j=start; j<start+step; ++j) {
                if (w.pop[j]>max_rank || v[j-step]==0) continue;
                if (inverse) mpz_sub(v[j].get_mpz_t(),v[j].get_mpz_t(),v[j-step].get_mpz_t());
                else mpz_add(v[j].get_mpz_t(),v[j].get_mpz_t(),v[j-step].get_mpz_t());
            }
        }
    }
}

static Table convolution(const Workload &w) {
    Table cost(w.size),offset(w.r+1);
    std::vector<Coefficients> zeta(w.r);
    const unsigned width=w.r+1;
    mpz_class product;
    for (unsigned k=1; k<=w.r; ++k) {
        if (k>1) {
            Coefficients sum(w.size);
            uint32_t origin=std::numeric_limits<uint32_t>::max();
            for (unsigned i=1; i<=k/2; ++i) origin=std::min(origin,offset[i]+offset[k-i]);
            for (unsigned i=1; i<=k/2; ++i) {
                const unsigned j=k-i;
                const unsigned shift=width*(offset[i]+offset[j]-origin)+(i!=j);
                // Every output of cardinality k needs only terms from its downward closure.
                for (unsigned m=j; m<=k; ++m) for (uint32_t s:w.rank[m]) {
                    mpz_mul(product.get_mpz_t(),zeta[i][s].get_mpz_t(),zeta[j][s].get_mpz_t());
                    mpz_mul_2exp(product.get_mpz_t(),product.get_mpz_t(),shift);
                    mpz_add(sum[s].get_mpz_t(),sum[s].get_mpz_t(),product.get_mpz_t());
                }
            }
            transform(sum,w,true,k);
            for (uint32_t s:w.rank[k]) {
                if (sum[s]<=0) throw std::logic_error("incorrect ranked disjoint product");
                cost[s]=w.union_cost[s]+origin+mpz_scan1(sum[s].get_mpz_t(),0)/width;
            }
        }
        if (k==w.r) break;
        uint32_t low=std::numeric_limits<uint32_t>::max();
        for (uint32_t s:w.rank[k]) low=std::min(low,cost[s]);
        offset[k]=low;
        auto &column=zeta[k];
        column.resize(w.size);
        for (uint32_t s:w.rank[k]) mpz_setbit(column[s].get_mpz_t(),width*(cost[s]-low));
        transform(column,w,false,w.r);
    }
    return cost;
}

static void witness(uint32_t s,const Workload &w,const Table &cost) {
    uint32_t rest=s&(s-1);
    if (!rest) {
        std::cout<<std::countr_zero(s);
        return;
    }
    for (uint32_t left=rest; left; left=(left-1)&rest) {
        if (cost[left]+cost[s^left]+w.union_cost[s]!=cost[s]) continue;
        std::cout<<"[";
        witness(left,w,cost);
        std::cout<<",";
        witness(s^left,w,cost);
        std::cout<<"]";
        return;
    }
    throw std::logic_error("no optimum reconstruction");
}

int main(int argc,char **argv) {
    if (argc!=2) return 2;
    const std::string method(argv[1]);
    if (method!="direct" && method!="convolution") return 2;
    unsigned n;
    if (!(std::cin>>n) || n==0 || n>26) return 2;
    Masks x(n);
    for (auto &v:x) if (!(std::cin>>v) || !v) return 2;
    Masks unique=x;
    std::sort(unique.begin(),unique.end());
    if (std::adjacent_find(unique.begin(),unique.end())!=unique.end()) return 2;
    Workload w(x);
    auto cost=method=="direct" ? direct(w) : convolution(w);
    std::cout<<"{\"cost\":"<<cost.back()<<",\"tree\":";
    witness(w.size-1,w,cost);
    std::cout<<"}\n";
}
