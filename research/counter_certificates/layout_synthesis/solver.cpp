// Exact additive-threshold optimization within an acyclic set of observed interval splits.
#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <utility>
#include <vector>

using Price = std::int64_t;
struct Interval {
    int leaf_height;
    std::vector<std::pair<int,int>> splits;
};

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    std::ifstream src(argv[1]);
    int n, rootsize, max_threshold, fork;
    if (!(src >> n >> rootsize >> max_threshold >> fork) || n < rootsize || rootsize < 1 || fork < 1) return 2;
    std::vector<Interval> nodes(n);
    for (int i=0;i<n;++i) {
        int amount;
        if (!(src >> nodes[i].leaf_height >> amount) || amount<0 || (amount==0)!=(nodes[i].leaf_height>=0)) return 2;
        for (int j=0;j<amount;++j) {
            int a,b;
            if (!(src >> a >> b) || a<0 || a>=i || b<0 || b>=i) return 2;
            nodes[i].splits.emplace_back(a,b);
        }
    }
    constexpr Price infinity=std::numeric_limits<Price>::max()/4;
    int emit, count;
    Price target;
    while (std::cin >> emit >> target >> count) {
        if ((emit != 0 && emit != 1) || count < 1 || count > max_threshold+1 || target < 0) return 2;
        std::vector<int> thresholds(count);
        for (int &t:thresholds) std::cin >> t;
        if (count<=0 || *std::min_element(thresholds.begin(),thresholds.end())<0 ||
            *std::max_element(thresholds.begin(),thresholds.end())>max_threshold) return 2;
        const int cap=(emit ? max_threshold : *std::max_element(thresholds.begin(),thresholds.end()))+fork;
        const int width=cap+1;
        const Price multiplier=emit ? Price(rootsize-1)*(max_threshold+1)*fork+1 : 1;
        std::vector<Price> weights(width), table(std::size_t(n)*width,infinity);
        std::vector<int> choices(emit ? std::size_t(n)*width : 0,-1);
        for (int h=0;h<=cap;++h) {
            for (int t:thresholds) weights[h]+=multiplier*std::clamp(h-t,0,fork);
            if (emit) for (int t=0;t<=max_threshold;++t) weights[h]+=std::clamp(h-t,0,fork);
        }
        for (int i=0;i<n;++i) {
            auto &node=nodes[i];
            Price *cur=&table[std::size_t(i)*width];
            if (node.splits.empty()) {
                std::fill(cur+std::min(node.leaf_height,cap),cur+width,0);
                continue;
            }
            // At cap an arbitrarily high child is permitted: its parent toll is already saturated.
            for (int h=fork;h<=cap;++h) {
                int child_height=h==cap ? cap : h-fork;
                Price best=cur[h-1];
                int selected=-1;
                for (int a=0;a<static_cast<int>(node.splits.size());++a) {
                    auto [l,r]=node.splits[a];
                    Price cand=table[std::size_t(l)*width+child_height]+table[std::size_t(r)*width+child_height]+weights[h];
                    if (cand<best) {best=cand;selected=a;}
                }
                cur[h]=best;
                if (emit) choices[std::size_t(i)*width+h]=selected;
            }
        }
        Price primary=table[std::size_t(n-1)*width+cap]/multiplier;
        std::cout << primary;
        if (emit && primary==target) {
            std::vector<std::pair<int,int>> stack{{n-1,cap}};
            while (!stack.empty()) {
                auto [i,h]=stack.back();
                stack.pop_back();
                if (nodes[i].splits.empty()) continue;
                while (h>0 && choices[std::size_t(i)*width+h]<0) --h;
                int c=choices[std::size_t(i)*width+h];
                if (c<0) throw std::logic_error("missing feasible witness");
                if (c) std::cout << ' ' << i << ' ' << c;
                int next=h==cap ? cap : h-fork;
                auto [l,r]=nodes[i].splits[c];
                stack.emplace_back(r,next);
                stack.emplace_back(l,next);
            }
        }
        std::cout << '\n' << std::flush;
    }
}
