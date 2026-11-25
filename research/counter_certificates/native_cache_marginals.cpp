// Independent streaming-tree and version-DAG calculations of all cold point or union cache gains.
#include "native_cache_gain_types.hpp"
static Answer streaming(const Dataset& data,unsigned k){
    const auto n=data.items.size();auto w=data.work();Answer ans{Vec(n)};
    // Cache the survival probability once per visited gate; carry its parent's shielding probability on the stack.
    std::vector<std::pair<unsigned,Real>> todo;
    for(auto root:data.roots){
        Real inv=1/Real(data.pop[root]);todo.emplace_back(root,0);
        while(!todo.empty()){
            auto [u,ancestor]=todo.back();todo.pop_back();++ans.visits;
            auto node=data.items[u];Real prob=power((data.pop[root]-data.pop[u])*inv,k);
            ans.values[u]+=prob-ancestor;
            if(node.l){Real shield=node.kept?prob:ancestor;todo.emplace_back(node.l,shield);todo.emplace_back(node.r,shield);}
        }
    }
    for(unsigned u=1;u<n;++u)ans.values[u]*=data.items[u].kept?0:w[u];
    return ans;
}
static Answer shared(const Dataset& data,unsigned k){
    unsigned n=data.items.size();auto w=data.work();Answer ans{Vec(n)};
    std::vector<Real> moments(size_t(n)*k);
    for(unsigned root:data.roots){
        Real inv=-1/Real(data.pop[root]),q=1;
        for(unsigned j=1;j<=k;++j){q*=inv*Real(k-j+1)/Real(j);moments[size_t(root)*k+j-1]+=q;}
    }
    for(unsigned u=n-1;u>0;--u){
        ++ans.visits;auto node=data.items[u];if(!node.l)continue;
        for(unsigned v:{node.l,node.r}){
            Real du=data.pop[u],dv=data.pop[v],source=data.items[u].kept?0:ans.values[u];
            for(unsigned j=0;j<k;++j){
                Real weight=moments[size_t(u)*k+j];moments[size_t(v)*k+j]+=weight;
                source+=weight*(dv-du);dv*=data.pop[v];du*=data.pop[u];
            }
            ans.values[v]+=source;
        }
    }
    for(unsigned u=1;u<n;++u)ans.values[u]*=data.items[u].kept?0:w[u];
    return ans;
}
// Contiguous lifetime intervals remove the moment vector at each native handle.
static Answer intervals(const Dataset& data,unsigned k){
    const unsigned n=data.items.size(),epochs=data.roots.size();
    std::vector<unsigned> first(n,epochs),last(n,0),count(n,0),sizes(epochs);
    unsigned maximum=0;
    Vec suffix(size_t(epochs+1)*k);
    for(unsigned e=epochs;e-->0;){
        auto r=data.roots[e];sizes[e]=data.pop[r];maximum=std::max(maximum,sizes[e]);
        first[r]=std::min(first[r],e);last[r]=std::max(last[r],e);++count[r];
        Real inv=-1/Real(sizes[e]),c=1;
        for(unsigned j=1;j<=k;++j){c*=inv*Real(k-j+1)/Real(j);
            suffix[size_t(e)*k+j-1]=suffix[size_t(e+1)*k+j-1]+c;}
    }
    for(unsigned u=n-1;u>0;--u){
        auto r=data.items[u];if(!r.l)continue;
        for(unsigned v:{r.l,r.r}){
            first[v]=std::min(first[u],first[v]);last[v]=std::max(last[u],last[v]);count[v]+=count[u];
        }
    }
    Vec powtab(maximum+1);for(unsigned i=0;i<=maximum;++i)powtab[i]=power(i,k);
    Vec w=data.work();Answer ans{Vec(n)};
    for(unsigned u=n-1;u>0;--u){
        ++ans.visits;test(count[u]>0 && count[u]==last[u]-first[u]+1,"non-contiguous native version");
        auto node=data.items[u];if(!node.l)continue;
        auto su=data.pop[u],sl=data.pop[node.l],sr=data.pop[node.r];
        Real l=node.kept?0:ans.values[u],r=l;
        if(count[u]<=k){
            for(unsigned e=first[u];e<=last[u];++e){
                unsigned d=sizes[e];Real inv=1/powtab[d],off=powtab[d-su];
                l+=(powtab[d-sl]-off)*inv;r+=(powtab[d-sr]-off)*inv;
            }
        }else{
            Real a=su,b=sl,c=sr;unsigned left=first[u],right=last[u]+1;
            for(unsigned j=0;j<k;++j){
                Real m=suffix[size_t(left)*k+j]-suffix[size_t(right)*k+j];
                l+=m*(b-a);r+=m*(c-a);a*=su;b*=sl;c*=sr;
            }
        }
        ans.values[node.l]+=l;ans.values[node.r]+=r;
    }
    for(unsigned u=1;u<n;++u)ans.values[u]*=data.items[u].kept?0:w[u];
    return ans;
}
int main(int argc,char** argv)try{
    test(argc==4,"expected original dataset, batch width, rounds");Dataset data(argv[1]);
    unsigned k=std::stoul(argv[2]),rounds=std::stoul(argv[3]);test(k>=1&&k<=16&&rounds>0,"invalid workload");
    for(unsigned i=0;i<rounds+1;++i){
        Answer s,g,t;U st=0,gt=0,tt=0;
        for(unsigned b=0;b<3;++b){
            auto arm=(b+i)%3;U start=clock_ns();
            if(arm==0){g=shared(data,k);gt=clock_ns()-start;}
            else if(arm==1){s=streaming(data,k);st=clock_ns()-start;}
            else{t=intervals(data,k);tt=clock_ns()-start;}
        }
        Real error=0,scale=0;
        for(unsigned v=1;v<s.values.size();++v){
            error=std::max(error,std::abs(s.values[v]-g.values[v]));
            error=std::max(error,std::abs(s.values[v]-t.values[v]));
            scale=std::max(scale,std::abs(s.values[v]));
        }
        test(error<=1e-9L*std::max(Real(1),scale),"different marginal on a genuine old operand");
        if(i)std::cout<<st<<" "<<gt<<" "<<s.visits<<" "<<g.visits<<" "<<std::setprecision(12)<<double(error)
                      <<" "<<double(scale)<<" "<<tt<<"\n";
    }
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
