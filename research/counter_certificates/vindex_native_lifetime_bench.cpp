// Generate an actual native VIndex leaf/neighbor proof from one selected disk hash bank.
#include "vindex_native_lifetime_reader.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <memory>
#include <openssl/sha.h>
#include <sys/resource.h>
#include <time.h>

using namespace lifetime;
using Clock=std::chrono::steady_clock;
using Bytes=std::vector<Byte>;
using Start=std::chrono::steady_clock::time_point;

U elapsed(Start t){return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-t).count();}
U thread_cpu(){timespec v{};clock_gettime(CLOCK_THREAD_CPUTIME_ID,&v);return U(v.tv_sec)*1000000000+v.tv_nsec;}
unsigned var(Byte* out,U v){
    unsigned i=0;while(v>=128){out[i++]=Byte(128|(v&127));v>>=7;}out[i++]=Byte(v);return i;
}
void append_int(Bytes& to,U v){Byte buf[10];auto n=var(buf,v);to.insert(to.end(),buf,buf+n);}
Hash branch_hash(unsigned bit,const Hash& left,const Hash& right){
    Byte buf[75];buf[0]=1;unsigned at=1+var(buf+1,bit);
    std::memcpy(buf+at,left.data(),32);std::memcpy(buf+at+32,right.data(),32);
    SHA256_CTX ctx;Hash h;SHA256_Init(&ctx);SHA256_Update(&ctx,buf,at+64);SHA256_Final(h.data(),&ctx);return h;
}
Hash leaf_hash(std::string_view key,const Hash& value){
    Byte buf[11];buf[0]=0;unsigned len=1+var(buf+1,key.size());const Byte space=32;
    SHA256_CTX ctx;Hash h;SHA256_Init(&ctx);SHA256_Update(&ctx,buf,len);
    SHA256_Update(&ctx,key.data(),key.size());SHA256_Update(&ctx,&space,1);
    SHA256_Update(&ctx,value.data(),value.size());SHA256_Final(h.data(),&ctx);return h;
}
Hash empty_hash(){Hash h;SHA256_CTX ctx;SHA256_Init(&ctx);SHA256_Final(h.data(),&ctx);return h;}
unsigned bit_at(std::string_view name,unsigned b){
    unsigned i=b/8;
    unsigned ch=i<name.size()?Byte(name[i]):i==name.size()?0:255;
    return (ch>>(7-b%8))&1;
}
void valid(std::string_view s){test(!s.empty()&&s.size()<=1024,"invalid key length");for(char c:s)test(33<=Byte(c)&&Byte(c)<=126,"bad native key");}
struct Stats {
    U hashes=0,leaves=0,blocks=0,cache_probes=0,route_decodes=0,leaf_descriptors=0;
    U reused_words=0,post_words=0,lookup_height=0,rebuild_depth=0;
};
struct Leaf {std::string_view name;Hash value;U count=0,pos=0,base=0;};
struct Pending {unsigned right; std::uint16_t split; bool left_ready; Hash left;};
struct Sibling {unsigned handle;std::uint16_t split;};
struct Reply {Hash root{},value{};U pos=0,base=0,count=0;bool found=false;Bytes proof;};
struct Workspace {
    std::vector<Pending> pending;
    std::vector<Sibling> path;
    Reply reply;
    Stats stats;
};

class Cache {
    std::unique_ptr<File> flat;
    std::unique_ptr<Sections> bank;
    std::unique_ptr<Rank> present;
    Region words;
    U total;
    std::vector<unsigned> ordinals;
public:
    Cache(const std::string& file,const Hash& id,U n,bool full):total(n){
        if(full){
            flat=std::make_unique<File>(file);words=flat->bytes;
            test(words.n==n*32,"incorrect full digest bank");
        }else{
            bank=std::make_unique<Sections>(file,"VDlives1");
            test(bank->identity==id && bank->config.size()==1 && bank->config[0]==n,"different digest bank");
            present=std::make_unique<Rank>(bank->get("present"));words=bank->get("words").raw;
            test(present->count==n && words.n%32==0,"different digest flags");
        }
    }
    void expand(){
        if(!present)return;
        test(total<UINT32_MAX,"expanded bank coordinate exceeds 32 bits");
        ordinals.resize(total);
        for(unsigned i=0;i<total;++i){
            U at=0;
            if(present->selected(i,at))ordinals[i]=unsigned(at+1);
        }
    }
    U descriptor_bytes()const{return ordinals.capacity()*sizeof(unsigned);}
    bool get(unsigned i,Hash& h)const {
        test(i<total,"out of range cache handle");
        U index=i;
        if(!ordinals.empty()){
            unsigned stored=ordinals[i];
            if(!stored)return false;
            index=stored-1;
        }else if(present && !present->selected(i,index))return false;
        h=hash_at(words,32*index);return true;
    }
};

class Archive {
    Sections labels,nav;
    File names,positions,perfect;
    U forks,total,epochs;
    Packed roots,bits,offsets,counts,pos_start,perfect_start;
    Rank fork_sites,leaf_sites,nonperfect;
    Region other_values;
    Routes routing;
    Cache bank;
    Hash empty;
    struct FastFork {std::array<unsigned,2> child;std::uint16_t bit;};
    struct FastSite {std::string_view name;U position,base;};
    struct FastLeaf {const Byte* value;U count;unsigned site;};
    std::vector<FastFork> hot_forks;
    std::vector<FastSite> hot_sites;
    std::vector<FastLeaf> hot_leaves;
    void expand(){
        hot_forks.reserve(forks);
        for(unsigned i=0;i<forks;++i){
            auto site=fork_sites.inclusive(i)-1;
            auto b=bits.at(site);test(b<8192,"invalid public split");
            hot_forks.push_back({routing.children(i),std::uint16_t(b)});
        }
        hot_sites.reserve(offsets.count);
        for(U site=0;site<offsets.count;++site){
            U off=offsets.at(site);auto len=be(names.bytes.at(off,2),2);
            test(1<=len&&len<=1024,"invalid original key size");
            auto name=std::string_view(reinterpret_cast<const char*>(names.bytes.at(off+2,len)),len);
            hot_sites.push_back({name,8*pos_start.at(site),32*perfect_start.at(site)});
        }
        hot_leaves.reserve(total-forks);
        for(unsigned i=0;i<total-forks;++i){
            U site=leaf_sites.inclusive(i)-1;test(site<hot_sites.size(),"wrong leaf owner");
            U n=counts.at(i);test(n>0,"empty version");
            const Byte* addr;
            if(std::has_single_bit(n)){
                U j=2*(n-1)-std::popcount(n-1)+std::bit_width(n)-1;
                addr=perfect.bytes.at(hot_sites[site].base+j*32,32);
            }else{
                U j=nonperfect.inclusive(i);test(j>0,"missing original POST digest");
                addr=other_values.at((j-1)*32,32);
            }
            test(hot_sites[site].position<=positions.bytes.n &&
                n<=(positions.bytes.n-hot_sites[site].position)/8,"original posting pointer exceeds source");
            hot_leaves.push_back({addr,n,unsigned(site)});
        }
        bank.expand();
    }
    std::array<unsigned,2> child(unsigned i)const{
        return hot_forks.empty()?routing.children(i):hot_forks[i].child;
    }
    unsigned split(unsigned i)const{
        if(!hot_forks.empty())return hot_forks[i].bit;
        U site=fork_sites.inclusive(i);
        test(site,"missing native branch site");
        auto v=bits.at(site-1);test(v<8192,"invalid torchwood discriminator");return unsigned(v);
    }
    Leaf leaf(unsigned i,std::string_view wanted,Stats& metric)const {
        test(i>=forks && i<total,"not a native old leaf");
        const U row=i-forks;
        if(!hot_leaves.empty()){
            const auto& f=hot_leaves[row];const auto& s=hot_sites[f.site];
            Leaf out;out.name=s.name;out.count=f.count;
            if(wanted==s.name){out.pos=s.position;out.base=s.base;}
            std::memcpy(out.value.data(),f.value,32);
            ++metric.leaf_descriptors;++metric.post_words;
            return out;
        }
        U number=leaf_sites.inclusive(row);
        test(number,"missing original leaf site");
        U site=number-1,offset=offsets.at(site);
        unsigned len=unsigned(be(names.bytes.at(offset,2),2));
        test(len>=1 && len<=1024,"invalid original key");
        auto literal=names.bytes.at(offset+2,len);
        Leaf v;v.name=std::string_view(reinterpret_cast<const char*>(literal),len);
        v.count=counts.at(row);test(v.count>0,"empty original leaf posting");
        const bool match=wanted==v.name;
        const bool single_peak=std::has_single_bit(v.count);
        if(match) {
            v.pos=pos_start.at(site)*8;
            test(v.pos<=positions.bytes.n && v.count<=(positions.bytes.n-v.pos)/8,"bad original position span");
        }
        if(match || single_peak)v.base=perfect_start.at(site)*32;
        if(single_peak){
            U j=2*(v.count-1)-std::popcount(v.count-1)+std::bit_width(v.count)-1;
            v.value=hash_at(perfect.bytes,v.base+j*32);
        }else{
            auto ord=nonperfect.inclusive(row);test(ord,"missing saved nonperfect POST");
            v.value=hash_at(other_values,(ord-1)*32);
        }
        ++metric.leaf_descriptors;++metric.post_words;
        return v;
    }
    Hash subtree(unsigned i,Workspace& w)const {
        auto& frames=w.pending;frames.clear();Hash result{};
        for(;;){
            ++w.stats.cache_probes;
            if(bank.get(i,result)){++w.stats.reused_words;}
            else if(i>=forks){
                auto L=leaf(i,{},w.stats);
                result=leaf_hash(L.name,L.value);++w.stats.hashes;++w.stats.leaves;
                unsigned vbytes=L.name.size()<128?1:2;
                w.stats.blocks+=(1+vbytes+L.name.size()+1+32+9+63)/64;
            }else{
                unsigned b=split(i);
                test(frames.empty()||b>frames.back().split,"nonincreasing subtree discriminator");
                auto pair=child(i);++w.stats.route_decodes;
                frames.push_back({pair[1],std::uint16_t(b),false,{}});
                w.stats.rebuild_depth=std::max<U>(w.stats.rebuild_depth,frames.size());
                i=pair[0];continue;
            }
            while(!frames.empty() && frames.back().left_ready){
                const auto& top=frames.back();
                result=branch_hash(top.split,top.left,result);
                ++w.stats.hashes;w.stats.blocks+=2;frames.pop_back();
            }
            if(frames.empty())return result;
            auto& top=frames.back();top.left=result;top.left_ready=true;i=top.right;
        }
    }
public:
    Archive(const std::string& folder,const std::string& shared,const std::string& cache,bool full,bool hot):
        labels(folder+"/common","VDmeta01"),nav(folder+"/rank-derived","VDrank01"),
        names(shared+"/keys"),positions(shared+"/positions"),perfect(shared+"/perfect"),
        forks(labels.config.at(0)),total(forks+labels.config.at(1)),epochs(labels.config.at(2)),
        roots(labels.get("root_ids")),bits(labels.get("bits")),offsets(labels.get("name_offsets")),
        counts(labels.get("counts")),pos_start(labels.get("position_starts")),perfect_start(labels.get("perfect_starts")),
        fork_sites(labels.get("branch_sites")),leaf_sites(labels.get("leaf_sites")),nonperfect(labels.get("nonperfect")),
        other_values(labels.get("nonperfect_values").raw),routing(nav.get("children")),
        bank(cache,labels.identity,total,full),empty(empty_hash()){
        test(std::endian::native==std::endian::little,"little-endian fast word access is required");
        test(labels.config.size()==3 && nav.identity==labels.identity && nav.config==std::vector<U>{0}
             && nav.get("digests").raw.n==0 && roots.count==epochs+1 && total<=UINT32_MAX,
             "unexpected or hidden map digest material");
        if(hot)expand();
    }
    U shared_working_nav_bytes()const{
        return hot_forks.capacity()*sizeof(FastFork)+hot_sites.capacity()*sizeof(FastSite)+
               hot_leaves.capacity()*sizeof(FastLeaf);
    }
    U shared_selection_bytes()const{return bank.descriptor_bytes();}
    void lookup(U epoch,std::string_view key,Workspace& w)const {
        test(epoch<=epochs,"wrong historical date");valid(key);
        auto& out=w.reply;out.proof.clear();out.pos=out.base=out.count=0;out.found=false;w.path.clear();w.stats={};
        U id=roots.at(epoch);
        if(id==0){out.root=empty;return;}
        unsigned i=unsigned(id-1);
        test(bank.get(i,out.root),"held original root missing");
        while(i<forks){
            unsigned b=split(i);test(w.path.empty()||b>w.path.back().split,"invalid original Patricia path");
            auto c=child(i);++w.stats.route_decodes;auto side=bit_at(key,b);
            w.path.push_back({c[side^1],std::uint16_t(b)});i=c[side];
        }
        auto L=leaf(i,key,w.stats);
        out.found=L.name==key;out.value=L.value;
        if(out.found){out.pos=L.pos;out.base=L.base;out.count=L.count;}
        else{
            append_int(out.proof,L.name.size());out.proof.insert(out.proof.end(),L.name.begin(),L.name.end());
            out.proof.push_back(32);out.proof.insert(out.proof.end(),L.value.begin(),L.value.end());
        }
        w.stats.lookup_height=w.path.size();
        for(auto j=w.path.rbegin();j!=w.path.rend();++j){
            append_int(out.proof,j->split);auto h=subtree(j->handle,w);
            out.proof.insert(out.proof.end(),h.begin(),h.end());
        }
    }
};

struct Query{unsigned kind;U epoch;std::string key;};
std::vector<Query> load_queries(const char* path){
    File file(path);auto data=file.bytes;test(data.n>=12 && !std::memcmp(data.at(0,8),"VLQuery1",8),"bad workload");
    size_t p=12;U nq=be(data.at(8,4),4);std::vector<Query> out;out.reserve(nq);
    for(U j=0;j<nq;++j){
        unsigned kind=*data.at(p,1);U e=be(data.at(p+1,4),4),n=be(data.at(p+5,2),2);p+=7;
        auto name=data.at(p,n);out.push_back({kind,e,std::string(reinterpret_cast<const char*>(name),n)});p+=n;
    }
    test(p==data.n,"unused requests");return out;
}
void put(std::ostream& f,U v,unsigned n){Byte a[8];for(unsigned i=0;i<n;++i){a[n-i-1]=Byte(v);v>>=8;}f.write(reinterpret_cast<const char*>(a),n);}
void send(std::ostream& f,const Reply& r){
    f.write(reinterpret_cast<const char*>(r.root.data()),32);put(f,r.found,1);
    if(r.found){
        f.write(reinterpret_cast<const char*>(r.value.data()),32);
        put(f,r.pos,8);put(f,r.base,8);put(f,r.count,8);
    }
    put(f,r.proof.size(),4);f.write(reinterpret_cast<const char*>(r.proof.data()),r.proof.size());
}
int main(int argc,char** argv)try{
    if(argc!=8){std::cerr<<"folder shared bank full|selected requests work-file proof-file|-\n";return 2;}
    std::string_view mode=argv[4];
    bool full=mode=="full"||mode=="full-expanded";
    bool expanded=mode=="full-expanded"||mode=="selected-expanded";
    test(full||mode=="selected"||mode=="selected-expanded","unknown storage backend");
    auto start=Clock::now();Archive db(argv[1],argv[2],argv[3],full,expanded);U open_ns=elapsed(start);
    auto qs=load_queries(argv[5]);Workspace w;std::ofstream measures(argv[6],std::ios::binary),replies;
    if(std::string_view(argv[7])!="-")replies.open(argv[7],std::ios::binary);
    test(measures.good(),"cannot save native timings");
    if(std::string_view(argv[7])!="-")test(replies.good(),"cannot save native responses");
    U reqbytes=0;for(const auto& q:qs)reqbytes+=q.key.capacity();
    U native_ns=0,wall_ns=0,max_depth=0,max_path=0,max_out=0;
    for(const auto& q:qs){
        auto before=Clock::now();auto cpu=thread_cpu();db.lookup(q.epoch,q.key,w);
        auto delta=thread_cpu()-cpu;auto wall=elapsed(before);
        native_ns+=delta;wall_ns+=wall;max_path=std::max(max_path,w.stats.lookup_height);
        max_depth=std::max(max_depth,w.stats.rebuild_depth);max_out=std::max<U>(max_out,w.reply.proof.size());
        const U fields[]={delta,wall,w.stats.hashes,w.stats.leaves,w.stats.blocks,w.stats.cache_probes,
                          w.stats.route_decodes,w.stats.leaf_descriptors,w.stats.reused_words,w.stats.post_words,
                          w.stats.lookup_height,w.stats.rebuild_depth,w.reply.proof.size()};
        for(auto v:fields)put(measures,v,8);
        if(replies.is_open())send(replies,w.reply);
    }
    rusage usage{};getrusage(RUSAGE_SELF,&usage);
    std::cout<<open_ns<<' '<<native_ns<<' '<<wall_ns<<' '<<max_depth<<' '<<max_path<<' '<<max_out<<' '
             <<w.pending.capacity()*sizeof(Pending)<<' '<<w.path.capacity()*sizeof(Sibling)<<' '<<w.reply.proof.capacity()
             <<' '<<sizeof(Workspace)<<' '<<sizeof(SHA256_CTX)<<' '<<reqbytes+qs.capacity()*sizeof(Query)
             <<' '<<usage.ru_maxrss<<' '<<usage.ru_minflt<<' '<<usage.ru_majflt
             <<' '<<db.shared_working_nav_bytes()<<' '<<db.shared_selection_bytes()<<'\n';
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
