// This producer reads complete native POST roots but no posting arrays or posting trees.
class PointValues {
    File file;Region ids,words;unsigned bits;U n;
public:
    explicit PointValues(const std::string& path):file(path){
        auto r=file.bytes;magic(r,"VPCORE01");n=be(r.at(8,8),8);U unique=be(r.at(16,8),8);bits=*r.at(24,1);
        test(bits<=64&&unique<=n,"invalid VIndex value pool");
        U span=(bits*n+7)/8;ids=r.cut(25,span);words=r.cut(25+span,32*unique);
        test(25+span+words.n==r.n,"invalid VIndex value bytes");
    }
    const Byte* get(U index)const{
        test(index<n,"invalid perfect-count value index");U id=bits?field(ids,index,bits):index;
        return words.at(32*id,32);
    }
};
class PointArchive {
    Sections labels,nav;File names;PointValues perfect;
    U forks,leaves,epochs;
    Packed roots,splits,offsets,counts,pos_start,perfect_start;
    Rank branch_sites,leaf_sites,nonperfect;
    Routes routing;
    Region others,words;
    std::unique_ptr<File> flat;
    std::unique_ptr<Sections> selected;
    std::unique_ptr<Rank> retained;
    Region budget_mask{},budget_counts{};unsigned budget_width=0,budget_block=0;
    struct Site {std::string_view key;U pos,base;};
    struct Fork {std::array<unsigned,2> child;unsigned bit;};
    struct Leaf {unsigned site;U count;const Byte* value;};
    std::vector<Site> sites;std::vector<Fork> hot_forks;std::vector<Leaf> hot_leaves;
    std::vector<U> cached_ids;
    std::vector<std::pair<unsigned,Hash>> path;
    struct Pending {unsigned right,bit;bool ready;Hash left;};
    std::vector<Pending> stack;
    Hash empty;
    Fork fork(unsigned i)const{
        if(!hot_forks.empty())return hot_forks[i];
        U site=branch_sites.inclusive(i)-1;return {routing.children(i),unsigned(splits.at(site))};
    }
    Site site(U j)const{
        if(!sites.empty())return sites[j];
        U p=offsets.at(j),length=be(names.bytes.at(p,2),2);
        return {{reinterpret_cast<const char*>(names.bytes.at(p+2,length)),size_t(length)},pos_start.at(j)*8,perfect_start.at(j)*32};
    }
    Leaf leaf(U row)const{
        if(!hot_leaves.empty())return hot_leaves[row];
        auto index=nonperfect.inclusive(row);U n=counts.at(row);
        const Byte* value=std::has_single_bit(n)?perfect.get(row-index):others.at(32*(index-1),32);
        return {unsigned(leaf_sites.inclusive(row)-1),n,value};
    }
    bool saved(unsigned i,Hash& h,Metric& m)const{
        U a=i;
        if(!cached_ids.empty()){
            if(!cached_ids[i])return false;
            a=cached_ids[i]-1;
        }else if(budget_width){
            if(i>=forks||!(budget_mask.at(i/8,1)[0]&(1u<<(i%8))))return false;
            U block=i/budget_block;
            a=le(budget_counts.at(block*budget_width,budget_width),budget_width)+
              ones(budget_mask.at(block*(budget_block/8),(i%budget_block+7)/8),i%budget_block);
        }else if(retained){
            if(!retained->selected(i,a))return false;
        }else if(32*(a+1)>words.n)return false;
        h=hash_at(words,32*a);++m.stored;return true;
    }
    Hash calculate(unsigned start,Metric& m,Bytes& tmp){
        Hash value{};unsigned i=start;stack.clear();
        for(;;){
            if(!saved(i,value,m)){
                if(i<forks){
                    auto f=fork(i);stack.push_back({f.child[1],f.bit,false,{}});i=f.child[0];continue;
                }
                auto l=leaf(i-forks);auto k=site(l.site).key;
                tmp.clear();tmp.push_back(0);var(tmp,k.size());tmp.insert(tmp.end(),k.begin(),k.end());
                tmp.push_back(32);tmp.insert(tmp.end(),l.value,l.value+32);value=digest(tmp.data(),tmp.size(),m);
            }
            while(!stack.empty()&&stack.back().ready){
                auto& node=stack.back();
                tmp.clear();tmp.push_back(1);var(tmp,node.bit);tmp.insert(tmp.end(),node.left.begin(),node.left.end());
                tmp.insert(tmp.end(),value.begin(),value.end());value=digest(tmp.data(),tmp.size(),m);stack.pop_back();
            }
            if(stack.empty())return value;
            auto& node=stack.back();node.ready=true;node.left=value;i=node.right;
        }
    }
    Bytes temp;
    void expand(){
        std::vector<Fork> f;f.reserve(forks);for(unsigned i=0;i<forks;++i)f.push_back(fork(i));
        hot_forks=std::move(f);
        std::vector<Site> s;s.reserve(offsets.count);for(U i=0;i<offsets.count;++i)s.push_back(site(i));
        sites=std::move(s);
        std::vector<Leaf> l;l.reserve(leaves);for(U i=0;i<leaves;++i)l.push_back(leaf(i));
        hot_leaves=std::move(l);
        if(retained){cached_ids.resize(forks+leaves);for(unsigned i=0;i<forks+leaves;++i){
            U ord;if(retained->selected(i,ord))cached_ids[i]=ord+1;}}
        if(budget_width){
            cached_ids.assign(forks+leaves,0);U selected=0;
            for(unsigned i=0;i<forks;++i)if(budget_mask.p[i/8]&(1u<<(i%8)))cached_ids[i]=++selected;
        }
    }
public:
    PointArchive(const std::string& own,const std::string& old,std::string_view mode):
        labels(old+"/routing/common","VDmeta01"),nav(old+"/routing/rank-derived","VDrank01"),
        names(old+"/post/keys"),perfect(own+"/vpoint-values"),
        forks(labels.config.at(0)),leaves(labels.config.at(1)),epochs(labels.config.at(2)),
        roots(labels.get("root_ids")),splits(labels.get("bits")),offsets(labels.get("name_offsets")),
        counts(labels.get("counts")),pos_start(labels.get("position_starts")),perfect_start(labels.get("perfect_starts")),
        branch_sites(labels.get("branch_sites")),leaf_sites(labels.get("leaf_sites")),nonperfect(labels.get("nonperfect")),
        routing(nav.get("children")),others(labels.get("nonperfect_values").raw){
        test(nav.identity==labels.identity&&nav.get("digests").raw.n==0&&leaves+forks<=UINT32_MAX,"incorrect point-only navigation");
        if(mode.find("budget")!=std::string_view::npos){
            flat=std::make_unique<File>(own+"/vpoint-budget");auto r=flat->bytes;
            magic(r,"VPBUD001");U n=be(r.at(8,8),8),chosen=be(r.at(16,8),8);
            budget_width=*r.at(24,1);budget_block=unsigned(be(r.at(25,2),2));
            test(n==forks&&chosen<=n&&budget_width>0&&budget_width<=8&&budget_block==256,"invalid budgeted branch bank");
            budget_mask=r.cut(27,(n+7)/8);U end=27+budget_mask.n;
            budget_counts=r.cut(end,((n+budget_block-1)/budget_block+1)*budget_width);
            words=r.cut(end+budget_counts.n,32*chosen);
            test(end+budget_counts.n+words.n==r.n,"incorrect budgeted branch extent");
        }else if(mode.find("global")!=std::string_view::npos){
            selected=std::make_unique<Sections>(old+"/banks/global","VDlives1");
            test(selected->identity==labels.identity,"different chosen original hash bank");
            retained=std::make_unique<Rank>(selected->get("present"));words=selected->get("words").raw;
        }else{
            bool only=mode.find("branches")!=std::string_view::npos;
            flat=std::make_unique<File>(only?own+"/vpoint-branches":old+"/banks/full");
            words=flat->bytes;test(words.n==32*(only?forks:forks+leaves),"incorrect original hash word count");
        }
        Metric init;empty=digest(nullptr,0,init);
        if(mode.ends_with("-hot"))expand();
    }
    OldReply lookup(const Question& q,Bytes& out,Metric& m){
        valid_name(q.key);test(q.epoch<=epochs,"bad old epoch");OldReply reply;out.clear();path.clear();
        U r=roots.at(q.epoch);if(!r){reply.root=empty;return reply;}
        unsigned i=unsigned(r-1);reply.root=calculate(i,m,temp);
        while(i<forks){
            auto f=fork(i);auto side=bit_at(q.key,f.bit);path.emplace_back(f.bit,calculate(f.child[side^1],m,temp));
            i=f.child[side];
        }
        auto l=leaf(i-forks);auto s=site(l.site);
        std::memcpy(reply.value.data(),l.value,32);reply.found=s.key==q.key;
        if(reply.found){reply.pos=s.pos;reply.base=s.base;reply.count=l.count;}
        else{
            var(out,s.key.size());out.insert(out.end(),s.key.begin(),s.key.end());out.push_back(32);
            out.insert(out.end(),reply.value.begin(),reply.value.end());
        }
        for(auto p=path.rbegin();p!=path.rend();++p){var(out,p->first);out.insert(out.end(),p->second.begin(),p->second.end());}
        m.hops=path.size()+1;return reply;
    }
    U scratch()const{return path.capacity()*sizeof(path[0])+stack.capacity()*sizeof(Pending)+temp.capacity();}
    U ram()const{return sites.capacity()*sizeof(Site)+hot_leaves.capacity()*sizeof(Leaf)+hot_forks.capacity()*sizeof(Fork)+cached_ids.capacity()*sizeof(U);}
};
