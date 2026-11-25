// Compare original, independently transferable historical name proofs using native SHA-256.
#include "historical_name_wire.hpp"
#include <fstream>
#include <iostream>
#include <limits>
#include <sys/resource.h>

using namespace point_wire;

enum : unsigned { Leaf=0, Fork=1, Exit=2, Through=3 };
static U shr(U v,unsigned n){return n>=64?0:v>>n;}
static Hash token_hash(const char* tag,std::initializer_list<U> ints,const Hash& a,const Hash* b,Metric& m){
    std::array<Byte,104> buf{};std::memcpy(buf.data(),tag,8);unsigned off=8;
    for(U v:ints){big(buf.data()+off,v,8);off+=8;}
    std::memcpy(buf.data()+off,a.data(),32);off+=32;
    if(b){std::memcpy(buf.data()+off,b->data(),32);off+=32;}
    return digest(buf.data(),off,m);
}
static Hash absent(){Metric m;return digest(reinterpret_cast<const Byte*>("SpNil001"),8,m);}
static unsigned cut(unsigned start,unsigned n,bool tail){
    unsigned band=std::max(1u,start);
    return tail && band<n?band:std::bit_floor(n-1);
}
struct Scope {U end,slots,id;Hash token;};
struct Record {unsigned kind,top,bottom;U epoch,coordinate,child,field;};
struct Shape {
    Layout raw;
    std::vector<unsigned> index;
    explicit Shape(U slots):raw(std::max(1u,bwidth(slots-1))){
        unsigned last=raw.levels.back().z+raw.levels.back().b;
        index.assign(last+1,UINT_MAX);
        for(unsigned j=0;j<raw.levels.size();++j)index[raw.levels[j].z]=j;
        index[last]=unsigned(raw.levels.size());
    }
    unsigned level(unsigned z)const{test(z<index.size() && index[z]!=UINT_MAX,"invalid native height");return index[z];}
    unsigned mismatch(U x)const{
        unsigned n=bwidth(x);test(n>0,"identical terminal requested as an exit");
        for(unsigned j=0;j<raw.levels.size();++j)if(raw.levels[j].z+raw.levels[j].b>=n)return j;
        throw std::runtime_error("incorrect spatial token extent");
    }
};
class Records {
    File meta,aggs;unsigned ew,sw,tw,aw,stride;
public:
    U nt,rows,epochs,dictionary;
    explicit Records(const std::string& base):meta(base+"/tokens"),aggs(base+"/aggregates"){
        auto r=meta.bytes;magic(r,"SpToken1");
        nt=be(r.at(8,8),8);rows=be(r.at(16,8),8);epochs=be(r.at(24,8),8);dictionary=be(r.at(32,8),8);
        auto p=r.at(40,4);ew=p[0];sw=p[1];tw=p[2];aw=p[3];stride=3+ew+sw+tw+aw;
        test(ew&&ew<=8&&sw&&sw<=8&&tw&&tw<=8&&aw&&aw<=8&&nt==(r.n-44)/stride&&r.n==44+stride*nt,"invalid token bank");
    }
    Record operator[](U id)const{
        test(id&&id<=nt,"token handle is outside archive");
        auto p=meta.bytes.at(44+(id-1)*stride,stride);
        return {p[0],p[1],p[2],be(p+3,ew),be(p+3+ew,sw),be(p+3+ew+sw,tw),be(p+3+ew+sw+tw,aw)};
    }
    U owner(U e,unsigned top,U pre)const{
        U l=1,r=nt+1;
        auto want=std::tuple{e,top,pre};
        while(l<r){U mid=(l+r)/2;auto t=(*this)[mid];
            auto at=std::tuple{t.epoch,t.top,t.kind==Fork?t.coordinate:shr(t.coordinate,t.top)};
            if(at<want)l=mid+1;else r=mid;
        }
        auto t=(*this)[l];
        test(t.epoch==e&&t.top==top&&(t.kind==Fork?t.coordinate:shr(t.coordinate,top))==pre,"missing true batch owner");return l;
    }
    Hash aggregate(const Record& t,Metric& m)const{test(t.kind!=Leaf&&t.field,"not an aggregate");++m.stored;return hash_at(aggs.bytes,32*(t.field-1));}
    unsigned slot_width()const{return sw;}
};
class SideArray {
    File file;Region offsets,items;unsigned a,b;
public:
    explicit SideArray(const std::string& path,U count):file(path){
        auto r=file.bytes;magic(r,"SpArray1");auto p=r.at(8,2);a=p[0];b=p[1];
        test(a&&a<=8&&b&&b<=64&&be(r.at(10,8),8)==count+1,"invalid native reference array");
        offsets=r.cut(18,(count+1)*a);items=r.cut(18+offsets.n,r.n-18-offsets.n);
    }
    U start(U id)const{return be(offsets.at((id-1)*a,a),a);}
    U get(U i)const{return field(items,i,b);}
};
static std::vector<Scope> scopes(const std::string& path){
    File file(path);auto r=file.bytes;magic(r,"SpScope1");
    test((r.n-8)%56==0,"invalid scope file");std::vector<Scope> s;
    for(U p=8;p<r.n;p+=56)s.push_back({be(r.at(p,8),8),be(r.at(p+8,8),8),be(r.at(p+16,8),8),hash_at(r,p+24)});
    return s;
}
struct Scratch {
    Bytes proof,path,input;
    std::vector<Hash> cp,tp;
    void clear(){proof.clear();path.clear();cp.clear();tp.clear();}
};
class Produce {
    Records tokens;Shape shape;Names names;Values values;
    std::unique_ptr<Wave> wave;std::unique_ptr<SideArray> refs,gates;
    std::unique_ptr<File> events,roots,pool;
    unsigned mw=0,sw=0;Hash zero=absent();
    Hash label(U id,Metric& m,Scratch& q)const{
        if(!id)return zero;
        if(roots){++m.stored;return hash_at(roots->bytes,(id-1)*32);}
        auto t=tokens[id];
        if(t.kind==Leaf){
            auto st=values.read(t.field,t.coordinate,names);
            auto body=body_digest(st,q.input,m);
            return token_hash("SpLeaf01",{t.epoch,t.coordinate},body,nullptr,m);
        }
        auto a=tokens.aggregate(t,m);
        if(t.kind==Fork)return token_hash("SpFork01",{t.epoch,t.top,t.coordinate},a,nullptr,m);
        auto child=label(t.child,m,q);
        return token_hash("SpPath01",{t.epoch,t.top,t.bottom,t.coordinate},child,&a,m);
    }
    U cell(U id,const Record& t,unsigned j,unsigned c,Metric& m)const{
        auto g=shape.raw.levels[j];++m.ordinals;
        if(refs){
            unsigned first=shape.level(t.bottom);
            return refs->get(refs->start(id)+g.leaf-shape.raw.levels[first].leaf+c);
        }
        U p=t.kind==Fork?t.coordinate:parent_prefix(t.coordinate,g);
        if(t.kind==Exit && (c==digit(t.coordinate,g)||!t.epoch))return 0;
        U e=t.epoch-(t.kind==Exit);U i=wave->previous(history[e].end,g.z,p*g.n+c,m);
        if(!i)return 0;
        auto at=events->bytes.at(1+(i-1)*(mw+sw),mw+sw);
        U slot=be(at,sw),mask=be(at+sw,mw);
        U above=(mask>>j)<<j;
        unsigned which=above?unsigned(std::countr_zero(above)):bwidth(mask)-1;
        unsigned top=which==shape.raw.levels.size()?unsigned(shape.index.size()-1):shape.raw.levels[which].z;
        auto it=std::lower_bound(history.begin(),history.end(),i,[](const Scope& s,U k){return s.end<k;});
        test(it!=history.end(),"lost chronological event");return tokens.owner(U(it-history.begin()),top,shr(slot,top));
    }
    Hash stored_gate(U where,Metric& m)const{++m.stored;return hash_at(pool->bytes,32*gates->get(where));}
    U table_base(U id,const Record& t,unsigned j)const{
        auto at=shape.level(t.bottom);
        auto nodes_before=[&](unsigned i){return U(shape.raw.levels[i].leaf)-i;};
        return gates->start(id)+nodes_before(j)-nodes_before(at);
    }
    Hash table_root(U id,const Record& t,unsigned j,unsigned a,unsigned size,Metric& m,Scratch& s)const{
        if(size==1)return label(cell(id,t,j,a,m),m,s);
        if(gates){unsigned width=shape.raw.levels[j].n;return stored_gate(table_base(id,t,j)+(width+a)/size-1,m);}
        auto l=table_root(id,t,j,a,size/2,m,s),r=table_root(id,t,j,a+size/2,size/2,m,s);
        return pair_hash("SpTab001",l,r,m);
    }
    U col_base(U id,const Record& t)const{
        auto hi=shape.level(t.top)-1;
        return table_base(id,t,hi)+shape.raw.levels[hi].n-1;
    }
    Hash col_root(U id,const Record& t,unsigned start,unsigned n,bool tail,U offset,Metric& m,Scratch& s)const{
        if(gates)return stored_gate(col_base(id,t)+offset,m);
        if(n==1){unsigned j=shape.level(t.bottom)+start;return table_root(id,t,j,0,shape.raw.levels[j].n,m,s);}
        unsigned k=cut(start,n,tail);
        auto left=col_root(id,t,start,k,false,offset+1,m,s);
        auto right=col_root(id,t,start+k,n-k,tail&&k==std::max(1u,start)&&k<n,offset+2*k,m,s);
        return pair_hash("SpCol001",left,right,m);
    }
    template<class Outside> static void path(unsigned target,unsigned a,unsigned n,bool tail,U offset,bool cols,Outside& take,std::vector<Hash>& out){
        if(n==1)return;
        auto k=cols?cut(a,n,tail):n/2;
        bool rt=cols&&tail&&std::max(1u,a)<n;
        if(target<a+k){path(target,a,k,false,offset+1,cols,take,out);out.push_back(take(a+k,n-k,rt,offset+2*k));}
        else{out.push_back(take(a,k,false,offset+1));path(target,a+k,n-k,rt,offset+2*k,cols,take,out);}
    }
    void table_path(U id,const Record& t,unsigned j,unsigned c,Metric& m,Scratch& s)const{
        s.tp.clear();auto take=[&](unsigned a,unsigned n,bool,U){return table_root(id,t,j,a,n,m,s);};
        path(c,0,shape.raw.levels[j].n,false,0,false,take,s.tp);
    }
    static void words(Bytes& out,const std::vector<Hash>& v){head(out,4,v.size());for(const auto& h:v)hash_field(out,h);}
public:
    std::vector<Scope> history;
    Produce(const std::string& base,const std::string& old,const std::string& mode):
        tokens(base),shape(tokens.dictionary),names(old+"/names"),values(old+"/lean-values",tokens.rows),history(scopes(base+"/heads")){
        test(history.size()==tokens.epochs,"inconsistent token release history");
        if(mode=="wave"){
            wave=std::make_unique<Wave>(old+"/wavelet",tokens.rows);events=std::make_unique<File>(base+"/events");
            mw=*events->bytes.at(0,1);sw=tokens.slot_width();
            test(mw&&mw<=8&&events->bytes.n==1+tokens.rows*(mw+sw),"invalid batch ownership masks");
        }else{
            test(mode=="direct"||mode=="full","unknown producer choice");
            refs=std::make_unique<SideArray>(base+"/cells",tokens.nt);
            roots=std::make_unique<File>(base+"/roots");
            if(mode=="full"){gates=std::make_unique<SideArray>(base+"/gates",tokens.nt);pool=std::make_unique<File>(base+"/gate-pool");}
        }
    }
    void answer(const Question& ask,Metric& m,Scratch& s)const{
        test(!ask.has_slot && ask.epoch<history.size(),"old cut and literal required");
        const auto& h=history[ask.epoch];U target=names.predecessor(ask.key,h.slots),id=h.id;unsigned frames=0;
        s.clear();
        for(;;){
            const Record t=tokens[id];++frames;++m.hops;test(frames<=shape.raw.levels.size()+1,"unlicensed cyclic archive");
            if(t.kind==Leaf){
                test(t.coordinate==target,"wrong emitted slot");
                auto body=values.read(t.field,target,names);
                named_header(s.proof,target,body);head(s.proof,4,frames);
                s.proof.insert(s.proof.end(),s.path.begin(),s.path.end());
                head(s.proof,4,4);head(s.proof,0,Leaf);head(s.proof,0,t.epoch);head(s.proof,0,target);
                hash_field(s.proof,body_digest(body,s.input,m));return;
            }
            if(t.kind==Fork){
                unsigned j=shape.level(t.top)-1,c=digit(target,shape.raw.levels[j]);
                head(s.path,4,5);head(s.path,0,Fork);head(s.path,0,t.epoch);head(s.path,0,t.top);head(s.path,0,t.coordinate);
                table_path(id,t,j,c,m,s);words(s.path,s.tp);
                id=cell(id,t,j,c,m);continue;
            }
            test(t.kind==Exit,"invalid old token kind");
            bool through=bwidth(t.coordinate^target)<=t.bottom;
            head(s.path,4,through?6:8);head(s.path,0,through?Through:Exit);head(s.path,0,t.epoch);
            head(s.path,0,t.top);head(s.path,0,t.bottom);head(s.path,0,t.coordinate);
            if(through){hash_field(s.path,tokens.aggregate(t,m));id=t.child;continue;}
            hash_field(s.path,label(t.child,m,s));unsigned j=shape.mismatch(t.coordinate^target),low=shape.level(t.bottom);
            auto take=[&](unsigned a,unsigned n,bool tail,U off){return col_root(id,t,a,n,tail,off,m,s);};
            s.cp.clear();path(j-low,0,shape.level(t.top)-low,true,0,true,take,s.cp);words(s.path,s.cp);
            unsigned c=digit(target,shape.raw.levels[j]);
            table_path(id,t,j,c,m,s);words(s.path,s.tp);id=cell(id,t,j,c,m);
        }
    }
};

struct Open {
    unsigned kind=0,top=0,bottom=0,j=0,c=0,n=0;U epoch=0,coord=0;
    Hash side{};std::vector<Hash> cp,tp;
};
class Verify {
    std::vector<Scope> history;std::vector<Shape> shapes;std::vector<Open> frames;
    Bytes buf;Hash empty;
    static void path(Parse& p,std::vector<Hash>& out){
        auto n=p.number(4);test(n<=64,"oversized native path");
        out.clear();for(U i=0;i<n;++i)out.push_back(p.hash());
    }
    static Hash recover(const Hash& value,const std::vector<Hash>& path,unsigned target,unsigned start,
                        unsigned n,bool tail,bool cols,size_t& pos,Metric& m){
        if(n==1)return value;
        unsigned k=cols?cut(start,n,tail):n/2;bool rt=cols&&tail&&std::max(1u,start)<n;
        Hash l,r;
        if(target<start+k){
            l=recover(value,path,target,start,k,false,cols,pos,m);
            test(pos<path.size(),"short proof");r=path[pos++];
        }else{
            test(pos<path.size(),"short proof");l=path[pos++];
            r=recover(value,path,target,start+k,n-k,rt,cols,pos,m);
        }
        return pair_hash(cols?"SpCol001":"SpTab001",l,r,m);
    }
    static Hash open(const Hash& value,const std::vector<Hash>& proof,unsigned target,unsigned n,bool cols,Metric& m){
        size_t pos=0;auto v=recover(value,proof,target,0,n,cols,cols,pos,m);
        test(pos==proof.size(),"extra old native hashes");return v;
    }
public:
    explicit Verify(const std::string& base):history(scopes(base+"/heads")){
        Metric ignored;empty=digest(reinterpret_cast<const Byte*>(""),0,ignored);
        unsigned height=std::max(1u,bwidth(history.back().slots-1));
        for(unsigned bits=1;bits<=height;++bits)shapes.emplace_back((U(1)<<(bits-1))+1);
    }
    void read(const Question& q,Region payload,Metric& m){
        test(!q.has_slot&&q.epoch<history.size(),"unsupported old question");auto h=history[q.epoch];
        Parse p(payload);test(p.number(4)==3,"missing original name proof");U slot=p.number(0);
        test(slot<h.slots&&p.number(4)==4,"incorrect genuine slot");
        Body body{p.literal(),p.literal(),p.number(0),p.hash()};
        test((slot==0)==!body.name&&(!body.name||!body.successor||*body.name<*body.successor),"invalid name gap");
        test(slot?body.count>0:body.count==0&&body.post==empty,"false original posting count");
        test((body.name&&*body.name==q.key)||((!body.name||*body.name<q.key)&&(!body.successor||q.key<*body.successor)),
             "question outside the proved historical gap");
        auto want=body_digest(body,buf,m);auto count=p.number(4);
        auto& shape=shapes[std::max(1u,bwidth(h.slots-1))-1];auto& groups=shape.raw.levels;
        test(count&&count<=groups.size()+1,"uncertified number of nodes");frames.resize(count);
        unsigned entry=unsigned(shape.index.size()-1),rel=0;
        U prev=q.epoch;bool found=false;
        for(size_t i=0;i<count;++i){
            auto len=p.number(4);auto& f=frames[i];auto kind=p.number(0);test(kind<=Through,"unknown token kind");
            f.kind=unsigned(kind);f.epoch=p.number(0);++m.hops;
            test(rel==1?f.epoch==prev:rel==2?f.epoch<prev:f.epoch<=prev,"wrong temporal route");
            prev=f.epoch;rel=0;
            if(f.kind==Leaf){
                test(len==4&&i+1==count&&!entry&&p.number(0)==slot,"incorrect terminal");
                f.coord=slot;f.side=p.hash();test(f.side==want,"unbound name or posting");found=true;continue;
            }
            U t=p.number(0);test(t>0&&t<shape.index.size(),"bad top");f.top=unsigned(t);
            unsigned ti=shape.level(f.top);
            if(f.kind!=Fork){
                U b=p.number(0);test(b<t,"bad bottom");f.bottom=unsigned(b);shape.level(f.bottom);
            }
            f.coord=p.number(0);
            if(f.top<entry){
                test(!shr(slot,f.top)&&(f.kind==Fork?!f.coord:!shr(f.coord,f.top)),"false implicit zero child");entry=f.top;
            }
            if(f.kind==Fork){
                test(len==5 && f.top==entry && f.coord==shr(slot,f.top),"wrong fork");
                f.j=ti-1;f.c=digit(slot,groups[f.j]);path(p,f.tp);entry=groups[f.j].z;
            }else{
                test(f.bottom<entry && entry<=f.top && f.coord<h.slots && shr(f.coord,entry)==shr(slot,entry),
                     "incorrect clipped path");
                auto bits=bwidth(f.coord^slot);f.side=p.hash();
                if(f.kind==Through){
                    test(len==6&&bits<=f.bottom,"incorrect path continuation");entry=f.bottom;rel=1;
                }else{
                    test(len==8&&bits>f.bottom,"incorrect path exit");
                    f.j=shape.mismatch(f.coord^slot);f.c=digit(slot,groups[f.j]);f.n=ti-shape.level(f.bottom);
                    path(p,f.cp);path(p,f.tp);entry=groups[f.j].z;rel=2;
                }
            }
        }
        test(p.done()&&found,"missing leaf or extra material");Hash cur{};
        for(size_t i=count;i-->0;){
            auto& f=frames[i];
            if(f.kind==Leaf)cur=token_hash("SpLeaf01",{f.epoch,slot},f.side,nullptr,m);
            else if(f.kind==Fork){
                auto tab=open(cur,f.tp,f.c,groups[f.j].n,false,m);
                cur=token_hash("SpFork01",{f.epoch,f.top,f.coord},tab,nullptr,m);
            }else if(f.kind==Through)cur=token_hash("SpPath01",{f.epoch,f.top,f.bottom,f.coord},cur,&f.side,m);
            else{
                auto tab=open(cur,f.tp,f.c,groups[f.j].n,false,m);
                auto cols=open(tab,f.cp,f.j-shape.level(f.bottom),f.n,true,m);
                cur=token_hash("SpPath01",{f.epoch,f.top,f.bottom,f.coord},f.side,&cols,m);
            }
        }
        test(cur==h.token,"unlicensed historical answer");
    }
};
int main(int argc,char** argv)try{
    test(argc==9,"usage: BASE COMMON MODE REQUESTS INPUT OUTPUT MEASURE REPEAT");
    std::string base=argv[1],old=argv[2],mode=argv[3];
    Questions asks(argv[4]);U repeat=std::stoull(argv[8]);test(repeat>0&&!asks.items.empty(),"empty run");
    std::unique_ptr<File> input;if(mode=="verify")input=std::make_unique<File>(argv[5]);
    std::ofstream measure(argv[7],std::ios::binary),out(argv[6],std::ios::binary);test(measure&&out,"missing writable result");
    auto open_at=Clock::now();std::unique_ptr<Produce> prov;std::unique_ptr<Verify> check;
    if(mode=="verify")check=std::make_unique<Verify>(base);
    else prov=std::make_unique<Produce>(base,old,mode);
    U setup=delta(open_at);Scratch scratch;
    for(U repetition=0;repetition<repeat;++repetition){
        U cursor=0;
        for(const auto& q:asks.items){
            Metric m;auto size=U(0);Region wire{};
            if(check){
                size=be(input->bytes.at(cursor,4),4);cursor+=4;wire=input->bytes.cut(cursor,size);cursor+=size;
            }
            auto begin=Clock::now();U start=cpu();
            if(check)check->read(q,wire,m);else {prov->answer(q,m,scratch);size=scratch.proof.size();}
            U used=cpu()-start,wall=delta(begin);
            if(prov&&repetition+1==repeat)send(out,scratch.proof);
            for(U v:{used,wall,m.hops,m.sha,m.blocks,m.ordinals,m.rank,m.select,m.stored,size})output(measure,v,8);
        }
        if(check)test(cursor==input->bytes.n,"trailing testing archive");
    }
    rusage ru{};getrusage(RUSAGE_SELF,&ru);std::cout<<setup<<" "<<ru.ru_maxrss<<" "<<ru.ru_majflt<<"\n";
    return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<"\n";return 1;}
