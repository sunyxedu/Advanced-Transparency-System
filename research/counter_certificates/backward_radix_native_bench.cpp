// A producer and independent verifier over the byte-identical historical row proof.
#include "backward_radix_native_files.hpp"
#include <chrono>
#include <fstream>
#include <iostream>
#include <openssl/sha.h>
#include <sys/resource.h>
#include <time.h>

using namespace backward;
using Clock=std::chrono::steady_clock;
static U cpu(){timespec t{};clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t);return U(t.tv_sec)*1000000000+t.tv_nsec;}
static U delta(Clock::time_point start){return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-start).count();}
static void big(Byte* p,U value,unsigned n){while(n){p[--n]=Byte(value);value>>=8;}}
static void output(std::ostream& stream,U value,unsigned n){Byte p[8];big(p,value,n);stream.write(reinterpret_cast<const char*>(p),n);}
static void send(std::ostream& stream,const Bytes& value){
    output(stream,value.size(),4);stream.write(reinterpret_cast<const char*>(value.data()),value.size());
}
static Hash digest(const Byte* p,size_t size,Metric& m){
    SHA256_CTX ctx;Hash h;SHA256_Init(&ctx);SHA256_Update(&ctx,p,size);SHA256_Final(h.data(),&ctx);
    ++m.sha;m.blocks+=(size+9+63)/64;return h;
}
static Hash pair_hash(const char* tag,const Hash& l,const Hash& r,Metric& m){
    Byte p[72];std::memcpy(p,tag,8);std::memcpy(p+8,l.data(),32);std::memcpy(p+40,r.data(),32);
    return digest(p,sizeof(p),m);
}
static Hash row_hash(U i,U y,U slots,const Hash& body,const Hash& columns,Metric& m){
    Byte p[96];std::memcpy(p,"RdRow001",8);big(p+8,i,8);big(p+16,y,8);big(p+24,slots,8);
    std::memcpy(p+32,body.data(),32);std::memcpy(p+64,columns.data(),32);return digest(p,sizeof(p),m);
}
static Hash nil(){
    Metric m;return digest(reinterpret_cast<const Byte*>("RdNil001"),8,m);
}
static void head(Bytes& out,unsigned major,U n){
    if(n<24){out.push_back(Byte((major<<5)|n));return;}
    unsigned width=n<=255?1:(n<=65535?2:(n<=UINT32_MAX?4:8));
    out.push_back(Byte((major<<5)|unsigned(24+std::countr_zero(width))));
    size_t start=out.size();out.resize(start+width);big(out.data()+start,n,width);
}
static void hash_field(Bytes& out,const Hash& h){out.push_back(0x58);out.push_back(32);out.insert(out.end(),h.begin(),h.end());}
static void word_field(Bytes& out,const std::optional<std::string_view>& word){
    if(!word){out.push_back(0xf6);return;}
    head(out,2,word->size());out.insert(out.end(),word->begin(),word->end());
}
static void named_header(Bytes& out,U slot,const Body& body){
    head(out,4,3);head(out,0,slot);head(out,4,4);word_field(out,body.name);word_field(out,body.successor);
    head(out,0,body.count);hash_field(out,body.post);
}
static Hash body_digest(const Body& body,Bytes& buf,Metric& m){
    buf.clear();std::string_view tag="RdPay001";buf.insert(buf.end(),tag.begin(),tag.end());
    for(auto field:{body.name,body.successor}){
        Byte n[4];big(n,field?field->size():UINT32_MAX,4);buf.insert(buf.end(),n,n+4);
        if(field)buf.insert(buf.end(),field->begin(),field->end());
    }
    Byte count[8];big(count,body.count,8);buf.insert(buf.end(),count,count+8);
    buf.insert(buf.end(),body.post.begin(),body.post.end());return digest(buf.data(),buf.size(),m);
}
struct Frame {
    U i=0,y=0,slots=0;Hash body{},columns{};unsigned cp=0,tp=0;bool terminal=false;
    std::array<Hash,8> column_path{},table_path{};
};
static void proof_wire(const std::vector<Frame>& frames,Bytes& out){
    head(out,4,frames.size());
    for(const auto& f:frames){
        head(out,4,f.terminal?5:6);head(out,0,f.i);head(out,0,f.y);head(out,0,f.slots);
        hash_field(out,f.body);
        if(f.terminal){hash_field(out,f.columns);continue;}
        head(out,4,f.cp);for(unsigned j=0;j<f.cp;++j)hash_field(out,f.column_path[j]);
        head(out,4,f.tp);for(unsigned j=0;j<f.tp;++j)hash_field(out,f.table_path[j]);
    }
}
struct Question {U epoch,seq,slot;std::string_view key;bool has_slot;};
class Questions {
    File file;
public:
    std::vector<Question> items;
    explicit Questions(const std::string& path):file(path){
        auto r=file.bytes;bool has_slot=!std::memcmp(r.at(0,8),"RdCPUq01",8);
        if(!has_slot)magic(r,"RdCPUq02");
        U n=be(r.at(8,4),4),p=12;items.reserve(n);
        for(U j=0;j<n;++j){
            U e=be(r.at(p,4),4),seq=be(r.at(p+4,8),8);p+=12;
            U slot=0;if(has_slot){slot=be(r.at(p,8),8);p+=8;}
            U size=be(r.at(p,2),2);p+=2;
            auto key=std::string_view(reinterpret_cast<const char*>(r.at(p,size)),size);p+=size;
            items.push_back({e,seq,slot,key,has_slot});
        }
        test(p==r.n,"trailing original questions");
    }
};
struct Scratch {
    std::vector<Hash> terms,leaves;
    std::vector<Byte> live;
    std::vector<U> ids;
    std::vector<WaveRange> parts,next;
    std::vector<Frame> frames;
    Bytes wire,body_input;
    U footprint()const{
        return (terms.capacity()+leaves.capacity())*sizeof(Hash)+live.capacity()+
            ids.capacity()*sizeof(U)+(parts.capacity()+next.capacity())*sizeof(WaveRange)+
            frames.capacity()*sizeof(Frame)+wire.capacity()+body_input.capacity();
    }
};
class Producer {
    Bank bank;
    std::unique_ptr<Coords> coords;
    std::unique_ptr<Full> full;
    std::unique_ptr<Literal> literal;
    std::unique_ptr<Wave> wave;
    std::unique_ptr<File> columns;
    std::unique_ptr<Names> names;
    std::unique_ptr<Values> values;
    bool lean;
    std::vector<Layout> layouts;
    std::vector<std::vector<Hash>> defaults;
    Hash empty=nil();
    std::pair<U,U> metadata(U seq,Metric& m)const{return coords?coords->row(seq):wave->row(seq,m);}
    void materialize(Scratch& w,const Layout& l,const std::vector<Hash>& zeros,U seq,U y,
                     U size,int exit,unsigned child,Metric& m)const{
        w.ids.resize(l.leaf_count);w.leaves.resize(l.leaf_count);w.terms.resize(l.terms);w.live.resize(l.terms);
        if(wave)wave->lookup(seq,y,l,w.ids,w.parts,w.next,m);
        else{
            auto encoded=literal->row(seq,y,size,l);
            for(unsigned j=0;j<l.levels.size();++j){
                auto g=l.levels[j];for(unsigned c=0;c<g.n;++c)w.ids[g.leaf+c]=encoded.at(j,c);
            }
        }
        for(unsigned i=0;i<l.leaf_count;++i)w.leaves[i]=w.ids[i]?bank.root(w.ids[i]):empty;
        m.ordinals+=l.leaf_count;
        for(unsigned j=0;j<l.levels.size();++j){
            auto g=l.levels[j];
            for(unsigned height=1;height<=g.b;++height){
                unsigned width=1u<<height;
                for(unsigned start=0;start<g.n;start+=width){
                    unsigned pos=(g.n+start)/width,addr=g.base+pos-1;
                    if(int(j)==exit&&start<=child&&child<start+width)continue;
                    bool live;const Hash *a,*b;
                    if(height==1){
                        live=w.ids[g.leaf+start]||w.ids[g.leaf+start+1];
                        a=&w.leaves[g.leaf+start];b=&w.leaves[g.leaf+start+1];
                    }else{
                        unsigned left=g.base+2*pos-1;
                        live=w.live[left]||w.live[left+1];a=&w.terms[left];b=&w.terms[left+1];
                    }
                    w.live[addr]=live;w.terms[addr]=live?pair_hash("RdTab001",*a,*b,m):zeros[addr];
                }
            }
        }
        for(auto fork:l.dir){
            if(exit>=int(fork.start)&&exit<int(fork.end))continue;
            bool live=w.live[fork.left]||w.live[fork.right];w.live[fork.ref]=live;
            w.terms[fork.ref]=live?pair_hash("RdCol001",w.terms[fork.left],w.terms[fork.right],m):zeros[fork.ref];
        }
    }
public:
    explicit Producer(const std::string& path,const std::string& mode):
        bank(path+(mode.find("lean")!=std::string::npos?"/row-roots":"/bank")),lean(mode.find("lean")!=std::string::npos){
        if(mode.find("self")==std::string::npos)coords=std::make_unique<Coords>(path+"/coords",bank.n);
        if(mode.starts_with("wave"))wave=std::make_unique<Wave>(path+"/wavelet",bank.n);
        else literal=std::make_unique<Literal>(path+"/literal",bank.n);
        if(mode.starts_with("full"))full=std::make_unique<Full>(path,bank.n);
        if(mode.find("columns")!=std::string::npos){
            columns=std::make_unique<File>(path+"/columns");test(columns->bytes.n==32*bank.n,"bad terminal cache");
        }
        if(mode.find("names")!=std::string::npos||mode.find("point")!=std::string::npos)
            names=std::make_unique<Names>(path+"/names");
        if(mode.find("point")!=std::string::npos)values=std::make_unique<Values>(path+(lean?"/lean-values":"/values"),bank.n);
        Metric init;unsigned maxbits=std::max(1u,bwidth(metadata(bank.n,init).second-1));
        std::vector<Hash> zero{empty};
        for(unsigned i=0;i<8;++i)zero.push_back(pair_hash("RdTab001",zero.back(),zero.back(),init));
        for(unsigned bits=1;bits<=maxbits;++bits){
            layouts.emplace_back(bits);const auto& l=layouts.back();std::vector<Hash> z(l.terms);
            for(auto g:l.levels)for(unsigned i=1;i<g.n;++i)z[g.base+i-1]=zero[g.b+1-bwidth(i)];
            for(auto fork:l.dir)z[fork.ref]=pair_hash("RdCol001",z[fork.left],z[fork.right],init);
            defaults.push_back(std::move(z));
        }
    }
    U prepared_bytes()const{
        U bytes=layouts.capacity()*sizeof(Layout)+defaults.capacity()*sizeof(defaults[0]);
        for(const auto& l:layouts)bytes+=l.buffers();
        for(const auto& z:defaults)bytes+=z.capacity()*sizeof(Hash);
        return bytes+(names?names->ram():0)+(wave?wave->buffers():0);
    }
    void prove(const Question& q,Scratch& w,Metric& m)const{
        w.frames.clear();U seq=q.seq,target=q.slot;
        if(names){
            test(!q.has_slot,"a complete name query must not supply its numeric slot");
            target=names->predecessor(q.key,metadata(seq,m).second);
        }else test(q.has_slot,"missing numerical slot request");
        while(seq){
            auto [y,size]=metadata(seq,m);test(y<size&&size<=seq,"bad original state geometry");
            unsigned bits=std::max(1u,bwidth(size-1));
            test(bits<=layouts.size(),"unexpected allocated width");const auto& l=layouts[bits-1];
            w.frames.emplace_back();auto& f=w.frames.back();++m.hops;
            f.i=seq;f.y=y;f.slots=size;
            f.body=lean?body_digest(values->read(seq,y,*names),w.body_input,m):bank.body(seq);
            f.terminal=(target==y||target>=size);
            if(f.terminal&&columns){
                f.columns=hash_at(columns->bytes,32*(seq-1));++m.stored;break;
            }
            int exit=f.terminal?-1:int(l.divergence(y,target));
            unsigned c=exit<0?0:digit(target,l.levels[unsigned(exit)]);
            U first=full?full->row(seq):0;
            if(!full)materialize(w,l,defaults[bits-1],seq,y,size,exit,c,m);
            auto ref=[&](unsigned key){if(full){++m.stored;return full->get(first,key);}return w.terms[key];};
            if(f.terminal){f.columns=ref(l.root);break;}
            unsigned j=unsigned(exit);auto g=l.levels[j];
            for(unsigned key:l.paths[j])f.column_path[f.cp++]=ref(key);
            U next;
            if(full){
                auto encoded=literal->row(seq,y,size,l);
                next=encoded.at(j,c);U other=encoded.at(j,c^1);m.ordinals+=2;
                f.table_path[f.tp++]=other?bank.root(other):empty;
            }else{
                next=w.ids[g.leaf+c];f.table_path[f.tp++]=w.leaves[g.leaf+(c^1)];
            }
            for(unsigned b=1;b<g.b;++b){
                unsigned sibling=((g.n+c)>>b)^1;
                f.table_path[f.tp++]=ref(g.base+sibling-1);
            }
            test(next<seq,"radix reference points forward");seq=next;
        }
        w.wire.clear();
        if(values){
            const auto& terminal=w.frames.back();
            test(terminal.terminal&&terminal.y==target,"unproved historic predecessor");
            named_header(w.wire,target,values->read(terminal.i,target,*names));
        }
        proof_wire(w.frames,w.wire);
    }
};

class Parse {
    Region r;U pos=0;
public:
    explicit Parse(Region bytes):r(bytes){}
    U number(unsigned major){
        auto first=*r.at(pos++,1);test(first/32==major,"unexpected native proof field");
        unsigned low=first&31;if(low<24)return low;
        test(low<=27,"invalid CBOR width");unsigned size=1u<<(low-24);
        auto v=be(r.at(pos,size),size);pos+=size;
        test(size==1?v>=24:v>(low_mask(4*size)),"noncanonical CBOR");
        return v;
    }
    Hash hash(){test(number(2)==32,"wrong hash field");auto out=hash_at(r,pos);pos+=32;return out;}
    std::optional<std::string_view> literal(){
        if(*r.at(pos,1)==0xf6){++pos;return std::nullopt;}
        auto size=number(2);auto word=std::string_view(reinterpret_cast<const char*>(r.at(pos,size)),size);
        pos+=size;return word;
    }
    bool done()const{return pos==r.n;}
};
static Hash recover(Hash current,U index,U n,const Hash* path,unsigned size,const char* tag,Metric& m){
    std::array<bool,16> sides{};unsigned p=0;
    while(n>1){
        U left=std::bit_floor(n-1);test(p<sides.size(),"excess Merkle depth");sides[p++]=index>=left;
        if(index>=left){index-=left;n-=left;}else n=left;
    }
    test(p==size,"wrong number of original Merkle siblings");
    for(unsigned i=0;i<size;++i)current=sides[--p]?pair_hash(tag,path[i],current,m):pair_hash(tag,current,path[i],m);
    return current;
}
class Verifier {
    File pins;std::vector<Layout> layouts;Hash empty=nil(),post_empty{};
public:
    explicit Verifier(const std::string& file):pins(file){
        magic(pins.bytes,"RdPin001");test(pins.bytes.n==12+72*be(pins.bytes.at(8,4),4),"invalid issued pins");
        for(unsigned bits=1;bits<=64;++bits)layouts.emplace_back(bits);
        Metric setup;post_empty=digest(nullptr,0,setup);
    }
    U prepared_bytes()const{
        U bytes=layouts.capacity()*sizeof(Layout);
        for(const auto& l:layouts)bytes+=l.buffers();
        return bytes;
    }
    void check(const Question& q,Region wire,Scratch& w,Metric& m,bool named)const{
        auto pin=pins.bytes.cut(12+72*q.epoch,72);test(be(pin.at(0,8),8)==q.seq,"wrong old publication");
        test(named!=q.has_slot,"incorrect old-query interface");
        w.frames.clear();Parse p(wire);U target=q.slot;std::optional<Hash> reference;
        if(named){
            test(p.number(4)==3,"bad name opening");target=p.number(0);test(p.number(4)==4,"bad original body");
            Body body{p.literal(),p.literal(),p.number(0),p.hash()};
            test((target==0)==(!body.name)&&(!body.name||!body.successor||*body.name<*body.successor)&&
                 (target?body.count>0:(body.count==0&&body.post==post_empty)),"invalid original key state");
            if(!body.name||*body.name!=q.key)
                test((!body.name||*body.name<q.key)&&(!body.successor||q.key<*body.successor),"name outside genuine gap");
            reference=body_digest(body,w.wire,m);
        }
        auto n=p.number(4);test(n>=1&&n<=65,"invalid hop count");
        U prev=q.seq,cap=UINT64_MAX;unsigned high=0;
        for(U at=0;at<n;++at){
            auto length=p.number(4);w.frames.emplace_back();auto& f=w.frames.back();
            f.i=p.number(0);f.y=p.number(0);f.slots=p.number(0);f.body=p.hash();++m.hops;
            test(f.y<f.slots&&f.slots<=f.i&&f.slots<=cap&&(at?f.i<prev:f.i==q.seq),"invalid historical header");
            if(at)test((f.y>>high)==(target>>high),"missed requested subprefix");
            f.terminal=f.y==target||target>=f.slots;
            if(f.terminal){test(length==5&&at+1==n,"surplus terminal witnesses");f.columns=p.hash();}
            else{
                test(length==6,"missing native branch");
                const auto& l=layouts[std::max(1u,bwidth(f.slots-1))-1];unsigned j=l.divergence(f.y,target);
                f.cp=p.number(4);test(f.cp==l.paths[j].size()&&f.cp<=f.column_path.size(),"wrong column path");
                for(unsigned i=0;i<f.cp;++i)f.column_path[i]=p.hash();
                high=l.levels[j].z;f.tp=p.number(4);
                test(f.tp==l.levels[j].b&&f.tp<=f.table_path.size(),"wrong digit proof");
                for(unsigned i=0;i<f.tp;++i)f.table_path[i]=p.hash();
            }
            prev=f.i;cap=f.slots;
        }
        test(p.done(),"trailing proof material");Hash current=empty;
        if(reference)test(w.frames.back().terminal&&w.frames.back().y==target&&w.frames.back().body==*reference,
                          "unauthorized named historical body");
        for(size_t at=n;at-->0;){
            auto& f=w.frames[at];Hash column=f.columns;
            if(!f.terminal){
                const auto& l=layouts[std::max(1u,bwidth(f.slots-1))-1];unsigned j=l.divergence(f.y,target);
                auto g=l.levels[j];Hash slice=recover(current,digit(target,g),g.n,f.table_path.data(),f.tp,"RdTab001",m);
                column=recover(slice,j,l.levels.size(),f.column_path.data(),f.cp,"RdCol001",m);
            }
            current=row_hash(f.i,f.y,f.slots,f.body,column,m);
        }
        test(current==hash_at(pin,8),"invalid originally issued radix root");
    }
};

static U natural(Region proof,U& pos){
    U answer=0;unsigned shift=0;
    for(unsigned i=0;i<10;++i){
        auto b=*proof.at(pos++,1);test(i<9||b<2,"overflow in original VIndex wire");
        answer|=U(b&127)<<shift;if(!(b&128)){test(i==0||b,"noncanonical VIndex integer");return answer;}shift+=7;
    }
    throw std::runtime_error("invalid VIndex integer");
}
static unsigned bit_at(std::string_view name,unsigned bit){
    unsigned i=bit/8;
    unsigned b=i<name.size()?static_cast<unsigned char>(name[i]):(i==name.size()?0:255);
    return (b>>(7-bit%8))&1;
}
static void valid_name(std::string_view key){
    test(!key.empty()&&key.size()<=1024,"invalid original VIndex key");
    for(char ch:key)test(Byte(ch)>=33&&Byte(ch)<=126,"invalid original VIndex character");
}
static void var(Bytes& out,U v){while(v>=128){out.push_back(Byte(128|(v&127)));v>>=7;}out.push_back(Byte(v));}
struct OldReply {Hash root{},value{};bool found=false;U pos=0,base=0,count=0;};
class OriginalFiles {
    File nodes,roots,values,keys;Hash empty;
    std::vector<std::pair<unsigned,Hash>> sides;
    Region node(U id)const{test(id>0,"zero old handle");return nodes.bytes.cut((id-1)*66,66);}
public:
    explicit OriginalFiles(const std::string& path):nodes(path+"/nodes"),roots(path+"/roots"),
        values(path+"/values"),keys(path+"/keys"){
        test(nodes.bytes.n%66==0&&roots.bytes.n%8==0,"invalid raw path-copy archive");
        Metric init;empty=digest(nullptr,0,init);
    }
    OldReply lookup(const Question& q,Bytes& out,Metric& metric){
        valid_name(q.key);out.clear();sides.clear();OldReply reply;U epochs=roots.bytes.n/8-1;
        test(q.epoch<=epochs,"invalid old epoch");U id=be(roots.bytes.at(8*(epochs-q.epoch),8),8);
        if(!id){reply.root=empty;return reply;}
        Region n=node(id);reply.root=hash_at(n,34);U code;
        while((code=be(n.at(16,2),2))){
            unsigned split=unsigned(code-1);
            unsigned side=bit_at(q.key,split);U next=be(n.at(18+8*side,8),8);
            U peer=be(n.at(18+8*(side^1),8),8);sides.emplace_back(split,hash_at(node(peer),34));n=node(next);
        }
        U a=be(n.at(18,8),8),b=be(n.at(26,8),8),len=be(keys.bytes.at(a,2),2);
        std::string_view key(reinterpret_cast<const char*>(keys.bytes.at(a+2,len)),len);
        auto val=values.bytes.cut(b,56);reply.value=hash_at(val,24);reply.found=key==q.key;
        if(reply.found){
            reply.pos=be(val.at(0,8),8);reply.base=be(val.at(8,8),8);reply.count=be(val.at(16,8),8);
        }else{
            var(out,len);out.insert(out.end(),key.begin(),key.end());out.push_back(32);
            out.insert(out.end(),reply.value.begin(),reply.value.end());
        }
        for(auto it=sides.rbegin();it!=sides.rend();++it){var(out,it->first);out.insert(out.end(),it->second.begin(),it->second.end());}
        metric.hops=sides.size()+1;metric.stored=sides.size()+2;return reply;
    }
    U scratch()const{return sides.capacity()*sizeof(sides[0]);}
};
static void old_wire(std::ostream& dest,const OldReply& r,const Bytes& proof){
    dest.write(reinterpret_cast<const char*>(r.root.data()),32);output(dest,r.found,1);
    if(r.found){dest.write(reinterpret_cast<const char*>(r.value.data()),32);
        output(dest,r.pos,8);output(dest,r.base,8);output(dest,r.count,8);}
    send(dest,proof);
}
#include "vindex_pointonly_native.hpp"
static void check_vindex(const Question& q,Region proof,const Hash& root,bool found,Hash value,Metric& m,Bytes& buf){
    std::string_view key=q.key;U pos=0;Hash current{};
    valid_name(key);
    if(!found){
        if(!proof.n){test(root==digest(nullptr,0,m),"empty proof outside empty original root");return;}
        U size=natural(proof,pos);test(size>0&&size<=1024,"bad native absence name");
        key={reinterpret_cast<const char*>(proof.at(pos,size)),size};pos+=size;
        valid_name(key);
        test(key!=q.key&&natural(proof,pos)==32,"bad native absence field");value=hash_at(proof,pos);pos+=32;
    }
    buf.clear();buf.push_back(0);var(buf,key.size());buf.insert(buf.end(),key.begin(),key.end());
    buf.push_back(32);buf.insert(buf.end(),value.begin(),value.end());current=digest(buf.data(),buf.size(),m);
    unsigned limit=8193;
    while(pos<proof.n){
        U bit=natural(proof,pos);test(bit<limit&&bit<8192&&bit_at(key,bit)==bit_at(q.key,bit),"invalid genuine VIndex path");
        Hash other=hash_at(proof,pos);pos+=32;limit=unsigned(bit);buf.clear();buf.push_back(1);var(buf,bit);
        auto& a=bit_at(key,bit)?other:current;auto& b=bit_at(key,bit)?current:other;
        buf.insert(buf.end(),a.begin(),a.end());buf.insert(buf.end(),b.begin(),b.end());
        current=digest(buf.data(),buf.size(),m);
    }
    test(current==root,"old Patricia proof does not match the pinned root");
}
int main(int argc,char** argv)try{
    if(argc!=7){std::cerr<<"folder mode requests measurements answers|- verifier-input|-\n";return 2;}
    std::string base=argv[1],mode=argv[2];auto start=Clock::now();Scratch w;
    std::unique_ptr<Producer> producer;std::unique_ptr<Verifier> verifier;std::unique_ptr<File> feed,pins;
    std::unique_ptr<OriginalFiles> original;
    std::unique_ptr<PointArchive> point_only;
    if(mode=="verify-radix"||mode=="verify-point"){verifier=std::make_unique<Verifier>(base+"/pins");feed=std::make_unique<File>(argv[6]);}
    else if(mode=="verify-vindex"){pins=std::make_unique<File>(base+"/pins");feed=std::make_unique<File>(argv[6]);}
    else if(mode=="raw-vindex")original=std::make_unique<OriginalFiles>(argv[6]);
    else if(mode.starts_with("vpoint-"))point_only=std::make_unique<PointArchive>(base,argv[6],mode);
    else producer=std::make_unique<Producer>(base,mode);
    U init=delta(start),pos=0;Questions qs(argv[3]);std::ofstream work(argv[4],std::ios::binary),reply;
    if(std::string_view(argv[5])!="-")reply.open(argv[5],std::ios::binary);
    test(work.good()&&(std::string_view(argv[5])=="-"||reply.good()),"cannot open native outputs");
    for(auto q:qs.items){
        Metric m;Region bytes{};Hash root{},value{};bool found=false;
        if(feed){
            auto r=feed->bytes;
            if(pins){
                root=hash_at(r,pos);pos+=32;found=*r.at(pos++,1);
                if(found){value=hash_at(r,pos);pos+=32+24;}
            }
            U len=be(r.at(pos,4),4);pos+=4;bytes=r.cut(pos,len);pos+=len;
        }
        OldReply old_reply{};auto wall=Clock::now();U before=cpu();
        if(producer)producer->prove(q,w,m);
        else if(original){test(!q.has_slot,"unexpected VIndex result hint");old_reply=original->lookup(q,w.wire,m);}
        else if(point_only){test(!q.has_slot,"unexpected VIndex result hint");old_reply=point_only->lookup(q,w.wire,m);}
        else if(verifier)verifier->check(q,bytes,w,m,mode=="verify-point");
        else{
            test(!q.has_slot,"unexpected VIndex result hint");
            test(root==hash_at(pins->bytes,12+72*q.epoch+40),"unlicensed original VIndex root");
            check_vindex(q,bytes,root,found,value,m,w.wire);
        }
        U taken=cpu()-before,lat=delta(wall);U size=producer||original||point_only?w.wire.size():bytes.n;
        for(U x:{taken,lat,m.hops,m.sha,m.blocks,m.ordinals,m.rank,m.select,m.stored,size})output(work,x,8);
        if(reply.is_open()){
            if(original||point_only)old_wire(reply,old_reply,w.wire);else send(reply,w.wire);
        }
    }
    if(feed)test(pos==feed->bytes.n,"unconsumed verifier inputs");
    rusage info{};getrusage(RUSAGE_SELF,&info);
    U highwater=0;std::ifstream status("/proc/self/status");std::string line;
    while(std::getline(status,line))if(line.starts_with("VmHWM:")){highwater=std::stoull(line.substr(6));break;}
    U extra=point_only?point_only->scratch():(original?original->scratch():0);
    U prepared=point_only?point_only->ram():(producer?producer->prepared_bytes():(verifier?verifier->prepared_bytes():0));
    std::cout<<init<<' '<<w.footprint()+extra<<' '<<prepared<<' '<<info.ru_maxrss
             <<' '<<info.ru_minflt<<' '<<info.ru_majflt<<' '<<highwater<<'\n';return 0;
}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}
