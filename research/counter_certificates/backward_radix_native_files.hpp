// Read the actual BRBANK01, BRLIT001 and BRWAV001 files with no private oracle.
#pragma once
#include "vindex_native_lifetime_reader.hpp"
#include <immintrin.h>
#include <memory>
#include <optional>

namespace backward {
using namespace lifetime;
using Bytes = std::vector<Byte>;

inline void magic(Region r, std::string_view tag) {
    test(!std::memcmp(r.at(0,tag.size()),tag.data(),tag.size()),"unknown historical file");
}
inline U low_mask(unsigned n) { return n==64?~U(0):(U(1)<<n)-1; }
inline unsigned bwidth(U v) {return unsigned(std::bit_width(v));}
inline unsigned address_bytes(U v){return std::max(1u,(bwidth(v)+7)/8);}
struct Metric {
    U hops=0,sha=0,blocks=0,ordinals=0,rank=0,select=0,stored=0;
};
struct WaveRange {U group,lo,hi;};
struct Level {unsigned z,b,n,base,leaf;};
struct DirFork {unsigned left,right,ref,start,end;};
struct Layout {
    std::vector<Level> levels;
    std::vector<DirFork> dir;
    std::vector<std::vector<unsigned>> paths;
    unsigned terms=0,leaf_count=0,root=0;
    explicit Layout(unsigned bits) {
        for(unsigned z=0;z<bits;){
            unsigned b=bwidth(z+1),n=1u<<b;
            levels.push_back({z,b,n,terms,leaf_count});
            terms+=n-1;leaf_count+=n;z+=b;
        }
        paths.resize(levels.size());
        root=column(0,unsigned(levels.size()));
    }
    unsigned column(unsigned start,unsigned n){
        if(n==1)return levels[start].base;
        unsigned k=std::bit_floor(n-1);
        auto left=column(start,k),right=column(start+k,n-k),ref=terms++;
        dir.push_back({left,right,ref,start,start+n});
        for(unsigned i=start;i<start+k;++i)paths[i].push_back(right);
        for(unsigned i=start+k;i<start+n;++i)paths[i].push_back(left);
        return ref;
    }
    unsigned divergence(U slot,U target) const{
        unsigned bit=bwidth(slot^target)-1;
        for(unsigned i=0;i<levels.size();++i)
            if(bit<levels[i].z+levels[i].b)return i;
        throw std::runtime_error("unrepresentable historical slot");
    }
    U buffers()const{
        U n=levels.capacity()*sizeof(Level)+dir.capacity()*sizeof(DirFork)+paths.capacity()*sizeof(paths[0]);
        for(const auto& path:paths)n+=path.capacity()*sizeof(unsigned);
        return n;
    }
};
inline unsigned digit(U slot,const Level& l){return unsigned((slot>>l.z)&(l.n-1));}
inline U parent_prefix(U slot,const Level& l){return l.z+l.b>=64?0:slot>>(l.z+l.b);}
inline unsigned valid(U slots,U slot,const Level& l){
    U base=parent_prefix(slot,l)*l.n;
    return unsigned(std::min<U>(l.n,((slots-1)>>l.z)+1-base));
}
class Bank {
    File f;bool roots_only;
public:
    U n;
    explicit Bank(const std::string& path):f(path){
        auto r=f.bytes;roots_only=!std::memcmp(r.at(0,8),"RdOnly01",8);
        if(!roots_only)magic(r,"BRBANK01");
        n=be(r.at(8,8),8);test(n && r.n==16+(roots_only?32:64)*n,"invalid digest planes");
    }
    Hash root(U i)const{test(i && i<=n,"bad row digest index");return hash_at(f.bytes,16+32*(i-1));}
    Hash body(U i)const{test(!roots_only&&i&&i<=n,"bad row body index");return hash_at(f.bytes,16+32*(n+i-1));}
};
class Coords {
    File f;unsigned a;U n;
public:
    Coords(const std::string& p,U size):f(p){
        auto r=f.bytes;magic(r,"RdCoord1");n=be(r.at(8,8),8);a=*r.at(16,1);
        test(n==size&&a>0&&a<=8&&r.n==17+2*a*n,"wrong coordinates");
    }
    std::pair<U,U> row(U i)const{
        const auto* p=f.bytes.at(17+2*a*(i-1),2*a);
        return {le(p,a),le(p+a,a)};
    }
};
struct LiteralRow {
    Region body{},mask{},packed{};unsigned mode=0,bits=0;
    U seq=0,slot=0;const Layout* layout=nullptr;
    std::array<unsigned,65> offsets{},limits{};
    unsigned flat=0;
    U at(unsigned j,unsigned child) const {
        const auto& l=layout->levels[j];auto own=digit(slot,l);
        if(!mode||child==own||child>=limits[j])return 0;
        unsigned pos=offsets[j]+child-(child>own);
        if(mode==2||mode==4){
            if(!(mask.at(pos/8,1)[0]&(1u<<(pos%8))))return 0;
            pos=ones(mask.p,pos);
        }
        U v=field(packed,pos,bits);
        return !v||mode<=2?v:seq-v;
    }
};
class Literal {
    File file;U n,base;unsigned a;
public:
    Literal(const std::string& p,U count):file(p) {
        auto r=file.bytes;magic(r,"BRLIT001");n=be(r.at(9,8),8);a=*r.at(17,1);
        test(*r.at(8,1)==1&&n==count&&a>0&&a<=8,"invalid explicit table");
        base=18+(n+1)*a;test(base+le(r.at(18+n*a,a),a)==r.n,"explicit file length");
    }
    LiteralRow row(U i,U y,U slots,const Layout& layout)const{
        auto r=file.bytes;auto off=r.at(18+(i-1)*a,2*a);
        U start=le(off,a),end=le(off+a,a);
        LiteralRow v;v.body=r.cut(base+start,end-start);
        v.mode=*v.body.at(0,1);v.seq=i;v.slot=y;v.layout=&layout;
        if(!v.mode)return v;
        test(v.mode<=4,"bad explicit codec");v.bits=*v.body.at(1,1);
        for(unsigned j=0;j<layout.levels.size();++j){
            v.offsets[j]=v.flat;v.limits[j]=valid(slots,y,layout.levels[j]);v.flat+=v.limits[j]-1;
        }
        U bytes=(v.mode==2||v.mode==4)?(v.flat+7)/8:0;
        v.mask=v.body.cut(2,bytes);v.packed=v.body.cut(2+bytes,v.body.n-2-bytes);
        return v;
    }
};
class Full {
    File index,words;Region handles,offsets;unsigned oa,hw;U n;
public:
    Full(const std::string& dir,U count):index(dir+"/full-index"),words(dir+"/full-words"){
        auto r=index.bytes;magic(r,"RdHIdx01");n=be(r.at(8,8),8);
        U hashes=be(r.at(16,8),8);oa=*r.at(24,1);hw=*r.at(25,1);
        test(n==count&&hashes*32==words.bytes.n&&oa>0&&oa<=8&&hw>0&&hw<=64,"wrong deduplicated full bank");
        offsets=r.cut(26,(n+1)*oa);handles=r.cut(26+offsets.n,r.n-26-offsets.n);
        test((le(offsets.at(n*oa,oa),oa)*hw+7)/8==handles.n,"bad full addressing");
    }
    U row(U i)const{return le(offsets.at((i-1)*oa,oa),oa);}
    Hash get(U first,unsigned ref)const{return hash_at(words.bytes,32*field(handles,first+ref,hw));}
};
inline unsigned select64(U bits,unsigned k){
    test(k<unsigned(std::popcount(bits)),"invalid bit selection");
#ifdef __BMI2__
    return std::countr_zero(_pdep_u64(U(1)<<k,bits));
#else
    while(k--)bits&=bits-1;
    return std::countr_zero(bits);
#endif
}
class Wave {
    File file;U n,step,blocks,dirbytes,planebytes,stride,slots;unsigned height,a;
    struct Plane {Region counts,data;U zeros;};
    std::vector<Plane> planes;
    U boundary(const Plane& p,U j)const{return le(p.counts.at(j*a,a),a);}
    U one(unsigned level,U end,Metric& m)const {
        ++m.rank;const auto& p=planes[level];
        if(!end)return 0;
        if(end==n)return n-p.zeros;
        U j=end/step;unsigned rest=end%step;
        return boundary(p,j)+ones(p.data.at(j*(step/8),(rest+7)/8),rest);
    }
    U select(unsigned level,bool bit,U k,Metric& m)const {
        ++m.select;const auto& p=planes[level];U lo=0,hi=blocks;
        while(hi-lo>1){
            U mid=(lo+hi)/2;auto v=boundary(p,mid);
            U count=bit?v:mid*step-v;
            if(count<k)lo=mid;else hi=mid;
        }
        U at=lo*step, prior=boundary(p,lo);
        unsigned need=unsigned(k-(bit?prior:at-prior)-1);
        for(U i=at;i<std::min(n,at+step);i+=64){
            unsigned len=unsigned(std::min<U>(64,n-i));
            U mask=le(p.data.at(i/8,(len+7)/8),(len+7)/8);
            if(!bit)mask=(~mask)&low_mask(len);
            unsigned count=std::popcount(mask);
            if(need<count)return i+select64(mask,need);
            need-=count;
        }
        throw std::runtime_error("wavelet select outside block");
    }
    U original(U pos,unsigned depth,U prefix,Metric& m)const {
        for(unsigned level=depth;level-->0;){
            bool b=(prefix>>(depth-1-level))&1;
            pos=select(level,b,pos-(b?planes[level].zeros:0)+1,m);
        }
        return pos+1;
    }
public:
    Wave(const std::string& path,U count):file(path){
        auto r=file.bytes;magic(r,"BRWAV001");test(*r.at(8,1)==1,"unknown slot profile");
        unsigned w=*r.at(10,1);test(w>=2&&w<=64,"invalid wavelet address width");
        n=be(r.at(11,8),8);slots=be(r.at(19,8),8);test(n==count&&slots>0,"wrong wavelet count");
        a=address_bytes(n);height=bwidth(slots-1);step=((4*w+7)/8)*8;blocks=(n+step-1)/step;
        dirbytes=(blocks+1)*a;planebytes=(n+7)/8;stride=dirbytes+planebytes;
        test(r.n==27+height*stride,"incorrect wavelet bytes");
        for(unsigned z=0;z<height;++z){
            auto c=r.cut(27+z*stride,dirbytes),d=r.cut(27+z*stride+dirbytes,planebytes);
            planes.push_back({c,d,n-le(c.at(blocks*a,a),a)});
        }
    }
    U buffers()const{return planes.capacity()*sizeof(Plane);}
    U previous(U through,unsigned z,U prefix,Metric& m)const {
        test(through<=n,"unknown historical wavelet extent");
        if(z>=height)return prefix?0:through;
        unsigned depth=height-z;
        if(bwidth(prefix)>depth)return 0;
        U lo=0,hi=through;
        for(unsigned i=0;i<depth && lo<hi;++i){
            U a=one(i,lo,m),b=one(i,hi,m);
            if((prefix>>(depth-1-i))&1){lo=planes[i].zeros+a;hi=planes[i].zeros+b;}
            else{lo-=a;hi-=b;}
        }
        return lo<hi?original(hi-1,depth,prefix,m):0;
    }
    std::pair<U,U> row(U i,Metric& m)const {
        U here=i-1,lo=0,hi=i,slot=0,largest=0;
        for(unsigned lev=0;lev<height;++lev){
            auto& p=planes[lev];bool b=p.data.at(here/8,1)[0]&(1u<<(here%8));
            U before=one(lev,here,m);
            here=b?p.zeros+before:here-before;slot=2*slot+b;
            U x=one(lev,lo,m),y=one(lev,hi,m);
            if(x<y){largest=2*largest+1;lo=p.zeros+x;hi=p.zeros+y;}
            else{largest*=2;lo-=x;hi-=y;}
        }
        return {slot,largest+1};
    }
    void lookup(U seq,U y,const Layout& l,std::vector<U>& ids,std::vector<WaveRange>& parts,
                std::vector<WaveRange>& next,Metric& m)const {
        WaveRange current{0,0,seq-1};std::fill(ids.begin(),ids.end(),0);
        for(unsigned j=unsigned(l.levels.size());j-->0;){
            auto g=l.levels[j];if(current.lo==current.hi||g.z>=height)break;
            parts.clear();parts.push_back(current);
            for(unsigned depth=height-std::min(height,g.z+g.b);depth<height-g.z;++depth){
                next.clear();U zeros=planes[depth].zeros;
                for(auto [prefix,lo,hi]:parts){
                    U x=one(depth,lo,m),z=one(depth,hi,m);
                    if(lo-x<hi-z)next.push_back({2*prefix,lo-x,hi-z});
                    if(x<z)next.push_back({2*prefix+1,zeros+x,zeros+z});
                }
                parts.swap(next);
            }
            current={0,0,0};U own=y>>g.z;
            for(auto r:parts){
                if(r.group==own)current=r;
                else ids[g.leaf+(r.group&(g.n-1))]=original(r.hi-1,height-g.z,r.group,m);
            }
        }
    }
};
class Names {
    File file;std::vector<std::string_view> words,inverse;std::vector<U> slots,minimum;size_t base=1;
    int last(size_t x,size_t a,size_t b,size_t end,U cap)const{
        if(a>=end||minimum[x]>=cap)return -1;
        if(b-a==1)return int(a);
        size_t mid=(a+b)/2;int right=last(2*x+1,mid,b,end,cap);
        return right>=0?right:last(2*x,a,mid,end,cap);
    }
public:
    explicit Names(const std::string& path):file(path){
        auto r=file.bytes;magic(r,"RdName01");U n=be(r.at(8,8),8),p=16;
        words.reserve(n);slots.reserve(n);inverse.resize(n+1);
        for(U i=0;i<n;++i){
            U id=be(r.at(p,8),8),size=be(r.at(p+8,2),2);p+=10;
            auto text=std::string_view(reinterpret_cast<const char*>(r.at(p,size)),size);p+=size;
            test(id&&id<=n&&inverse[id].empty()&&(i==0||words.back()<text),"unordered source names");
            words.push_back(text);slots.push_back(id);inverse[id]=text;
        }
        test(p==r.n,"trailing source names");base=std::bit_ceil(std::max<size_t>(1,n));
        minimum.assign(2*base,UINT64_MAX);
        std::copy(slots.begin(),slots.end(),minimum.begin()+base);
        for(size_t i=base;i-->1;)minimum[i]=std::min(minimum[2*i],minimum[2*i+1]);
    }
    U predecessor(std::string_view key,U cap)const{
        size_t end=std::upper_bound(words.begin(),words.end(),key)-words.begin();
        int i=last(1,0,base,end,cap);return i<0?0:slots[i];
    }
    std::optional<std::string_view> name(U slot)const {
        test(slot<inverse.size(),"unnamed slot");
        return slot?std::optional(inverse[slot]):std::nullopt;
    }
    U ram()const{return (words.capacity()+inverse.capacity())*sizeof(words[0])+(slots.capacity()+minimum.capacity())*sizeof(U);}
};
struct Body {
    std::optional<std::string_view> name,successor;
    U count;
    Hash post;
};
class Values {
    File file;unsigned a,b,bits=0;U n;bool lean;Region scalars{},ids{},pool{};
public:
    Values(const std::string& path,U rows):file(path){
        auto r=file.bytes;lean=!std::memcmp(r.at(0,8),"RdVal002",8);if(!lean)magic(r,"RdVal001");
        n=be(r.at(8,8),8);a=*r.at(16,1);b=*r.at(17,1);
        test(n==rows&&a&&a<=8&&b&&b<=8,"wrong original value plane");
        if(!lean){test(r.n==18+n*(a+b+32),"invalid interleaved value bytes");return;}
        U unique=be(r.at(18,8),8);bits=*r.at(26,1);test(bits<=64&&unique<=n,"bad indexed POST roots");
        scalars=r.cut(27,n*(a+b));U start=27+scalars.n;
        ids=r.cut(start,(bits*n+7)/8);pool=r.cut(start+ids.n,32*unique);
        test(start+ids.n+pool.n==r.n,"bad indexed value bounds");
    }
    Body read(U seq,U slot,const Names& names)const{
        auto r=lean?scalars.cut((seq-1)*(a+b),a+b):file.bytes.cut(18+(seq-1)*(a+b+32),a+b+32);
        Hash post=lean?hash_at(pool,32*(bits?field(ids,seq-1,bits):seq-1)):hash_at(r,a+b);
        return {names.name(slot),names.name(le(r.at(0,a),a)),le(r.at(a,b),b),post};
    }
};
}
