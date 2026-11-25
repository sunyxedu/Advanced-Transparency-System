// Reader for the existing VDmeta01 / VDrank01 / VDlives1 files.
#pragma once
#include <algorithm>
#include <array>
#include <bit>
#include <cerrno>
#include <cstdint>
#include <cstring>
#include <fcntl.h>
#include <stdexcept>
#include <string>
#include <string_view>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_map>
#include <vector>

namespace lifetime {
using U = std::uint64_t;
using Byte = unsigned char;
using Hash = std::array<Byte,32>;
inline void test(bool ok,const char* msg) { if (!ok) throw std::runtime_error(msg); }
inline U be(const Byte* p,unsigned n) {
    U v=0; for(unsigned i=0;i<n;++i)v=(v<<8)|p[i]; return v;
}
inline U le(const Byte* p,unsigned n) {
    U v=0;for(unsigned i=0;i<n;++i)v|=U(p[i])<<(8*i);return v;
}
struct Region {
    const Byte* p=nullptr; size_t n=0;
    const Byte* at(size_t i,size_t length) const {
        test(i<=n && length<=n-i,"read outside historical file");
        return p+i;
    }
    Region cut(size_t i,size_t length) const {return {at(i,length),length};}
};
class File {
    int fd=-1;
public:
    Region bytes;
    explicit File(const std::string& path) {
        fd=open(path.c_str(),O_RDONLY);
        if(fd<0)throw std::runtime_error("cannot open "+path);
        struct stat st{};test(!fstat(fd,&st) && st.st_size>=0,"invalid native file");
        bytes.n=static_cast<size_t>(st.st_size);
        if(bytes.n) {
            void* mapped=mmap(nullptr,bytes.n,PROT_READ,MAP_PRIVATE,fd,0);
            test(mapped!=MAP_FAILED,"mmap failed");bytes.p=static_cast<const Byte*>(mapped);
        }
    }
    File(const File&)=delete;
    File& operator=(const File&)=delete;
    ~File(){if(bytes.n)munmap(const_cast<Byte*>(bytes.p),bytes.n);if(fd>=0)close(fd);}
};
inline Hash hash_at(Region r,U at){
    Hash d;std::memcpy(d.data(),r.at(at,d.size()),d.size());return d;
}

class Header {
    Region raw;size_t cur=0;
public:
    explicit Header(Region bytes):raw(bytes){}
    unsigned peek()const{return *raw.at(cur,1);}
    U arg(unsigned major) {
        unsigned b=peek();++cur;
        test((b>>5)==major,"incorrect table header CBOR type");
        unsigned v=b&31;
        if(v<24)return v;
        test(v<=27,"indefinite descriptor is not supported");
        unsigned w=1u<<(v-24);U x=be(raw.at(cur,w),w);cur+=w;return x;
    }
    Region str(unsigned major){auto n=arg(major);Region r=raw.cut(cur,n);cur+=n;return r;}
    bool boolean(){unsigned b=peek();test(b==244||b==245,"expected table configuration boolean");++cur;return b==245;}
    bool done()const{return cur==raw.n;}
};

struct Table {Region raw{};std::vector<U> info;};
class Sections {
public:
    File file;Hash identity{};std::vector<U> config;std::unordered_map<std::string,Table> tables;
    Sections(std::string path,std::string_view magic):file(path) {
        auto raw=file.bytes;
        test(raw.n>=12 && magic.size()==8 && !std::memcmp(raw.at(0,8),magic.data(),8),"incorrect file magic");
        U n=be(raw.at(raw.n-4,4),4);
        test(n<=raw.n-12 && n<=16384,"invalid header length");
        auto end=raw.n-4-n;
        Header c(raw.cut(end,n));
        test(c.arg(4)==2,"incorrect historical header");U fields=c.arg(4);
        Region id=c.str(2);test(id.n==32 && fields>0 && fields<10,"incorrect source identity");
        identity=hash_at(id,0);
        for(U i=1;i<fields;++i)config.push_back((c.peek()>>5)==0 ? c.arg(0) : U(c.boolean()));
        U count=c.arg(5);
        while(count--) {
            auto k=c.str(3);U length=c.arg(4);test(length>=2 && length<=8,"invalid section");
            U start=c.arg(0),size=c.arg(0);test(start>=8 && start<=end && size<=end-start,"invalid bounds");
            Table table{raw.cut(start,size),{}};
            for(U j=2;j<length;++j)table.info.push_back(c.arg(0));
            std::string key(reinterpret_cast<const char*>(k.p),k.n);
            test(tables.emplace(std::move(key),std::move(table)).second,"duplicate section");
        }
        test(c.done(),"surplus header bytes");
    }
    const Table& get(const char* key)const {
        auto it=tables.find(key);test(it!=tables.end(),"missing section");return it->second;
    }
};

inline U field(Region data,U index,unsigned w) {
    if (!w)return 0;
    test(w<=64,"unsupported coordinate width");
    U bit=index*w;size_t offset=bit/8;unsigned shift=bit%8;
    unsigned required=(w+shift+7)/8;const Byte* p=data.at(offset,required);
    U low=0;
    if(data.n-offset>=8)std::memcpy(&low,p,8);else low=le(p,std::min(required,8u));
    U v=low>>shift;if(required>8)v|=U(p[8])<<(64-shift);
    return w==64 ? v : v&((U(1)<<w)-1);
}
struct Packed {
    Region data;U count;unsigned width;
    explicit Packed(const Table& t):data(t.raw),count(t.info.at(0)),width(t.info.at(1)) {
        test(width<=64 && (count*width+7)/8==data.n,"invalid numeric bit plane");
    }
    U at(U i)const{test(i<count,"invalid packed index");return field(data,i,width);}
};
inline unsigned ones(const Byte* p,unsigned n) {
    unsigned result=0;
    for(;n>=64;n-=64,p+=8){U x;std::memcpy(&x,p,8);result+=std::popcount(x);}
    if(n)result+=std::popcount(le(p,(n+7)/8)&((U(1)<<n)-1));
    return result;
}
struct Rank {
    Region data;U count;unsigned counter,mask;
    explicit Rank(const Table& t):data(t.raw),count(t.info.at(0)),counter(t.info.at(1)),mask(t.info.at(2)) {
        test(counter>0 && counter<=8 && mask>0 && mask<=64 && (count+8*mask-1)/(8*mask)*(counter+mask)==data.n,
             "bad rank plane");
    }
    const Byte* block(U i,unsigned& bit)const {
        test(i<count,"invalid rank index");unsigned extent=8*mask;
        bit=i%extent;return data.at((i/extent)*(counter+mask),counter+mask);
    }
    U inclusive(U i)const{
        unsigned bit;auto p=block(i,bit);return le(p,counter)+ones(p+counter,bit+1);
    }
    bool selected(U i,U& ordinal)const{
        unsigned bit;auto p=block(i,bit);
        if(!(p[counter+bit/8]&(1<<(bit%8))))return false;
        ordinal=le(p,counter)+ones(p+counter,bit);return true;
    }
};

class Routes {
    Region clock,bias[2];U rows,total;unsigned w,counter,block;U bmask;size_t stride;
public:
    explicit Routes(const Table& t) {
        auto data=t.raw;
        test(data.n>=40 && !std::memcmp(data.at(0,8),"RKCLK001",8),"expected global rank routing");
        rows=be(data.at(8,8),8);total=be(data.at(16,8),8);
        auto left=be(data.at(24,8),8),right=be(data.at(32,8),8);
        test(total>0 && rows<=total,"invalid routing size");
        w=std::max(1u,unsigned(std::bit_width(total-1)));
        unsigned r=std::bit_width(rows);
        test(w<63 && r<63,"invalid routing counter");
        counter=std::max(1u,(r+7)/8);block=std::bit_ceil(std::max(64u,8*std::max(w,r)));
        bmask=(U(1)<<w)-1;stride=4*counter+block/2;
        size_t ck=rows/block*stride;
        if(rows%block)ck+=4*counter+4*((rows%block+7)/8);
        clock=data.cut(40,ck);size_t at=40+ck;
        bias[0]=data.cut(at,(left*w+7)/8);at+=bias[0].n;
        bias[1]=data.cut(at,(right*w+7)/8);at+=bias[1].n;
        test(at==data.n,"unexpected rank routing byte count");
    }
    std::array<unsigned,2> children(U id)const{
        test(id<rows,"invalid fork handle");
        U begin=id/block*block;unsigned j=id-begin;
        unsigned mask=(std::min<U>(block,rows-begin)+7)/8;
        auto p=clock.at((begin/block)*stride,4*counter+4*mask);
        std::array<U,4> ranks;
        for(unsigned lane=0;lane<4;++lane)
            ranks[lane]=le(p+lane*counter,counter)+ones(p+4*counter+lane*mask,j+1);
        std::array<unsigned,2> result;
        for(unsigned s=0;s<2;++s){
            test(ranks[2*s+1]>0,"missing rank anchor");
            U child=(ranks[2*s]+field(bias[s],ranks[2*s+1]-1,w))&bmask;
            test(child<total && child<=UINT32_MAX,"invalid child");result[s]=child;
        }
        return result;
    }
};
}
