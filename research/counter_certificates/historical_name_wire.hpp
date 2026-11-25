// Common SHA-256 and canonical CBOR grammar used by the independently pinned name benchmarks.
#pragma once
#include "backward_radix_native_files.hpp"
#include <chrono>
#include <ostream>
#include <openssl/sha.h>
#include <time.h>

namespace point_wire {
using namespace backward;
using Clock=std::chrono::steady_clock;
inline U cpu(){timespec t{};clock_gettime(CLOCK_THREAD_CPUTIME_ID,&t);return U(t.tv_sec)*1000000000+t.tv_nsec;}
inline U delta(Clock::time_point start){return std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now()-start).count();}
inline void big(Byte* p,U value,unsigned n){while(n){p[--n]=Byte(value);value>>=8;}}
inline void output(std::ostream& stream,U value,unsigned n){Byte p[8];big(p,value,n);stream.write(reinterpret_cast<const char*>(p),n);}
inline void send(std::ostream& stream,const Bytes& value){
    output(stream,value.size(),4);stream.write(reinterpret_cast<const char*>(value.data()),value.size());
}
inline Hash digest(const Byte* p,size_t size,Metric& m){
    SHA256_CTX ctx;Hash h;SHA256_Init(&ctx);SHA256_Update(&ctx,p,size);SHA256_Final(h.data(),&ctx);
    ++m.sha;m.blocks+=(size+9+63)/64;return h;
}
inline Hash pair_hash(const char* tag,const Hash& l,const Hash& r,Metric& m){
    Byte p[72];std::memcpy(p,tag,8);std::memcpy(p+8,l.data(),32);std::memcpy(p+40,r.data(),32);
    return digest(p,sizeof(p),m);
}
inline void head(Bytes& out,unsigned major,U n){
    if(n<24){out.push_back(Byte((major<<5)|n));return;}
    unsigned width=n<=255?1:(n<=65535?2:(n<=UINT32_MAX?4:8));
    out.push_back(Byte((major<<5)|unsigned(24+std::countr_zero(width))));
    size_t start=out.size();out.resize(start+width);big(out.data()+start,n,width);
}
inline void hash_field(Bytes& out,const Hash& h){out.push_back(0x58);out.push_back(32);out.insert(out.end(),h.begin(),h.end());}
inline void word_field(Bytes& out,const std::optional<std::string_view>& word){
    if(!word){out.push_back(0xf6);return;}
    head(out,2,word->size());out.insert(out.end(),word->begin(),word->end());
}
inline void named_header(Bytes& out,U slot,const Body& body){
    head(out,4,3);head(out,0,slot);head(out,4,4);word_field(out,body.name);word_field(out,body.successor);
    head(out,0,body.count);hash_field(out,body.post);
}
inline Hash body_digest(const Body& body,Bytes& buf,Metric& m){
    buf.clear();std::string_view tag="RdPay001";buf.insert(buf.end(),tag.begin(),tag.end());
    for(auto field:{body.name,body.successor}){
        Byte n[4];big(n,field?field->size():UINT32_MAX,4);buf.insert(buf.end(),n,n+4);
        if(field)buf.insert(buf.end(),field->begin(),field->end());
    }
    Byte count[8];big(count,body.count,8);buf.insert(buf.end(),count,count+8);
    buf.insert(buf.end(),body.post.begin(),body.post.end());return digest(buf.data(),buf.size(),m);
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
}
