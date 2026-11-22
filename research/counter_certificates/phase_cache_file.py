"""A compact detached phase archive sharing a single raw corpus with the original signed chronology."""

from hashlib import sha256
import zstandard

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as caps
from monotone_graph import Reader
from packed_digit_runs import require
from phase_range_cache_receiver import Cache


def numbers(*values):
    return b''.join(varint(v) for v in values)


def compact(wire,raw):
    tag,cutoff,heads,frames,stored=caps.decode(wire)
    require(tag==b'PHcache1','wrong original phase cache')
    routes=sorted({k for batch in frames for k,_,_ in batch})
    mapping={k:i for i,k in enumerate(routes)}
    meta=bytearray(numbers(cutoff,len(routes))+b''.join(routes)+varint(len(frames)))
    leaf={}
    for (end,count,digest),batch in zip(heads[1:],frames,strict=True):
        meta.extend(numbers(end,count)+digest+varint(len(batch)))
        previous=0
        for k,p,v in sorted(batch,key=lambda row:(row[1],row[0])):
            if p not in leaf:
                leaf[p]=TreeHash.leaf(raw[p])
            require(leaf[p]==v,'wrong retained source record')
            meta.extend(numbers(mapping[k],p-previous));previous=p
    records=[row for row in stored if row[4]>1]
    meta.extend(varint(len(records)))
    pool=bytearray();ids={}
    for final,lo,a,b,n,value in records:
        sparse=isinstance(value,list)
        meta.extend(numbers(final,lo,a,b,n,int(sparse)))
        values=value if sparse else [value]
        require(not sparse or len(value)==n-1,'incomplete fallback hash list')
        for v in values:
            if v not in ids:
                ids[v]=len(ids);pool.extend(v)
            meta+=varint(ids[v])
    z=zstandard.ZstdCompressor(level=3).compress(meta)
    return b'PHfile01'+len(z).to_bytes(8,'big')+z+pool


def restore(file,raw,pin):
    require(sha256(file).digest()==pin and len(file)>=16 and file[:8]==b'PHfile01','changed phase file')
    size=int.from_bytes(file[8:16],'big')
    require(size<=len(file)-16 and (len(file)-16-size)%32==0,'invalid stored digest pool')
    pool=file[16+size:]
    r=Reader(zstandard.ZstdDecompressor().decompress(file[16:16+size]))
    cutoff=natural(r)
    keys=[r.take(32) for _ in range(natural(r))]
    require(keys==sorted(set(keys)),'noncanonical route list')
    frames=[];heads=[[0,0,TreeHash.empty]];leaf={}
    for _ in range(natural(r)):
        end,count=natural(r),natural(r)
        h=r.take(32);n=natural(r)
        require(heads[-1][0]<end<=len(raw) and count==heads[-1][1]+n,'incorrect historical release')
        items=[];p=0;seen=set()
        for _ in range(n):
            key=natural(r);p+=natural(r)
            require(key<len(keys) and heads[-1][0]<=p<end and (key,p) not in seen,'invalid source tuple')
            if p not in leaf:
                leaf[p]=TreeHash.leaf(raw[p])
            items.append([keys[key],p,leaf[p]])
            seen.add((key,p))
        frames.append(items);heads.append([end,count,h])
    stored=[]
    for _ in range(natural(r)):
        addr=[natural(r) for _ in range(5)]
        sparse=natural(r);n=addr[-1]
        require(sparse<=1 and 1<n<=heads[-1][1] and n<=addr[0]<=heads[-1][1],'wrong historical cache cell')
        vals=[]
        for _ in range(n-1 if sparse else 1):
            index=natural(r);require((index+1)*32<=len(pool),'absent cache digest')
            vals.append(pool[index*32:(index+1)*32])
        stored.append([*addr,vals if sparse else vals[0]])
    r.done()
    result=Cache.__new__(Cache)
    result.install(cutoff,heads,frames,stored)
    return result
