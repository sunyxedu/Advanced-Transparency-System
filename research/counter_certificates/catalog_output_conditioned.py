"""Price the same flat roots with single-suffix latest proofs and output-derived leaf digests."""

from compact_manifest_projection import natural
from external_prefix_caps import decode,encode
from monotone_graph import Reader
from ordered_catalog_receipt import query_packet,verify_query
from packed_digit_runs import require


def transcode(wire,key,lo,hi,*,originals,strip):
    tag,names,bits,flags,words=decode(wire)
    require(tag==b'CATcut01' and type(bits) is int and bits>=0 and len(flags)==(bits+7)//8,'invalid flat source cut')
    cur=Reader(words)
    out=bytearray()
    truth=iter(originals)
    for j in range(bits):
        if (flags[j//8]>>(j%8))&1:
            continue
        at=cur.at
        n=natural(cur)
        natural(cur)
        name_id,pos=natural(cur),natural(cur)
        require(name_id<len(names),'bad source key')
        if n>1:
            natural(cur)
            natural(cur)
        out.extend(words[at:cur.at])
        if n==1 and names[name_id]==key and lo<=pos<hi:
            value=next(truth,None)
            require(type(value) is bytes and len(value)==32,'missing genuine returned raw record')
            if strip:
                require(cur.take(32)==value,'different original leaf value')
            else:
                out.extend(value)
        else:
            out.extend(cur.take(32))
    cur.done()
    require(next(truth,None) is None,'unrequested original record')
    return encode([tag,names,bits,flags,bytes(out)])


def query(peaks,key,lo,hi,p,raw_digests):
    if lo==hi:
        return b''
    low=lo if p is None else p
    original=query_packet(peaks,key,low,hi,latest=False)
    return encode([b'CatOut01',p,transcode(original,key,low,hi,originals=raw_digests,strip=True)])


def read(pins,key,lo,hi,wire,*,latest,raw_digests):
    if lo==hi:
        require(not wire and not raw_digests,'unexpected empty window evidence')
        return []
    tag,p,cut=decode(wire)
    require(tag==b'CatOut01' and (p is None or latest and type(p) is int and lo<=p<hi),'unbound latest candidate')
    low=lo if p is None else p
    original=transcode(cut,key,low,hi,originals=raw_digests,strip=False)
    result=verify_query(pins,key,low,hi,original,latest=False)
    require(not latest or [i for i,_ in result]==([] if p is None else [p]),'incorrect latest record')
    return result
