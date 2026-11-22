"""A detachable archive of old sorted-page pointers and selected native hashes, sharing one original raw store."""

from hashlib import sha256
import zstandard

from compact_manifest_projection import natural
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
from snapshot_hash_archive import Head,Page,Snapshot,Versions,occurrence
from vindex_history import digest,uint


def _nums(seq):
    return b''.join(varint(x) for x in seq)


def _cell(a,n):
    return a*5+n


def save(archive):
    labels=sorted({k for k,p in archive.terms})
    numbers={k:i for i,k in enumerate(labels)}
    tuples=sorted(archive.terms,key=lambda key:(key[1],key[0]))
    ids={k:i for i,k in enumerate(tuples)}
    tag=b'BHdisk03' if archive.levels is not None else b'BHdisk02' if archive.budget is not None else b'BHdisk01'
    meta=bytearray(tag+_nums((archive.stride,archive.top_level)))
    if archive.budget is not None:
        meta.extend(varint(archive.budget))
    if archive.levels is not None:
        meta.extend(varint(len(archive.levels))+_nums(sorted(archive.levels)))
    meta.extend(varint(len(labels)))
    meta.extend(b''.join(k.to_bytes(32,'big') for k in labels))
    meta.extend(varint(len(tuples)))
    last=0
    for k,p in tuples:
        meta.extend(_nums((numbers[k],p-last)))
        last=p
    heads=archive.heads
    meta.extend(varint(len(heads)))
    for h in heads:
        meta.extend(_nums((h.size,h.count,h.page))+h.digest)
    meta.extend(varint(len(archive.history)))
    topology_start=len(meta)
    for hist in archive.history:
        previous=0
        meta.extend(_nums((hist.values[0].level,len(hist.dates))))
        for epoch,p in zip(hist.dates,hist.values,strict=True):
            meta.extend(_nums((epoch-previous,len(p.slots))))
            previous=epoch
            if p.level:
                meta.extend(_nums(p.slots))
                meta.extend(_nums(ids[k] for k in p.separators))
            else:
                meta.extend(_nums(ids[k] for k in p.slots))
    topology_bytes=len(meta)-topology_start
    index={}
    raw=bytearray()
    for hist in archive.samples:
        meta.extend(varint(len(hist.dates)))
        previous=0
        old={}
        for epoch,cells in zip(hist.dates,hist.values,strict=True):
            current={_cell(a,n):item for (a,n),item in cells.items()}
            erase=sorted(old.keys()-current.keys())
            set_=[(j,x) for j,x in sorted(current.items()) if old.get(j)!=x]
            meta.extend(_nums((epoch-previous,len(erase),*erase,len(set_))))
            previous=epoch
            for cell,(count,h) in set_:
                if h not in index:
                    index[h]=len(index)
                    raw.extend(h)
                meta.extend(_nums((cell,count,index[h])))
            old=current
    packed=zstandard.ZstdCompressor(level=3).compress(meta)
    result=b'BHfiles1'+len(packed).to_bytes(8,'big')+packed+raw
    return result,dict(archive_bytes=len(result),metadata_bytes=len(meta),packed_metadata=len(packed),
                       unique_digest_bytes=len(raw),topology_encoding=topology_bytes,term_rows=len(tuples))


class Restored:
    def snapshot(self,epoch):
        require(uint(epoch) and epoch<len(self.heads),"unknown stored historical root")
        return Snapshot(self,epoch)


def load(wire,records,approved_digest):
    """The storage file has a local custody pin; answers still check against the caller's authentic published root."""
    require(digest(approved_digest) and type(wire) is bytes and sha256(wire).digest()==approved_digest,
            "changed sorted-page storage file")
    r=Reader(wire)
    require(r.take(8)==b'BHfiles1',"wrong source archive format")
    packed=r.take(r.number(8))
    require((len(r.data)-r.at)%32==0,"truncated native hash pool")
    hashes=tuple(r.take(32) for _ in range((len(r.data)-r.at)//32))
    r.done()
    s=Reader(zstandard.ZstdDecompressor().decompress(packed))
    tag=s.take(8)
    require(tag in (b'BHdisk01',b'BHdisk02',b'BHdisk03'),"unknown sorted-page archive")
    result=Restored()
    result.stride,result.top_level=natural(s),natural(s)
    result.budget=natural(s) if tag==b'BHdisk02' else None
    result.levels=frozenset(natural(s) for _ in range(natural(s))) if tag==b'BHdisk03' else None
    require(result.stride>0,"zero archive stride")
    keys=[s.number(32) for _ in range(natural(s))]
    require(keys==sorted(set(keys)),"changed key table")
    terms=[]
    result.terms={}
    result.raw_hashes={}
    position=0
    for _ in range(natural(s)):
        idx=natural(s)
        position+=natural(s)
        require(idx<len(keys) and position<len(records),"source tuple outside restored corpus")
        k=keys[idx]
        if position not in result.raw_hashes:
            result.raw_hashes[position]=TreeHash.leaf(records[position])
        require((k,position) not in result.terms,"duplicate source tuple")
        result.terms[k,position]=occurrence(k,position,result.raw_hashes[position])
        terms.append((k,position))
    result.heads=[]
    for _ in range(natural(s)):
        size,n,page=natural(s),natural(s),natural(s)
        result.heads.append(Head(size,n,s.take(32),page))
    n_pages=natural(s)
    result.history=[]
    for _ in range(n_pages):
        h=Versions()
        level,events=natural(s),natural(s)
        epoch=0
        for _ in range(events):
            epoch+=natural(s)
            count=natural(s)
            require(count<=4 and epoch<len(result.heads),"invalid page version")
            slots=[natural(s) for _ in range(count)]
            if level:
                require(count>=2 and all(j<n_pages for j in slots),"invalid old branch children")
                seps=tuple(terms[natural(s)] for _ in range(count-1))
                p=Page(level,tuple(slots),seps)
            else:
                p=Page(0,tuple(terms[j] for j in slots))
            h.save(epoch,p)
        result.history.append(h)
    result.samples=[]
    for _ in range(n_pages):
        h=Versions()
        epoch=0
        cells={}
        for _ in range(natural(s)):
            epoch+=natural(s)
            require(epoch<len(result.heads),"unknown cached source view")
            for _ in range(natural(s)):
                del cells[divmod(natural(s),5)]
            for _ in range(natural(s)):
                key=divmod(natural(s),5)
                count,idx=natural(s),natural(s)
                require(idx<len(hashes),"missing native digest")
                cells[key]=count,hashes[idx]
            h.save(epoch,cells.copy())
        result.samples.append(h)
    s.done()
    return result
