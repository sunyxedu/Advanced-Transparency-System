"""Serve existing certified exact-cover trees from one wavelet permutation and their original sampled hashes."""

from hashlib import sha256
from types import SimpleNamespace
import zstandard

from compact_manifest_projection import natural
from cover_digest_store import OldTree, traversal
from covering_history import Band
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
from pascal_range_index import exact_height
from rank_page_cover import Directory
from shared_prefix_wavelet import Routing
from snapshot_hash_archive import occurrence,validate
from vindex_history import uint


def _parts(wire,tag):
    r=Reader(wire)
    require(r.take(8)==tag,'invalid snapshot archive format')
    meta=r.take(r.number(8))
    pool=r.take(len(r.data)-r.at)
    require(len(pool)%32==0,'incomplete digest pool')
    return Reader(zstandard.ZstdDecompressor().decompress(meta)),pool


def convert(file,terminal_size):
    """Replace only the existing occurrence table; the genuine native hash pool is copied verbatim."""
    require(uint(terminal_size),'invalid original horizon')
    r,pool=_parts(file,b'CVfile01')
    threshold=natural(r)
    dictionary=[r.number(32) for _ in range(natural(r))]
    require(all(k<l for k,l in zip(dictionary,dictionary[1:])),'invalid original route order')
    rows=[[] for _ in range(terminal_size)]
    for k in dictionary:
        p=0
        count=natural(r)
        require(count>0,'unused original route')
        for j in range(count):
            step=natural(r)
            require(step>0 or j==0,'duplicate original occurrence')
            p+=step
            require(p<terminal_size,'raw position exceeds terminal')
            rows[p].append(k)
    route=Routing.build(rows)
    tail=r.take(len(r.data)-r.at)
    meta=zstandard.ZstdCompressor(level=3).compress(varint(threshold)+varint(len(route))+route+tail)
    return b'CVwave01'+len(meta).to_bytes(8,'big')+meta+pool


def _schedule(routing):
    first=lower=previous=count=pos=0
    for i in range(routing.delimiter.n):
        if routing.delimiter.one(i):
            count+=1
        else:
            if previous!=count and (not previous or exact_height(previous)!=exact_height(count)):
                yield first,pos,lower,previous
                first,lower=pos+1,count
            previous=count
            pos+=1
    yield first,pos,lower,count


class _Leaves:
    def __init__(self,hashes):
        self.hashes=hashes
        self.calls=0

    def __getitem__(self,item):
        self.calls+=1
        k,p=item
        return occurrence(k,p,self.hashes[p])


class _AtRank:
    def __init__(self,routing,stop):
        self.routing,self.stop=routing,stop
        self.memo={}

    def __getitem__(self,i):
        value=self.memo.get(i)
        if value is None:
            k,_,p=self.routing.select_event(self.stop,i)
            value=self.memo[i]=k,p
        return value


class HistoricalLayout:
    def __init__(self,archive,band,reader,pool):
        self.archive,self.band,self.count=archive,band,band.count
        self.keys=_AtRank(archive.routing,band.size)
        # OldTree accepts an opaque index into the shared leaf store. Here that
        # index is the original (key, position) and is reconstructed on demand.
        self.indices=self.keys
        self.lookup={}
        for address in traversal(self.count,archive.threshold):
            j=natural(reader)
            require((j+1)*32<=len(pool),'missing original kept digest')
            self.lookup[address]=pool[32*j:32*(j+1)]

    def selected(self,queries,size,positive_only=False):
        need,outputs=set(),set()
        endpoints={}
        def rank(key,p):
            if (key,p) not in endpoints:
                endpoints[key,p]=self.archive.routing.lower_bound(size,key,p)
            return endpoints[key,p]
        for k,lo,hi,last in queries:
            validate(k,lo,hi,last,size)
            if lo==hi:
                require(not positive_only,'empty positive lookup')
                continue
            a,b=rank(k,lo),rank(k,hi)
            if positive_only:
                require(hi==lo+1 and b==a+1,'absent requested row')
                guards=()
            elif last:
                a=max(a,b-1)
                guards=(b-1,b)
            else:
                guards=(a-1,b)
            need.update(range(a,b))
            need.update(j for j in guards if 0<=j<self.count)
            outputs.update(self.keys[j][1] for j in range(a,b))
        return sorted(need),sorted(outputs)

    def prove(self,queries,raw,*,positive_only=False):
        self.keys.memo.clear()
        try:
            return OldTree.prove(self,queries,raw,positive_only=positive_only)
        finally:
            self.keys.memo.clear()


def load(file,records,pin,*,terminal_size):
    require(sha256(file).digest()==pin,'changed local snapshot archive')
    r,pool=_parts(file,b'CVwave01')
    threshold=natural(r)
    route=Routing(r.take(natural(r)))
    require(threshold>0 and route.n==terminal_size and terminal_size<=len(records),'wrong archive horizon')
    result=SimpleNamespace(threshold=threshold,routing=route,layouts=[],bands=[],stops=[],catalogue=Directory(TreeHash,True))
    # Both store formats price this same shared source hash table. Only the
    # wavelet mode pays to reconstruct an original (key,position) leaf on access.
    raw={}
    position=0
    for i in range(route.delimiter.n):
        if route.delimiter.one(i):
            if position not in raw:
                raw[position]=TreeHash.leaf(records[position])
        else:
            position+=1
    result.raw=raw
    result.leaves=_Leaves(raw)
    count=natural(r)
    for geometry in _schedule(route):
        band=Band.parse(r.take(64))
        require((band.first,band.size,band.lower,band.count)==geometry,'different historical cover geometry')
        result.catalogue.append_leaf(band.leaf())
        result.bands.append(band)
        result.stops.append(band.size)
        result.layouts.append(HistoricalLayout(result,band,r,pool))
    require(count==len(result.bands),'wrong number of original cover roots')
    r.done()
    return result
