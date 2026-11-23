"""Find one stale record with unweighted block sums and the application's pre-existing RFC root."""

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from packed_digit_runs import require
from prefix_moment_archive import P
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path, inclusion_root
from signed_laminar_payload import digits, ncolumns, record


def recover(packet, d, cache, root=None):
    require(type(packet) is list and len(packet)==4 and packet[0]==b'LWsum002', 'unknown block-sum repair')
    _, width, n, stream = packet
    require(type(n) is int and n>0 and n%2==0 and type(stream) is bytes,'invalid source partition')
    half=n//2
    words=ncolumns(width)
    require(len(stream)==words*16 and len(cache)==d.hi-d.lo, 'incorrect sum extent')
    require(all(x is None or type(x) is bytes for x in cache), 'invalid cached bytes')
    blocks = range(2) if d.interval==(0,n) else (d.lo//half,)
    require(d.interval==(0,n) or d.interval in ((0,half),(half,n)), 'not a complete advertised block')
    require((d.interval==(0,n) and d.erasures==0 and d.errors==1) or
            (d.interval!=(0,n) and d.errors==0 and d.erasures==1), 'different public noise budget')
    base = [None if v is None else digits(v,width) for v in cache]
    result = list(cache)
    if d.errors:
        require(type(root) is bytes and len(root)==32 and None not in base, 'missing held original prefix')
        tree = Directory(TreeHash,True)
        for v in cache:tree.append_leaf(TreeHash.leaf(v))
        cut=tree.at(n)
        if cut.root==root:return result,0
    else:
        require(base.count(None)<=1, 'too many unavailable records')
    candidates = 0
    for block in blocks:
        start=block*half-d.lo
        parities=[int.from_bytes(stream[16*k+8*block:16*k+8*(block+1)],'big') for k in range(words)]
        require(all(x<P for x in parities), 'out-of-field block sum')
        delta=[(v-sum(a[k] for a in base[start:start+half] if a is not None))%P for k,v in enumerate(parities)]
        if not d.errors:
            if None in base:result[base.index(None)]=record(delta,width)
            return result,0
        oversized=[i for i in range(start,start+half) if len(varint(len(cache[i])))+len(cache[i])>width]
        require(len(oversized)<=1,'too many oversized guesses')
        if not any(delta) and not oversized:continue
        for i in oversized or range(start,start+half):
            candidates+=1
            try:
                proposed=record([(x+y)%P for x,y in zip(base[i],delta,strict=True)],width)
            except ValueError:
                continue
            if inclusion_root(n,i,TreeHash.leaf(proposed),inclusion_path(cut,i))==root:
                result[i]=proposed
                return result,candidates
    raise ValueError('no permitted correction matches the held original root')
