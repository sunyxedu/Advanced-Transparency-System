"""Compare the chronological compiler to direct per-key interval reconstruction, old-root cuts, and raw answers."""

from collections import Counter, defaultdict
from hashlib import sha256
from itertools import product
from random import Random

from catalog_splice_epoch import untouched
from external_prefix_caps import decode,encode
from ordered_catalog_receipt import _encode, digest, query_packet, verify_query
from ordered_catalog_splice import assemble, balanced, leaf
from packed_digit_runs import require
from posting_block_catalog import advance, from_roots, old_cut, prove_from_roots, verify_epoch


def literal(rows,prior):
    by_key = defaultdict(list)
    for v in rows:
        by_key[v.head.lo[0]].append(v)
    pieces = []
    for key,values in sorted(by_key.items()):
        start = prior[key]
        index = 0
        while index < len(values):
            width = 1
            while index+2*width <= len(values) and (start+index) % (2*width) == 0:
                width *= 2
            pieces.append((start+index,balanced(values[index:index+width])))
            index += width
    return assemble([v for _,v in pieces]),pieces


def fixture(seq,dates,*,reuse=False):
    counts,verified = Counter(),Counter()
    old,heads = [],[]
    result = []
    rows = [leaf(bytes([97+k]),p,sha256(p.to_bytes(8,'big')).digest()) for p,k in enumerate(seq)]
    start = 0
    extra = 0
    for t in dates:
        new = rows[start:t]
        keep = untouched(start,t-start)
        cut = old_cut(old[keep:])
        peaks,delta,_ = advance(old,counts,new,reuse=reuse)
        proposed = [digest(v.root) for v in peaks]
        if reuse:
            sealed,_ = from_roots(start,heads,new,prove_from_roots(old,new))
            require(sealed == proposed,'canonical posting phases changed in a bare-root-only audit')
        heads,changes,_ = verify_epoch(start,heads,verified,new,cut,proposed,reuse=reuse)
        counts.update(delta)
        verified.update(changes)
        require(verified == counts and sum(counts.values()) == t,'wrong global phases')
        pos = 0
        prior = Counter()
        for cell in peaks:
            size = cell.root.head.n
            direct,parts = literal(rows[pos:pos+size],prior)
            require((reuse or digest(direct) == digest(cell.root)) and cell.root.head.height <= (size-1).bit_length()+1 and
                    [(a,digest(v)) for a,v in parts] == [(a,digest(v)) for a,v in cell.pieces],
                    'incremental root differs from raw literal rank calculation')
            extra = max(extra,cell.root.head.height-(size-1).bit_length())
            prior.update(v.head.lo[0] for v in rows[pos:pos+size])
            pos += size
        require(pos == t,'lost original occurrences')
        result.append((t,old,peaks,cut))
        old,start = peaks,t
    return rows,result,extra


def rejected(call):
    try:
        call()
    except ValueError:
        return
    raise ValueError('incorrect old state, source or phase was accepted')


def main():
    rng = Random(9162)
    cases = 0
    slack = Counter()
    for seq in [*product(range(3),repeat=6),*product(range(2),repeat=8),
                *[rng.choices(range(7),k=33) for _ in range(64)]]:
        dates = sorted({0,1,2,3,len(seq)//2,len(seq)-1,len(seq)})
        for reuse in (False,True):
            rows,result,extra = fixture(seq,dates,reuse=reuse)
            slack[reuse,extra] += 1
            t,_,peaks,_ = result[-1]
            k = rows[-1].head.lo[0]
            roots = [v.root for v in peaks]
            for key,last in ((k,False),(k,True),(b'z',False)):
                packet = query_packet(roots,key,0,t,latest=last)
                got = verify_query([digest(v) for v in roots],key,0,t,packet,latest=last)
                want = [(v.head.lo[1],v.head.body) for v in rows if v.head.lo[0] == key]
                require(got == (want[-1:] if last else want),'wrong authenticated native query')
        cases += 1
    rows,records,extra = fixture([0,1,1,1,0,0,1,0],[4,5,8])
    require(extra == 1,'the allowed one-level slack was never used')
    prior = Counter(v.head.lo[0] for v in rows[:5])
    _,old,after,cut = records[-1]
    roots = [digest(v.root) for v in old]
    expected = [digest(v.root) for v in after]
    def run(pins=roots,counts=prior,packet=cut,source=rows[5:],claim=expected):
        return verify_epoch(5,pins,counts,source,packet,claim)
    rejected(lambda:run(pins=[bytes(32),*roots[1:]]))
    rejected(lambda:run(counts=Counter()))
    rejected(lambda:run(packet=cut[:-3]))
    rejected(lambda:run(source=[rows[0],*rows[6:]]))
    rejected(lambda:run(claim=[bytes(32)]))
    rejected(lambda:run(packet=_encode([v.root for v in old],set(rows[:5]))))
    require(prior == Counter(v.head.lo[0] for v in rows[:5]),'verification mutated retained frequencies')
    ordered = [leaf(bytes([65+i]),i,sha256(bytes([i])).digest()) for i in range(32)]
    _,_,work = advance([],{},ordered,reuse=True)
    require(work['assembly_joins'] == 31,'disjoint ordered historical halves were rebuilt')
    rank_rows,rank_history,_ = fixture([0,1,0,1,2,0],[5,6],reuse=True)
    _,prior_roots,_,_ = rank_history[-1]
    old_pins = [digest(v.root) for v in prior_roots]
    packet = prove_from_roots(prior_roots,rank_rows[5:])
    tag,tail,guard = decode(packet)
    require(bool(guard),'cold rank test has no prior count opening')
    overbroad = _encode([prior_roots[0].root],{prior_roots[0].root})
    for invalid in (b'',overbroad,guard[:-1]):
        rejected(lambda:from_roots(5,old_pins,rank_rows[5:],encode([tag,tail,invalid])))
    print('histories',cases,'height slack',dict(slack),'rejected',9)


if __name__ == '__main__':
    main()
