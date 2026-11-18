"""Check chronological endpoint openings and the multiscale worst-case witness shape."""

from hashlib import sha256
from itertools import product

from check_vindex_history import rejected
from hash_replay_batch import ABSENT,Event
from peak_endpoints import Node,Summary,checked_join,endpoints,join,leaf,open_tree,opening


def counters(proof):
    if type(proof) is Summary:
        return 0,1
    if type(proof) is not tuple:
        return 1,0
    a,b = counters(proof[0]),counters(proof[1])
    return a[0]+b[0],a[1]+b[1]


def fixture(slots,arity,measure=False):
    old,peaks,events = {},[],[]
    common = siblings = 0
    for i,j in enumerate(slots):
        e = Event(j,old.get(j,ABSENT),sha256(i.to_bytes(8,"big")).digest())
        old[j] = e.new
        events.append(e)
        node = leaf(e,arity)
        height=0
        while peaks and peaks[-1][0]==height:
            left = peaks.pop()[1]
            same = left.mask & node.mask
            lp = opening(left,0,same)
            rp = opening(node,same,0) if same else None
            if same:
                common += same.bit_count()
                siblings += counters(lp)[1]+counters(rp)[1]
            a,new = checked_join(arity,height,node.summary,lp,rp,e)
            assert a == left.summary
            node = join(left,node)
            assert new == node.summary
            height += 1
        peaks.append((height,node))
    if measure:
        return common,siblings
    start = 0
    for height,node in peaks:
        chunk = events[start:start+(1<<height)]
        for j in range(arity):
            mask = node.mask & (1<<j)
            tree = open_tree(opening(node,mask,mask),height,arity)
            assert tree.summary == node.summary
            first,last = endpoints(tree,mask,mask)
            target = [e for e in chunk if e.slot==j]
            assert first == ({j:target[0].old} if target else {})
            assert last == ({j:target[-1].new} if target else {})
        start += len(chunk)
    return common


def separation(j):
    count = 1 << (2*j)
    labels = {}
    trace = []
    for i in range(count):
        bit = j+i%j
        representative = i & ~(1<<bit)
        trace.append(labels.setdefault((bit,representative),len(labels)))
    links,siblings = fixture(trace,len(labels),True)
    return count,links,siblings


if __name__ == "__main__":
    total=0
    for n in range(1,8):
        for stream in product(range(3),repeat=n):
            total += 1
            fixture(stream,3)
    e = Event(1,ABSENT,bytes([1])*32)
    old,new = leaf(e,4),Event(1,ABSENT,bytes([2])*32)
    rejected(checked_join,4,0,leaf(new,4).summary,e,None,new)
    rejected(endpoints,Node(old.summary,old.mask),old.mask,0)
    print("exhaustive chronological streams",total)
    for j in (2,4):
        n,k,s=separation(j)
        assert k==n//2 and s==n*(j.bit_length()-1)
        print("ranks, links, required siblings",n,k,s)
