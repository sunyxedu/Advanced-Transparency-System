"""Check actual SHA-256 block tariffs and all-k frontiers for alphabetic per-key occurrence commitments."""

from dataclasses import dataclass
from functools import lru_cache
from hashlib import sha256
from itertools import accumulate, product
import json
from struct import pack

from alphabetic_group_history import History
from alphabetic_source import entry
from ct_cold_disclosure import TreeHash
import nested_postings as posting
from rank_page_cover import split_size
import weighted_group_dictionary as directory


def compression_blocks(message):
    return (len(message)+9+63)//64


@dataclass(frozen=True)
class Operation:
    message: bytes
    digest: bytes
    mask: int
    children: tuple


def replay(node, selected):
    if not node.mask & selected:
        return node.digest,0
    data = bytearray(node.message)
    spent = compression_blocks(data)
    for at, child in node.children:
        digest, cost = replay(child,selected)
        data[at:at+32] = digest
        spent += cost
    actual = sha256(data).digest()
    assert actual == node.digest
    return actual,spent


def actual_groups(sizes):
    at, wrapped = 0,[]
    tariffs = {}
    for key,size in enumerate(sizes):
        def build(i,n):
            if n == 1:
                value = TreeHash.leaf(b"weighted-original"+pack(">Q",i))
                message = b"NPATOM01"+pack(">Q",i)+value
                ref = posting.atom(i,value)
                tariffs["atom"] = len(message), compression_blocks(message)
                return ref, Operation(message,ref.root,1<<i,())
            left = split_size(n)
            lref,l = build(i,left)
            rref,r = build(i+left,n-left)
            message = b"NPJOIN01"+lref.encode()+rref.encode()
            actual = posting.join(lref,rref)
            tariffs["posting_join"] = len(message),compression_blocks(message)
            return actual, Operation(message,actual.root,l.mask|r.mask,((32,l),(88,r)))
        ref,root = build(at,size)
        message = b"\0ASentry1"+key.to_bytes(32,"big")+ref.encode()
        actual = entry(key,ref)
        assert sha256(message).digest() == actual
        tariffs["key_entry"] = len(message),compression_blocks(message)
        wrapped.append(Operation(message,actual,root.mask,((65,root),)))
        at += size
    return wrapped,tariffs


@lru_cache(maxsize=None)
def shapes(start,end):
    if end == start+1:
        return (start,)
    return tuple((left,right) for cut in range(start+1,end)
                 for left in shapes(start,cut) for right in shapes(cut,end))


def actual_tree(shape,groups,tariffs):
    if type(shape) is int:
        return 1,groups[shape]
    n,left = actual_tree(shape[0],groups,tariffs)
    m,right = actual_tree(shape[1],groups,tariffs)
    message = b"ASbranch"+pack(">Q",n)+left.digest+pack(">Q",m)+right.digest
    actual = directory.branch(n,left.digest,m,right.digest)
    assert sha256(message).digest() == actual
    tariffs["directory_join"] = len(message),compression_blocks(message)
    return n+m,Operation(message,actual,left.mask|right.mask,((16,left),(56,right)))


def merge(left,right,price):
    merged = sorted(left+right,reverse=True)
    merged[0] += price
    return tuple(merged)


@lru_cache(maxsize=None)
def posting_marginals(n):
    if n == 1:
        return (1,)
    left = split_size(n)
    return merge(posting_marginals(left),posting_marginals(n-left),3)


def directory_marginals(shape,group_marginals):
    if type(shape) is int:
        return group_marginals[shape]
    return merge(directory_marginals(shape[0],group_marginals),
                 directory_marginals(shape[1],group_marginals),2)


def models(sizes):
    groups = []
    for n in sizes:
        height,*tail = posting_marginals(n)
        groups.append((height+2,*tail))
    return groups


def rounded(sizes,groups):
    seeds = [g[0] for g in groups]
    ones = sum(w%2 for w in seeds)
    parity = int(ones*2 > len(seeds))
    history = History(lambda l,r:(l,r))
    charges = []
    for i,(w,n) in enumerate(zip(seeds,sizes,strict=True)):
        extra = (w-parity)%2
        history.append(i,(w+extra-parity)//2)
        if extra:
            charges.append(n)
    return history.root(),sorted(charges,reverse=True)


def example():
    sizes = 2,1,1,1,2
    groups,tariffs = actual_groups(sizes)
    models_ = models(sizes)
    alternatives = {}
    visits = 0
    for shape in shapes(0,len(sizes)):
        _, root = actual_tree(shape,groups,tariffs)
        worst = [0]*(sum(sizes)+1)
        for selected in range(1,1<<sum(sizes)):
            actual,cost = replay(root,selected)
            assert actual == root.digest
            k = selected.bit_count()
            worst[k] = max(worst[k],cost)
            visits += 1
        worst = tuple(worst[1:])
        assert worst == tuple(accumulate(directory_marginals(shape,models_)))
        alternatives.setdefault(worst,[]).append(shape)
    frontier = {v:trees for v,trees in alternatives.items() if not any(
        u!=v and all(x<=y for x,y in zip(u,v,strict=True)) for u in alternatives)}
    optimum = tuple(min(w[k] for w in alternatives) for k in range(sum(sizes)))
    assert set(frontier) == {(11,17,23,26,29,30,31),(10,18,23,26,29,30,31)}
    assert optimum not in alternatives
    return dict(sizes=sizes,tariffs=tariffs,ordered_shapes=len(shapes(0,len(sizes))),
                native_selected_replays=visits,pointwise_minimum=optimum,
                undominated=[dict(profile=w,witness=ss[0],shapes=len(ss)) for w,ss in sorted(frontier.items())])


def rounding_checks():
    cases = inequalities = exact = max_loss = 0
    for length in range(1,6):
        for sizes in product(range(1,5),repeat=length):
            groups = models(sizes)
            shape, charges = rounded(sizes,groups)
            predicted = tuple(accumulate(directory_marginals(shape,groups)))
            optimum = [min(x) for x in zip(*(accumulate(directory_marginals(t,groups))
                                           for t in shapes(0,length)),strict=True)]
            total = sum(sizes)
            free = total-sum(charges)
            covered = [free,*[free+c for c in accumulate(charges)]]
            for k,(value,wanted) in enumerate(zip(predicted,optimum,strict=True),1):
                least = next(i for i,n in enumerate(covered) if n>=k)
                most = min(k,len(charges))
                gap = most-least
                assert 0 <= value-wanted <= gap <= min(k,total-k,length//2)
                max_loss = max(max_loss,value-wanted)
                inequalities += 1
            exact += tuple(optimum)==predicted
            cases += 1
    return dict(families=cases,per_k_bounds=inequalities,simultaneous_optima=exact,
                largest_observed_rounding_loss=max_loss)


if __name__ == "__main__":
    print(json.dumps(dict(native=example(),minority_parity=rounding_checks()),sort_keys=True))
