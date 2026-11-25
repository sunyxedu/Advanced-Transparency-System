"""Check the fixed-dictionary cold update/BST correspondence and a scoped genuine access trace."""

import argparse
from collections import Counter
from functools import cache
from hashlib import sha256
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

import carry_splice_reader
import carry_splice_source
from check_matched_vindex_pages import save_report
from check_shared_window_genesis import config
from cold_bst_cut import MAXIMUM, issue, name, verify
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode, encode
from ordered_catalog_receipt import digest
from ordered_catalog_splice import leaf, parent
from packed_digit_runs import require
from vindex_cold_public import decode_increasing
from vindex_history import fold, leaf as position_leaf


OUT = Path('tmp/cold-single-root-bst-2026-11-25')


@cache
def internal(lo, hi):
    if lo > hi:
        return (None,)
    return tuple((k,l,r) for k in range(lo,hi+1) for l in internal(lo,k-1) for r in internal(k+1,hi))


def gaps(tree, first, n):
    if tree is None:
        return first if first <= n else MAXIMUM
    x,l,r = tree
    return gaps(l,first,n),gaps(r,x+1,n)


def separators(tree):
    if isinstance(tree,int):
        return None,tree
    l,r = tree
    left,x = separators(l)
    right,hi = separators(r)
    return (x,left,right),hi


def gadget(tree):
    def rec(t):
        if t is None:
            return None
        x,l,r = t
        left,right = rec(l),rec(r)
        inclusive = x if right is None else (x,right)
        return inclusive if left is None else (left,inclusive)
    real = rec(tree)
    return MAXIMUM if real is None else (real,MAXIMUM)


@cache
def subtrees(tree, external):
    if tree is None:
        return frozenset()
    if external and isinstance(tree,int):
        return frozenset([tree])
    left,right = tree[-2:]
    return subtrees(left,external)|subtrees(right,external)|{tree}


@cache
def bounds(tree, external):
    if external and isinstance(tree,int):
        return tree,tree
    left,right = tree[-2:]
    lo = bounds(left,external)[0] if left is not None else tree[0]
    hi = bounds(right,external)[1] if right is not None else tree[0]
    return lo,hi


def steps(old, new, targets, external, *, fringe=False):
    common = subtrees(new,external)
    parts, touched, todo = [],0,[old]
    while todo:
        x = todo.pop()
        if x is None:
            continue
        lo,hi = bounds(x,external)
        if (external and isinstance(x,int)) or (x in common and not any(lo <= k <= hi for k in targets)):
            parts.append(x)
        else:
            touched += 1
            l,r = x[-2:]
            todo.extend((r,l))
    if external:
        require(len(parts) == touched+1,'not an ordered binary cut')
    return (touched,parts) if fringe else touched


def signature(tree, chosen):
    if tree is None or tree[0] not in chosen:
        return [tree]
    k,l,r = tree
    return [*signature(l,chosen),k,*signature(r,chosen)]


def native(shape, values, output):
    if isinstance(shape,int):
        node = leaf(name(shape),0,values[shape])
    else:
        node = parent(native(shape[0],values,output),native(shape[1],values,output))
    output[shape] = node
    return node


def checked_update(a, b, key, values, replacement):
    before,after = {},{}
    old = native(a,values,before)
    updated = dict(values)
    updated[key] = replacement
    new = native(b,updated,after)
    s,frontier = steps(a,b,(key,),True,fringe=True)
    wire = issue(old,new,{before[t] for t in frontier},{after[t] for t in frontier})
    final,prior,work = verify(digest(old),key,replacement,wire,expected_old=values[key],expected_new=digest(new))
    require(work == s and prior == values[key] and final == digest(new), 'native update changed another map')
    return s,len(wire),wire,digest(old),digest(new)


def opt(shapes, initial, seq, table):
    costs = {initial:0}
    for key in seq:
        costs = {j:min(price+table[key,i,j] for i,price in costs.items()) for j in range(shapes)}
    return min(costs.values())


def check():
    counts = Counter()
    for n in range(1,7):
        ts = internal(1,n)
        es = [gaps(t,1,n) for t in ts]
        gs = [gadget(t) for t in ts]
        require(len(set(es)) == len(ts) and all(separators(e) == (t,MAXIMUM) for e,t in zip(es,ts)),
                'separator map is not a bijection')
        single, adjacent, leaves = {},{},{}
        values = {i:sha256(b'old'+name(i)).digest() for i in (*range(1,n+1),MAXIMUM)}
        for i,t in enumerate(ts):
            for j,u in enumerate(ts):
                if n <= 4:
                    legal = []
                    for mask in range(1,1 << n):
                        keys = {k+1 for k in range(n) if mask >> k & 1}
                        sig = signature(t,keys)
                        if len(sig) == 2*len(keys)+1 and sig == signature(u,keys):
                            legal.append(keys)
                for x in range(1,n+1):
                    targets = (x-1,x) if x > 1 else (x,)
                    p = steps(t,u,(x,),False)
                    q = steps(t,u,targets,False)
                    k = steps(es[i],es[j],(x,),True)
                    moved = steps(gs[i],gs[j],(x,),True)
                    require(q == k and p <= k and moved <= 2*p+1, 'nonmatching single-step structural tariff')
                    counts['all_native_shape_transitions'] += 1
                    if n <= 4:
                        require(min(len(v) for v in legal if x in v) == p and
                                min(len(v) for v in legal if set(targets) <= v) == q,
                                'independent arbitrary touched-node enumeration differs')
                        require(checked_update(es[i],es[j],x,values,sha256(b'new'+name(x)).digest())[0] == k,
                                'actual native work differs from adjacent-key service')
                        counts['native_sha_openings'] += 1
                        single[x,i,j],adjacent[x,i,j],leaves[x,i,j] = p,q,k
        if n <= 4:
            start = len(ts)//2
            match = es.index(gs[start])
            for seq in product(range(1,n+1),repeat=3):
                actual = opt(len(es),match,seq,leaves)
                require(actual == opt(len(ts),match,seq,adjacent) and
                        opt(len(ts),match,seq,single) <= actual <= 3*opt(len(ts),start,seq,single),
                        'offline optimum transfer failed with explicit initial trees')
                counts['exact_opt_sequences'] += 1
    vals = {i:sha256(name(i)).digest() for i in (1,2,MAXIMUM)}
    a,b = ((1,2),MAXIMUM),(1,(2,MAXIMUM))
    incoming = sha256(b'fresh').digest()
    _,_,wire,old,new = checked_update(a,b,1,vals,incoming)
    tag,side,flags = decode(wire)
    cold_root = native(a,vals,{})
    cases = [
        (old,1,incoming,encode([tag,side,flags+b'\0']),vals[1],new),
        (bytes(32),1,incoming,wire,vals[1],new),
        (old,1,incoming,wire,vals[1],bytes(32)),
        (old,1,incoming,wire,bytes(32),new),
        (old,1,vals[1],wire,vals[1],new),
        (old,MAXIMUM,incoming,wire,None,None),
        (old,1,incoming,issue(cold_root,cold_root,{cold_root},{cold_root}),None,None),
    ]
    for old,x,v,w,before,after in cases:
        try:
            verify(old,x,v,w,expected_old=before,expected_new=after)
        except ValueError:
            counts['rejected'] += 1
        else:
            raise ValueError('invalid cold native update accepted')
    return dict(counts)


def splay(tree, key):
    def right(t):
        x,(y,a,b),c = t
        return y,a,(x,b,c)
    def left(t):
        x,a,(y,b,c) = t
        return y,(x,a,b),c
    x,l,r = tree
    if x == key:
        return tree
    if key < x:
        y,a,b = l
        if key < y:
            tree = right((x,(y,splay(a,key),b),r))
        elif key > y:
            tree = x,left((y,a,splay(b,key))),r
        return right(tree)
    y,a,b = r
    if key > y:
        tree = left((x,l,(y,a,splay(b,key))))
    elif key < y:
        tree = x,l,right((y,splay(a,key),b))
    return left(tree)


def balanced(keys):
    if not keys:
        return None
    mid = len(keys)//2
    return keys[mid],balanced(keys[:mid]),balanced(keys[mid+1:])


def favor(t, key):
    left,right = [],[]
    while not isinstance(t,int):
        a,b = t
        if key <= bounds(a,True)[1]:
            right.append(b)
            t = a
        else:
            left.append(a)
            t = b
    require(t == key,'original registered key missing')
    def fold(parts):
        if len(parts) == 1:
            return parts[0]
        mid = len(parts)//2
        return fold(parts[:mid]),fold(parts[mid:])
    real = key if not right else (key,fold(right[::-1]))
    return (fold(left),real) if left else real


def sabre():
    place = Path('tmp/carry-splice-source-2026-11-25/sabre464')
    dates,columns,_ = decode((place/'authorized-relation.cbor').read_bytes())
    questions,_ = decode((place/'stored.requests').read_bytes())
    tag,receipt,body,_,_ = carry_splice_reader.unpack((place/'stored.cold').read_bytes())
    _,trust,_,_,_,note = config('sabre')
    host = Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    require(tag == carry_splice_reader.CODE,'unrelated chronological occurrence register')
    with TemporaryDirectory() as td:
        path = Path(td)/'source.receipt'
        path.write_bytes(receipt)
        source = carry_splice_source.source(trust,path,host,note,body,questions)
    require(source.dates == dates and source.names == {k:decode_increasing(x) for k,x in columns},
            'different original externally linked stateful relation')
    end,first = dates[-1],128
    require(first in dates and end == 464,'different real CARRY publication range')
    entries = [(k,decode_increasing(v)) for k,v in columns]
    registry = [(k,p) for k,p in entries if p[0] < first]
    rank = {k:i for i,(k,_) in enumerate(registry,1)}
    tree = balanced(list(range(1,len(registry)+1)))
    static = initial = gadget(tree)
    values = {MAXIMUM:sha256(b'fixed maximum sentinel').digest()}
    counts,peaks = Counter(),{k:[] for k in rank}
    posting = Counter()
    def append(k,p,charge):
        n = counts[k]
        cur,j = position_leaf(p),n
        if charge:
            posting['leaves'] += 1
        while j & 1:
            cur = TreeHash.join(peaks[k].pop(),cur)
            j >>= 1
            if charge:
                posting['carries'] += 1
        peaks[k].append(cur)
        counts[k] += 1
        if charge:
            posting['publish_fold_joins'] += len(peaks[k])-1
        return fold(peaks[k])
    trace = []
    for k,ps in registry:
        for p in ps:
            if p < first:
                values[rank[k]] = append(k,p,False)
            else:
                trace.append((p,k))
    structural = Counter()
    favorite = initial
    distinct = {k for _,k in trace}
    require(len(distinct) == 1,'the sharp single-hot control needs a one-key projected source')
    for p,k in sorted(trace):
        x = rank[k]
        old,tree = tree,splay(tree,x)
        require(tree[0] == x, 'splay failed to bring the requested named key to its root')
        new_value = append(k,p,True)
        old_ext,new_ext = gadget(old),gadget(tree)
        next_favorite = favor(favorite,x)
        for label,a,b in [('splay',old_ext,new_ext),('same_initial_static',static,static),
                          ('same_initial_exact_hot',favorite,next_favorite)]:
            s,w,*_ = checked_update(a,b,x,values,new_value)
            structural[label+'_forks'] += s
            structural[label+'_wire'] += w
        structural['splay_internal'] += steps(old,tree,(x,),False)
        favorite = next_favorite
        values[x] = new_value
    d0 = steps(initial,initial,(x,),True)
    best_depth = 1 if x == 1 else 2
    require(structural['same_initial_exact_hot_forks'] == d0+(len(trace)-1)*best_depth,
            'shallow registered hot-key strategy misses the offline lower bound')
    return dict(cuts=[first,end],fixed_names=len(registry),collected=len(trace),touched_names=len(set(k for _,k in trace)),
                structural=dict(structural),separate_actual_postings=dict(posting),
                initial_depth=d0, minimum_depth=best_depth, free_initial_static_hot_forks=len(trace)*best_depth,
                original_input_signed_size=source.signed_size,original_carry_receipt=sha256(receipt).hexdigest(),
                initial_root_shape_nodes=len(subtrees(initial,True)),scope='Projection onto keys already present '
                'at the held cut. Each real later occurrence publishes a distinct update in this diagnostic. '
                'All projected subsequent occurrences use one hot key. These are newly modeled directory layouts.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--sabre',action='store_true')
    args = parser.parse_args()
    result = sabre() if args.sabre else check()
    OUT.mkdir(parents=True,exist_ok=True)
    save_report(OUT/('sabre.json' if args.sabre else 'exhaustive.json'),result)
    print(result)
