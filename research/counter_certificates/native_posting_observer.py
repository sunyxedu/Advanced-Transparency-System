"""Read finite window properties from a held original BI endpoint and its native posting forks."""

from bisect import bisect_left, bisect_right
from functools import lru_cache

import compact_history_read as history
from compact_manifest_projection import natural
from ct_balance_log import route
from ct_semantic_index import varint
import joint_binary_map as joint
from monotone_graph import Reader
import nested_postings as native
from packed_digit_runs import require
from scaled_go_rank_control import directory, restore
from vindex_history import uint


def known_runs(ref):
    if ref.count == ref.last - ref.first + 1:
        return ((ref.first, ref.last+1),)
    if ref.count == 2:
        return ((ref.first, ref.first+1), (ref.last, ref.last+1))
    return None


def root_cuts(queries, roots):
    points = {x for lo,hi,_ in queries for x in (lo,hi)}
    for ref in roots:
        if ref is not None:
            points.update((ref.first,ref.first+1,ref.last,ref.last+1))
    return sorted(points)


def expand(ref, cuts, full):
    if known_runs(ref) is not None:
        return False
    if full:
        return True
    i = bisect_right(cuts, ref.first+1)
    return i < len(cuts) and cuts[i] < ref.last


def write_forks(node, cuts, full, output):
    if node is None or not expand(node.ref, cuts, full):
        return
    left, right = node.children
    output.extend(varint(left.ref.last-node.ref.first))
    output.extend(varint(right.ref.first-left.ref.last-1))
    output.extend(varint(left.ref.count))
    output.extend(left.ref.root + right.ref.root)
    write_forks(left, cuts, full, output)
    write_forks(right, cuts, full, output)


def read_forks(root, cuts, full, reader):
    found = []
    stack = [root] if root else []
    while stack:
        ref = stack.pop()
        if not expand(ref, cuts, full):
            found.append(ref)
            continue
        last = ref.first + natural(reader)
        first = last + 1 + natural(reader)
        weight = natural(reader)
        left = native.Ref(ref.first,last,weight,reader.take(32))
        right = native.Ref(first,ref.last,ref.count-weight,reader.take(32))
        require(native.join(left,right) == ref, 'posting branch disagrees with certified BI source')
        stack.extend((right,left))
    return found


def prefix_ranks(refs, cuts):
    result = []
    index = total = 0
    for stop in cuts:
        while index < len(refs) and refs[index].last < stop:
            total += refs[index].count
            index += 1
        value = total
        if index < len(refs) and refs[index].first < stop:
            ref = refs[index]
            if stop == ref.first+1:
                value += 1
            elif stop == ref.last:
                value += ref.count-1
            else:
                known = known_runs(ref)
                require(known is not None, 'undetermined original prefix rank')
                value += sum(max(0,min(hi,stop)-lo) for lo,hi in known)
        result.append(value)
    return result


def outcomes(queries, cuts, ranks, observers, *, cells=384, ambiguous=None):
    index = {v:i for i,v in enumerate(cuts)}
    bound = {tag:observers[tag].resolve(len(ranks)) for _,_,tag in queries}

    @lru_cache(None)
    def transition(tag, width, counts, entering):
        observer = bound[tag][0]
        try:
            return frozenset(observer.possible(width, counts, entering, cells=cells))
        except OverflowError:
            # Drop the exact interior counts, retaining symbol restrictions and reachable states.
            allowed = [a for a in range(len(observer.step[0]))
                       if all(c not in (0,width) or bool(a & (1<<j))==(c==width) for j,c in enumerate(counts))]
            upper = set(entering)
            for q in list(entering):
                pending = [q]
                while pending:
                    state = pending.pop()
                    for a in allowed:
                        z = observer.step[state][a]
                        if z not in upper:
                            upper.add(z)
                            pending.append(z)
            return frozenset(upper)

    answers = []
    for lo,hi,tag in queries:
        monitor,columns=bound[tag]
        active = frozenset({0})
        candidates = []
        for i in range(index[lo],index[hi]):
            counts = tuple(ranks[j][i+1]-ranks[j][i] for j in columns)
            width = cuts[i+1]-cuts[i]
            if ambiguous is not None and width>1 and any(len(transition(tag,width,counts,frozenset({q})))>1 for q in active):
                candidates.append(i)
            active = transition(tag,width,counts,active)
        out = {monitor.value[q] for q in active}
        answers.append(out)
        if ambiguous is not None and len(out)>1:
            ambiguous.update(candidates)
    return answers


def choose_extras(queries, roots, postings, observers):
    initial = root_cuts(queries, roots)
    cuts = initial
    while True:
        ranks = [[bisect_left(ps, stop) for stop in cuts] for ps in postings]
        ambiguous = set()
        answers = outcomes(queries,cuts,ranks,observers,ambiguous=ambiguous)
        if all(len(ans) == 1 for ans in answers):
            break
        more = set()
        for i in ambiguous:
            a,b=cuts[i:i+2]
            ordered=sorted(p for ps in postings for p in ps[bisect_left(ps,a+1):bisect_left(ps,b)])
            more.add(ordered[len(ordered)//2] if ordered else (a+b)//2)
        require(more, 'complete original rows should determine the observation')
        cuts = sorted({*cuts,*more})
    return sorted(set(cuts).difference(initial))


def produce(archive, keys, queries, positions, observers, mode='counts'):
    routes = [route(key) for key in keys]
    indices = sorted(routes)
    proof = joint.old_cut(archive.native[-1],indices,0,len(indices))
    heads = [archive.versions[r][1][-1] if r in archive.versions else None for r in routes]
    roots = [h.item.ref if h else None for h in heads]
    require(mode in ('counts','full-positions','strict-subsequence'), 'unknown native observation strategy')
    if mode=='counts':
        extras = choose_extras(queries,roots,[positions.get(k,()) for k in keys],observers)
    elif mode=='strict-subsequence':
        pts = positions.get(keys[0],())
        extra = set()
        for lo,hi,tag in queries:
            require(tag=='strict-A-B-A','control requires the strict A,B,A subsequence')
            a,b=bisect_left(pts,lo),bisect_left(pts,hi)
            if b-a>=2:
                first,last=pts[a],pts[b-1]
                extra.update((first,first+1,last,last+1))
        extras = sorted(extra.difference(root_cuts(queries,roots)))
    else:
        extras=[]
    cuts = sorted({*root_cuts(queries,roots),*extras})
    fork_tape = bytearray()
    for head in heads:
        write_forks(head.history if head else None,cuts,mode=='full-positions',fork_tape)
    return [('counts','full-positions','strict-subsequence').index(mode),directory(proof,{r:i for i,r in enumerate(routes)}),
            [history.item_wire(h.item if h else None) for h in heads],extras,bytes(fork_tape)]


def verify(held_endpoint, keys, queries, observers, packet):
    """The caller authenticates the endpoint and earlier prefixes/issuances through the same source."""
    require(type(packet) is list and len(packet) == 5, 'bad native observation packet')
    mode, cut, encoded, extras, tape = packet
    require(type(mode) is int and mode in (0,1,2) and type(extras) is list and (mode!=1 or not extras),
            'invalid observer mode')
    require(len(set(keys)) == len(keys) == len(encoded) and all(type(k) is bytes for k in keys), 'different original keys')
    require(all(uint(lo) and uint(hi) and lo <= hi <= held_endpoint.size and tag in observers
                for lo,hi,tag in queries), 'unheld time range or observer')
    items = [history.item_from(value) for value in encoded]
    routes = [route(key) for key in keys]
    restore(cut,routes,items,held_endpoint.mapping)
    roots = [it.ref if it else None for it in items]
    require(all(ref is None or ref.last<held_endpoint.size for ref in roots), 'posting outside original raw extent')
    initial = root_cuts(queries,roots)
    require(all(uint(x) and x<=held_endpoint.size for x in extras) and extras==sorted(set(extras)) and
            not set(extras).intersection(initial), 'invalid refinement cuts')
    cuts = sorted({*initial,*extras})
    reader = Reader(tape)
    frontiers = [read_forks(root,cuts,mode==1,reader) for root in roots]
    reader.done()
    if mode==1:
        for frontier in frontiers:
            require(all(known_runs(ref) is not None for ref in frontier), 'incomplete posting materialization')
        cuts = sorted({*cuts,*(x for frontier in frontiers for ref in frontier for pair in known_runs(ref) for x in pair)})
    ranks = [prefix_ranks(frontier,cuts) for frontier in frontiers]
    answers = _strict_subsequence(queries,cuts,ranks,observers) if mode==2 else outcomes(queries,cuts,ranks,observers)
    require(all(len(out) == 1 for out in answers), 'ambiguous requested historical observation')
    return [next(iter(out)) for out in answers], dict(posting_forks=sum(map(len,frontiers))-sum(r is not None for r in roots),
              explicit_fork_bytes=len(tape),extra_cuts=len(extras),checked_intervals=max(0,len(cuts)-1))


def _strict_subsequence(queries,cuts,ranks,observers):
    # For distinct rows A,B,A, the first and last A are optimal outer witnesses.
    expected = tuple(tuple(q + int(q<3 and bool(a & (1 << (q%2)))) for a in range(4)) for q in range(4))
    index = {p:i for i,p in enumerate(cuts)}
    result=[]
    for lo,hi,tag in queries:
        m,columns=observers[tag].resolve(len(ranks))
        require(columns==(0,1) and m.step==expected and m.value==(0,0,0,1), 'different ordered property')
        a,b=index[lo],index[hi]
        if ranks[0][b]-ranks[0][a]<2:
            result.append({0})
            continue
        left=bisect_right(ranks[0],ranks[0][a],a,b+1)-1
        right=bisect_left(ranks[0],ranks[0][b],a,b+1)-1
        for i in (left,right):
            require(ranks[0][i+1]-ranks[0][i]==cuts[i+1]-cuts[i], 'unproved original endpoint of the outer key')
        first,last=cuts[left],cuts[right+1]-1
        require(first+1 in index and last in index,'missing strict inner range bounds')
        result.append({int(ranks[1][index[last]]>ranks[1][index[first+1]])})
    return result


def counts_at_issuances(archive, keys, epochs):
    """Conventional direct-count control for whole query prefixes already issued under original roots."""
    routes=[route(k) for k in keys]
    ids=sorted(routes)
    output=[]
    for i in sorted(epochs):
        size=archive.states[i].state.size
        cut=joint.old_cut(archive.native[i],ids,0,len(ids))
        items=[]
        for r in routes:
            clocks,versions=archive.versions.get(r,((),()))
            j=bisect_right(clocks,size)-1
            items.append(history.item_wire(versions[j].item if j>=0 else None))
        output.append([directory(cut,{r:j for j,r in enumerate(routes)}),items])
    return [3,output]


def read_issuance_counts(held, keys, queries, observers, proof):
    require(type(proof) is list and len(proof)==2 and proof[0]==3 and len(proof[1])==len(held),'invalid historical counts')
    routes=[route(k) for k in keys]
    totals={}
    for i,(cut,wire) in zip(sorted(held),proof[1],strict=True):
        items=[history.item_from(value) for value in wire]
        restore(cut,routes,items,held[i].mapping)
        require(all(it is None or it.ref.last<held[i].size for it in items),'original date count exceeds source')
        totals[i]=[it.ref.count if it else 0 for it in items]
    answers=[]
    for i,lo,hi,tag in queries:
        m,columns=observers[tag].resolve(len(keys))
        require(lo==0 and hi==held[i].size and m.failed_pair is None,'property not fixed by ordinary per-date counts')
        values={m.value[q] for q in m.possible(hi,[totals[i][a] for a in columns])}
        require(len(values)==1,'ambiguous direct-count result')
        answers.append(next(iter(values)))
    return answers,dict(posting_forks=0,explicit_fork_bytes=0,extra_cuts=0,checked_intervals=len(held))
