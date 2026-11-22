"""Check bit-reversal lower certificates, persistent native snapshots, and an offline real-source control."""

import argparse
from bisect import bisect_left
from functools import lru_cache
from itertools import product
import json

from check_sorted_slack_publication import Hashes, Stream, cut_compare, key, query, check_query, proof, rfc
from ct_cold_disclosure import TreeHash
from monotone_graph import Reader
from packed_digit_runs import require
from sorted_snapshot_lifetime import distinct_join_lower, maximum_lifetimes, tree_minima


class PublishedSlots:
    """Keep one live virtual array, updating only the ancestors of slots touched since the last real release."""
    def __init__(self,capacity,domain):
        require(capacity>0 and not capacity&(capacity-1),"power-of-two slot capacity required")
        self.capacity=capacity
        self.heap=[None]*(2*capacity)
        self.domain=domain
        self.visited=0

    def publish(self,items):
        changed=set()
        for slot,leaf in items:
            index=self.capacity+slot
            require(0<=slot<self.capacity and self.heap[index] is None, "invalid fresh slot")
            self.heap[index]=leaf
            changed.add(index)
        while changed and 1 not in changed:
            changed={index//2 for index in changed}
            self.visited+=len(changed)
            for p in changed:
                self.heap[p]=self.domain.join(self.heap[2*p],self.heap[2*p+1])
        return self.heap[1]


def nodes(root):
    todo=[root] if root is not None else []
    while todo:
        v=todo.pop()
        if v.size>1:
            yield v
            todo.extend((v.left,v.right))


def finite():
    # Independent enumeration of all intervals, including pauses/empty snapshots and repeated split locations.
    schedules=[[],[()],[(0,),(0,)],[(1,4),(0,1,4,5),(0,1,2,3,4,5)],
               [(1,4,7),(1,2,4,7),(0,1,2,4,7,9),(0,1,2,3,4,7,9)]]
    for seq in schedules:
        seen={}
        for t,ls in enumerate(seq):
            for start in range(len(ls)):
                for end in range(start+1,len(ls)+1):
                    seen.setdefault(tuple(ls[start:end]),[]).append(t)
        expected=[0]*(len(seq[-1])+1 if seq else 1)
        for expr,ts in seen.items():
            assert len(ts)==ts[-1]-ts[0]+1
            expected[len(expr)]=max(expected[len(expr)],len(ts))
        assert maximum_lifetimes(seq)==expected
    @lru_cache(maxsize=None)
    def terms(row):
        if len(row)==1:
            return ((row[0],frozenset()),)
        possibilities=[]
        for cut in range(1,len(row)):
            for a,left in terms(row[:cut]):
                for b,right in terms(row[cut:]):
                    root=(a,b)
                    possibilities.append((root,left|right|{root}))
        return tuple(possibilities)
    joint_cases=0
    for seq in [((0,2),(0,1,2,4),(0,1,2,3,4)),((1,3,5),(0,1,3,5),(0,1,3,4,5,6))]:
        exact=min(len(set().union(*(nodes for _,nodes in choices))) for choices in product(*(terms(row) for row in seq)))
        assert distinct_join_lower(seq)['minimum_distinct']<=exact
        joint_cases+=1
    cases=0
    for e in range(1,33):
        n=80
        masses=tree_minima(n,[min(s,e) for s in range(n+1)])
        for k,value in enumerate(masses[1:],1):
            assert 1<<value >= min(k,e)**k
            cases+=1
    return dict(integer_entropy_cases=cases,exhaustive_joint_trees=joint_cases)


def reverse_order(m):
    w=m.bit_length()-1
    return [int(format(t,'0%db'%w)[::-1],2) for t in range(m)]


def inspect_tree(root,at,life,e,known_chrono,post_half):
    total=large=0
    for node in nodes(root):
        s=node.size
        life.setdefault(node.digest,[at,at,s,0])
        observation=life[node.digest]
        observation[1]=at
        observation[3]+=1
        assert observation[2]==s
        total+=min(s,e)
        if post_half and s>=4:
            # Scoped test below also excludes hashes of the complete chronological source built with the same domain.
            assert node.digest not in known_chrono
            large+=min(s,e)
    assert (1<<total)>=min(root.size,e)**root.size
    return large


def example(m,e):
    require(m>=2 and m&(m-1)==0 and 1<=e<=m and e&(e-1)==0,"expected power-of-two calendar")
    order=reverse_order(m)
    B=m//e
    chronological=Hashes()
    log=Stream(chronological)
    raw=[Hashes.leaf(key(i,0,0)) for i in range(2*m)]
    for i in range(0,2*m,2):
        log.append(raw[i])
    chronological_heads=[log.root().digest]
    for t in range(e):
        for i in order[t*B:(t+1)*B]:
            log.append(raw[2*i+1])
        chronological_heads.append(log.root().digest)
    original_at_issuance={v.digest for v in chronological.nodes.values()}
    all_originals=Hashes()
    free=Stream(all_originals)
    for i in [*range(0,2*m,2),*(2*j+1 for j in order)]:
        free.append(raw[i])
        free.root()
    chronological_values={v.digest for v in all_originals.nodes.values()}
    assert original_at_issuance<=chronological_values
    exact,sparse=Hashes(),Hashes()
    slots=PublishedSlots(2*m,sparse)
    occ=list(range(0,2*m,2))
    root=slots.publish((i,raw[i]) for i in occ)
    retained=[root]
    arrays=[]
    actuals={'exact':{},'sparse':{}}
    sum_large={k:0 for k in actuals}
    all_k=members=0
    max_add=0
    for t in range(1,e+1):
        fresh=[2*i+1 for i in order[(t-1)*B:t*B]]
        root=slots.publish((i,raw[i]) for i in fresh)
        retained.append(root)
        occ=sorted([*occ,*fresh])
        arrays.append(occ)
        mirror=rfc([slots.heap[2*m+i] for i in range(2*m)],Hashes().join)
        assert root.digest==mirror.digest
        middle=rfc([raw[i] for i in occ],exact.join)
        for name,current in [('exact',middle),('sparse',root)]:
            sum_large[name]+=inspect_tree(current,t,actuals[name],e,chronological_values,2*t>=e)
        # Check every k for the smaller regression fixtures, and the full virtual embedding at each size on all.
        if m<=128 or t==e or t==1 or 2*t==e:
            worst=cut_compare(root)
            max_add=max(max_add,worst[0])
            all_k+=len(occ)
    for clock,root in enumerate(retained):
        snapshot=list(range(0,2*m,2)) if not clock else arrays[clock-1]
        keys=[raw[i].first for i in snapshot]
        for target in (key(0,0,0),key(7,0,0),key(m,1,0),key(2*m+1,0,0)):
            assert check_query(root.digest,target,query(root,keys,target))==(target in keys)
            members+=1
    for seen in actuals.values():
        for start,stop,s,count in seen.values():
            assert count<=stop-start+1
            # Integer form of the analytic per-expression total charge.
            assert (stop-start+1)*min(e,s)<=17*e
    lower=distinct_join_lower(arrays)
    late=max(0,(e+1)//2-1)
    independent=distinct_join_lower(arrays[late:],free_through=3)
    for name,seen in actuals.items():
        marked={v for v,(start,stop,s,c) in seen.items() if s>=4 and stop>=late+1}
        assert len(seen)>=lower['minimum_distinct'] and len(marked)>=independent['minimum_distinct']
        assert marked.isdisjoint(chronological_values)
        assert 17*e*len(marked)>=sum_large[name]
    return dict(old=m,final=2*m,releases_after_old=e,per_release=B,
                native_sorted_required_lower=lower['minimum_distinct'],
                free_all_chronological_required_lower=independent['minimum_distinct'],
                exact_RFC_sorted_distinct_at_new_heads=len(actuals['exact']),sparse_distinct_at_new_heads=len(actuals['sparse']),
                sparse_full_archive_internal_digests=len(sparse.nodes),
                sparse_actual_nonempty_join_requests=sparse.calls,sparse_touched_virtual_vertices=slots.visited,
                chronological_cached_internal_digests=len(original_at_issuance),
                all_chronological_prefix_joint_terms_granted_free=len(chronological_values),
                verified_old_membership_or_absence=members,all_k_native_checks=all_k,largest_observed_excess=max_add,
                last_original_root=chronological_heads[-1].hex(),last_sorted_root=retained[-1].digest.hex())


def open_range(root,ordered,lo,hi):
    a,b=bisect_left(ordered,lo),bisect_left(ordered,hi)
    chosen=ordered[max(0,a-1):min(len(ordered),b+1)]
    return proof(root,chosen)


def read_range(root,lo,hi,wire):
    r=Reader(wire)
    frontier=[]
    def term():
        mode=r.take(1)
        if mode==b"H":
            frontier.append(None)
            return r.take(32)
        if mode==b"L":
            leaf=r.take(72)
            frontier.append(leaf)
            return TreeHash.leaf(leaf)
        require(mode==b"B","incorrect sorted interval proof")
        return TreeHash.join(term(),term())
    require(term()==root,"wrong authenticated sorted root")
    r.done()
    known=[i for i,v in enumerate(frontier) if v is not None]
    require(known and known[-1]-known[0]+1==len(known),"unproved interior interval")
    first,last=known[0],known[-1]
    require((first==0 or frontier[first]<=lo) and (last+1==len(frontier) or hi<=frontier[last]),
            "missing sorted interval boundary")
    return [v for v in frontier[first:last+1] if lo<=v<hi]


def real(case):
    # Offline fixed-slot reprojection of a genuinely signed source, deliberately separate from the general FHM theorem.
    from check_shared_window_service import open128
    from ct_balance_log import route
    data=open128(case)
    ends=[v.size for v in data.views['ordinary'][1:]]
    tuples=[]
    for i,(row,labels) in enumerate(zip(data.raw,data.labels,strict=True)):
        original=TreeHash.leaf(row)
        tuples.append(tuple(sorted({route(k).to_bytes(32,'big')+i.to_bytes(8,'big')+original for k in labels})))
    arrays=[]
    for end in ends:
        arrays.append(tuple(sorted(value for emitted in tuples[:end] for value in emitted)))
    retained={}
    hashes=Hashes()
    phases={}
    for i,(end,rows) in enumerate(zip(ends,arrays,strict=True)):
        if not rows:
            continue
        # The eventual set in this doubling phase is known only to the offline control.
        width=len(rows).bit_length()
        phases.setdefault(width,[]).append(i)
    eq=range_checks=0
    for width,indices in phases.items():
        future=arrays[indices[-1]]
        index={v:j for j,v in enumerate(future)}
        capacity=1<<(len(future)-1).bit_length()
        grid=PublishedSlots(capacity,hashes)
        state=set()
        for i in indices:
            rows=arrays[i]
            changes=set(rows)-state
            root=grid.publish((index[v],Hashes.leaf(v)) for v in changes)
            state.update(changes)
            reference=rfc([Hashes.leaf(v) if v in state else None for v in future],Hashes().join)
            assert root.digest==reference.digest
            # The virtual RFC prefix stops at len(future), even if the host heap capacity rounded upward.
            assert len(future)<2*len(rows)
            cut_compare(root)
            eq+=len(rows)
            retained[i]=root
            # Independent full key and old-time row counts across genuine occurrences.
            for keyhash in {v[:32] for v in rows}|{b'\xff'*32}:
                expected=[p for p,ks in enumerate(data.labels[:ends[i]]) if any(route(k).to_bytes(32,'big')==keyhash for k in ks)]
                for a,b in ((0,ends[i]),(ends[i]//2,ends[i])):
                    lo,hi=keyhash+a.to_bytes(8,'big'),keyhash+b.to_bytes(8,'big')
                    out=read_range(root.digest,lo,hi,open_range(root,rows,lo,hi))
                    actual=[int.from_bytes(v[32:40],'big') for v in out]
                    assert actual==[p for p in expected if a<=p<b]
                    assert all(v[:32]==keyhash and v[40:]==TreeHash.leaf(data.raw[pos])
                               for pos,v in zip(actual,out,strict=True))
                    range_checks+=1
    lower=distinct_join_lower(arrays)
    assert len(hashes.nodes)>=lower['minimum_distinct']
    return dict(case=case,external_signed_size=data.sources['ordinary'][2],real_original_cuts=ends,
                old_root_checks=len(retained),occurrences=[len(x) for x in arrays],
                original_rfc_root=data.tree.at(len(data.raw)).root.hex(),last_offline_directory=retained[max(retained)].digest.hex(),
                exact_all_shapes_lower=lower['minimum_distinct'],offline_phase_grid_archived_joins=len(hashes.nodes),
                actual_nonempty_join_requests=hashes.calls,checked_key_histories=range_checks,
                checked_actual_positive_batch_sizes=eq)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('math','sabre','go'),nargs='?',default='math')
    p.add_argument('--M',type=int,default=256)
    a=p.parse_args()
    if a.case=='math':
        result=dict(finite_checks=finite(),bit_reversal=[example(a.M,1<<j) for j in range(a.M.bit_length())])
    else:
        result=real(a.case)
    print(json.dumps(result,sort_keys=True))
