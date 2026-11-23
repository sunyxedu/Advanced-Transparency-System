"""Check all small update sets, position openings, and single-step controls on original signed-log children."""

from hashlib import sha256
from itertools import combinations
from functools import lru_cache
from pathlib import Path
from time import process_time
import json

from check_four_slot_workloads import load
from ct_balance_log import route
from named_prefix_patricia import _proof, verify as verify_original
from wide_flat_source_cache import frames,make_profile
from wide_patch_prefixes import (Recipe,Prepared,absorb,lower_bounds,single_optimum,
                                 single_depth_optimum,verify)


def digest(index):
    return sha256(index.to_bytes(8,'big')).digest()


def compare(prepared,changes,updated):
    recipe=prepared.recipe
    result,tokens=prepared.patch(updated)
    order=tuple(recipe.order(changes))
    assert sorted(order)==list(range(recipe.width)) and order[-len(changes):]==changes
    state=recipe.initial
    for i in order:
        state=absorb(state,i,updated.get(i,prepared.values[i]))
    assert result==recipe.finish(state,changes)
    return result,tokens


def reject(test):
    try:
        test()
    except ValueError:
        return
    raise AssertionError('modified native opening accepted')


def unrestricted_single(width,tail,weights=None):
    """Exhaust all ways to assign remaining targets to distinct next token labels at a prefix."""
    @lru_cache(maxsize=None)
    def cost(remaining, targets):
        if remaining <= tail:
            return 0
        full=(1<<targets)-1
        scores={0:0}
        for label in range(remaining):
            future=scores.copy()
            for served,score in scores.items():
                allowed=(full^served) & ~(1<<label)
                group=allowed
                while group:
                    new=served|group
                    tariff=weights[width-remaining] if weights is not None else 1
                    price=score+tariff+cost(remaining-1,group.bit_count())
                    if price<future.get(new,float('inf')):
                        future[new]=price
                    group=(group-1)&allowed
            scores=future
        return scores[full]
    return cost(width,width)


def small():
    batches=points=0
    for n in range(2,11):
        for d in range(1,min(3,n)+1):
            original=tuple(digest(i) for i in range(n))
            for q in range(d,n+1):
                recipe=Recipe(n,d,q)
                cache=Prepared(recipe,original)
                work,space=lower_bounds(n,d,q)
                assert cache.preparation>=work and len(cache.states)>=space
                if d==1:
                    assert cache.preparation==single_optimum(n,q)
                    if n<=7:
                        assert cache.preparation==unrestricted_single(n,q)
                        weights=list(range(1,n-q+1))
                        assert single_depth_optimum(n,q,weights)[0]==unrestricted_single(n,q,weights)
                        equal=[1]*(n-q)
                        assert single_depth_optimum(n,q,equal)[0]==cache.preparation
                for changes in combinations(range(n),d):
                    edits={i:digest(100+i) for i in changes}
                    root,tokens=compare(cache,changes,edits)
                    assert tokens<=q
                    for i in range(n):
                        value=edits.get(i,original[i]);proof=cache.opening(edits,i)
                        verify(recipe,root,changes,i,value,proof)
                        if i in changes:
                            assert len(proof[1])==len(changes)-1-changes.index(i)
                        if i==changes[-1]:
                            reject(lambda:verify(recipe,root,changes,i,original[i],proof))
                            reject(lambda:verify(recipe,root,changes,i,value,(proof[0],proof[1]+(bytes(32),))))
                            if len(changes)<n and changes==tuple(range(d)):
                                other=changes[:-1]+(n-1,)
                                reject(lambda:verify(recipe,root,other,i,value,proof))
                        points+=1
                    batches+=1
    return dict(all_batches=batches,valid_points=points)


def merkle_work(width,changes):
    dirty=set(changes);joins=0;siblings=0
    while width>1:
        siblings+=sum((i^1) not in dirty for i in dirty)
        dirty={i//2 for i in dirty};joins+=len(dirty);width//=2
    return joins,siblings


def continuous(base,profile,d=2,q=4):
    """Same dense child releases, hidden future batch size, including the cost to prepare again."""
    n=16
    first=next(j for j,(cells,_) in enumerate(profile) if len(cells)==n)
    cells=profile[first][0]
    original=tuple(base.nodes[cells[i]].digest for i in range(n))
    changes=[{i:base.nodes[cells[i]].digest for i in changed} for cells,changed in profile[first+1:] if changed]
    recipe=Recipe(n,d,q)
    work=oversized=padded=online=states=0
    start=process_time()
    cache=Prepared(recipe,original)
    work+=cache.preparation;states=max(states,len(cache.states))
    current=list(original)
    initial=recipe.initial
    for i,digest in enumerate(current):
        initial=absorb(initial,i,digest)
    roots=[recipe.finish(initial,tuple(range(n)))];online=n
    for patch in changes:
        if len(patch)>d:
            oversized+=1
            state=recipe.initial
            for i in range(n):
                state=absorb(state,i,patch.get(i,current[i]))
            root=recipe.finish(state,tuple(range(n)))
            used=n
        else:
            designated=dict(patch)
            for i in range(n):
                if len(designated)==d:break
                if i not in designated:
                    designated[i]=current[i];padded+=1
            root,used=cache.patch(designated)
        online+=used;roots.append(root)
        for i,digest in patch.items():
            current[i]=digest
        cache=Prepared(recipe,current);work+=cache.preparation
    serial_cpu=process_time()-start
    start=process_time()
    levels=[list(original)]
    def join(a,b):return sha256(b'WPbinary'+a+b).digest()
    while len(levels[-1])>1:
        old=levels[-1]
        levels.append([join(old[i],old[i+1]) for i in range(0,len(old),2)])
    binary=n-1;binary_roots=[levels[-1][0]]
    for patch in changes:
        for i,v in patch.items():
            levels[0][i]=v
        dirty=patch.keys()
        for children,parents in zip(levels,levels[1:]):
            dirty={i//2 for i in dirty}
            for j in dirty:
                parents[j]=join(children[2*j],children[2*j+1])
            binary+=len(dirty)
        binary_roots.append(levels[-1][0])
    binary_cpu=process_time()-start
    assert levels[0]==current and len(roots)==len(binary_roots)
    return dict(width=n,prepared_changes=d,residual=q,first_dense_release=first+1,
                subsequent_changes=len(changes),large_fallback=oversized,padded_slots=padded,
                prefix_states=states,serial_setup_and_rearm=work,serial_online_absorptions=online,
                serial_final_hashes=len(roots),binary_build_and_patch_joins=binary,
                serial_cpu_seconds=serial_cpu,binary_cpu_seconds=binary_cpu,
                serial_root_stream=sha256(b''.join(roots)).hexdigest(),
                binary_root_stream=sha256(b''.join(binary_roots)).hexdigest())


def stable_step(case,width):
    _,edits,native,origin=load(case,width)
    base=frames(edits,native)
    profile,_=make_profile(base,4)
    selected={}
    for epoch,((previous,_),(current,changed)) in enumerate(zip(profile,profile[1:]),2):
        if len(previous)!=16 or not (1<=len(changed)<=3) or len(changed) in selected:
            continue
        d=len(changed);choices=tuple(sorted(changed))
        old=tuple(base.nodes[previous[i]].digest for i in range(16))
        updates={i:base.nodes[current[i]].digest for i in choices}
        assert {i for i in range(16) if old[i]!=base.nodes[current[i]].digest}==changed
        controls={}
        for q in sorted({d,2*d,8}):
            recipe=Recipe(16,d,q);cache=Prepared(recipe,old);root,tokens=compare(cache,choices,updates)
            for i in range(16):
                verify(recipe,root,choices,i,base.nodes[current[i]].digest,cache.opening(updates,i))
            name,_,head=edits[epoch-1][0]
            for key,answer in ((name,head),(b'wide-patch-unregistered.invalid',None)):
                slot=route(key)>>252
                child=base.nodes[current[slot]].digest
                path=_proof(base.layout,current[slot],key,base.nodes.__getitem__,lambda i:base.nodes[i].digest)
                assert verify_original(base.layout,child,key,path)==answer
                verify(recipe,root,choices,slot,child,cache.opening(updates,slot))
            controls[q]=dict(prepared=cache.preparation,retained=len(cache.states),online=tokens,root=root.hex())
        joins,siblings=merkle_work(16,choices)
        selected[d]=dict(epoch=epoch,slots=choices,current_original_root=native[epoch].hex(),
                         binary_affected_joins=joins,binary_multiproof_siblings=siblings,options=controls)
    return dict(origin=origin,examples=selected,continuous=continuous(base,profile))


def main():
    rows=small();measures=[]
    for n in (16,64,256):
        for d in (1,2,3):
            for q in sorted({4*d, n//2}):
                recipe=Recipe(n,d,q);cache=Prepared(recipe,tuple(digest(i) for i in range(n)))
                work,space=lower_bounds(n,d,q)
                assert work<=cache.preparation and space<=len(cache.states)
                measures.append(dict(width=n,changes=d,residual=q,lower_work=work,actual_work=cache.preparation,
                                     lower_states=space,actual_states=len(cache.states)))
    traces={c:stable_step(c,w) for c,w in (('go',0),('sabre',32),('argon',32))}
    path=Path('tmp/wide-patch-prefixes-2026-11-23');path.mkdir(exist_ok=True,parents=True)
    (path/'results.json').write_text(json.dumps(dict(checks=rows,scales=measures,traces=traces),indent=2)+'\n')
    print(rows, 'genuine distinct batch sizes', {k:sorted(v['examples']) for k,v in traces.items()})


if __name__=='__main__':main()
