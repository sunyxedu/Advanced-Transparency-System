"""Real hash work, detached historical openings and shape checks for local right-folded outer bands."""

from itertools import combinations, product
import json
from random import Random

from banded_peak_log import Layout, Log, verify_batch, verify_link
from binary_batch_cost import minimax_internal_hashes, peak_batch_witness
from check_banded_peak_log import cut_counts, extra, reject
from check_binary_batch_optimum import costs, rfc_tree
from ct_cold_disclosure import TreeHash
from ct_publication_cost import internal_hashes
from nested_peak_log import NestedLayout, NestedLog, band_starts, divisions, tower_capped
from rfc_source_batch import aligned_widths


class Meter(TreeHash):
    calls=0

    @classmethod
    def join(cls,left,right):
        cls.calls+=1
        return TreeHash.join(left,right)


def original_blocks(log,n):
    start=0
    result=[]
    for width in aligned_widths(0,n):
        result.append((width,log.tree.layers[width.bit_length()-1][start//width]))
        start+=width
    return result


def schedule_fixtures():
    assert divisions(64)==((0,),(4,8,12,28))
    assert band_starts(64,outer=False)==Layout.growing().starts
    assert band_starts(65540,outer=True)==(0,4)
    assert band_starts(65541,outer=True)==(0,4,65540)
    assert band_starts(10**150,outer=True)==(0,4,65540)
    for n in range(1,1025):
        for h,t in enumerate((1,2,4,16,65536)):
            assert tower_capped(h,n)==min(t,n)
        assert tower_capped(10**100,n)==n
    for invalid in ((),((0,0),),((1,),),((0,),(4,3)),((0,),(64,))):
        reject(lambda:NestedLayout(invalid))


def small_layouts():
    # Every boundary among heights 1..5 is absent, starts an inner group or starts an outer group.
    cases=profiles=0
    def expanded(node):
        if node.left is None:
            return rfc_tree(node.size)
        return expanded(node.left),expanded(node.right)
    for actions in product(range(3),repeat=5):
        bands=[[0]]
        for height,kind in enumerate(actions,1):
            if kind==1:
                bands[-1].append(height)
            if kind==2:
                bands.append([height])
        layout=NestedLayout(tuple(map(tuple,bands)))
        log=NestedLog(layout)
        for n in range(1,66):
            root=log.append(bytes([n]))
            peaks=original_blocks(log,n)
            assert root==layout.assemble(peaks,TreeHash.join)
            outer_count=len({layout.addresses[w.bit_length()-1][0] for w,_ in peaks})
            witness=peak_batch_witness(layout.tree(n))
            assert witness.extra<=outer_count and witness.extra==extra(n,cut_counts(layout.tree(n)))
            if n<=25:
                direct=costs(expanded(layout.tree(n)))
                assert witness.extra==max(direct[k]-minimax_internal_hashes(n,k) for k in range(1,n+1))
                profiles+=n
            cases+=1
    return dict(layouts=3**5,append_and_shape_cases=cases,independent_batch_sizes=profiles)


def archives(horizon=65536):
    layouts={'rfc':Layout(),'inner_right':Layout.growing(),'old_linear':Layout.growing(forward=True),
             'nested':NestedLayout.growing()}
    logs={k:(NestedLog if isinstance(v,NestedLayout) else Log)(v,domain=Meter) for k,v in layouts.items()}
    roots={k:[TreeHash.empty] for k in logs}
    counts={k:0 for k in logs}
    maximum={k:0 for k in logs}
    snapshots={}
    for n in range(1,horizon+1):
        raw=n.to_bytes(8,'big')
        for name,log in logs.items():
            before=Meter.calls
            root=log.append(raw)
            used=Meter.calls-before
            counts[name]+=used
            maximum[name]=max(maximum[name],used)
            roots[name].append(root)
        if not (n&(n-1)) and n>=256:
            snapshots[n]=dict(counts)
        if n<=128 or n%521==0 or n==horizon:
            peaks=original_blocks(logs['nested'],n)
            for name in logs:
                assert layouts[name].assemble(peaks,TreeHash.join)==roots[name][n]
    assert counts['rfc']==internal_hashes(range(1,horizon+1))
    slots={name:sum(map(len,log.tree.layers)) for name,log in logs.items()}
    assert set(slots.values())=={2*horizon-horizon.bit_count()}
    return layouts,logs,roots,dict(heads=horizon,native_hash_counts=snapshots,maximum_single_append=maximum,
                                   immutable_perfect_nodes=slots,retained_checkpoint_roots_per_layout=horizon+1)


def readers(layouts,logs,roots):
    nmax=logs['nested'].tree.count
    rng=Random(847922)
    layouts={**layouts}
    q=links=negative=0
    for n in range(1,13):
        for k in range(1,n+1):
            for ix in combinations(range(n),k):
                raw=tuple((v+1).to_bytes(8,'big') for v in ix)
                evidence=logs['nested'].prove_batch(n,ix)
                verify_batch(layouts['nested'],n,roots['nested'][n],ix,raw,evidence)
                q+=1
    for n in (127,255,511,2047,8191,16383,nmax-1,nmax):
        for k in (1,4,16,63):
            ix=tuple(sorted(rng.sample(range(n),k)))
            raw=tuple((v+1).to_bytes(8,'big') for v in ix)
            evidence=logs['nested'].prove_batch(n,ix)
            verify_batch(layouts['nested'],n,roots['nested'][n],ix,raw,evidence)
            reject(lambda:verify_batch(layouts['nested'],n,roots['nested'][n],ix,raw,evidence[:-1]))
            reject(lambda:verify_batch(layouts['nested'],n,roots['nested'][n],ix,(b'altered',*raw[1:]),evidence))
            negative+=2
            if roots['rfc'][n]!=roots['nested'][n]:
                reject(lambda:verify_batch(layouts['nested'],n,roots['rfc'][n],ix,raw,evidence))
                negative+=1
            q+=1
    for new in (*range(34),511,8191,16383,nmax-1,nmax):
        for old in {0,new//3,new//2,max(0,new-1),new}:
            for a,b in (('nested','nested'),('nested','rfc'),('rfc','nested'),('old_linear','nested'),('nested','old_linear')):
                evidence=logs['nested'].link(old,new,old_layout=layouts[a],new_layout=layouts[b])
                verify_link(layouts[a],old,roots[a][old],layouts[b],new,roots[b][new],evidence)
                if evidence:
                    reject(lambda:verify_link(layouts[a],old,roots[a][old],layouts[b],new,roots[b][new],
                                              (*evidence[:-1],bytes(32))))
                    negative+=1
                links+=1
    n=8191
    example={}
    for p in (0,8175):
        result={}
        for name in ('old_linear','nested'):
            v=logs[name].prove_batch(n,(p,))
            verify_batch(layouts[name],n,roots[name][n],(p,),((p+1).to_bytes(8,'big'),),v)
            result[name]=len(v)
        example[p]=result
    assert example[0]==dict(old_linear=15,nested=14) and example[8175]==dict(old_linear=9,nested=10)
    return dict(detached_batches=q,detached_links=links,rejections=negative,actual_singleton_siblings_at_8191=example)


def upper_width(layouts):
    out=[]
    for h in (8,12,16,24,25,26,32,48,64):
        n=(1<<h)-1
        rows={}
        for k,layout in layouts.items():
            tree=layout.tree(n)
            w=peak_batch_witness(tree)
            assert extra(n,cut_counts(tree))==w.extra
            rows[k]=dict(extra=w.extra,batch=w.batch,optimal=w.optimal_internal,worst=w.worst_internal)
        assert rows['nested']['extra']<=2
        out.append(dict(virtual_size=n,profiles=rows))
    return out


def all_one_head_cost(bands,height):
    """Exact internal hash count through n=2^height−1. Every suffix above a carry is equally frequent."""
    work=(1<<height)-1-height  # Binary mountain merges.
    for i,starts in enumerate(bands):
        cap=bands[i+1][0] if i+1<len(bands) else height
        intervals=list(zip(starts,(*starts[1:],cap),strict=True))
        for j,(start,stop) in enumerate(intervals):
            for h in range(start,stop):
                events=1<<(height-h-1)
                # Each higher bit in this subband is set for half the events.
                work+=(stop-h-1)*(events//2)
                for low,high in intervals[j+1:]:
                    # One hash for each higher nonempty inner band.
                    work+=events-(events>>(high-low))
                # Every older outer root combined costs just one hash, however many older bands are nonempty.
                work+=events-(events>>(height-cap))
    return work


def extrapolation(checked):
    result={}
    for height in (8,12,16,20,24,26,32,48,64):
        old=tuple((h,) for h in Layout.growing().starts if h<height)
        price={'old_linear':all_one_head_cost(old,height),'nested':all_one_head_cost(divisions(height),height)}
        if 1<<height in checked:
            for name,value in price.items():
                # Finalizing 2^height contributes only its height mountain merges.
                assert value+height==checked[1<<height][name]
        result[height]=price
    return result


if __name__=='__main__':
    schedule_fixtures()
    small=small_layouts()
    layouts,logs,roots,operations=archives()
    result=dict(bands=divisions(64),small=small,append=operations,reader=readers(layouts,logs,roots),
                shape_only=upper_width(layouts),formula_only=extrapolation(operations['native_hash_counts']))
    print(json.dumps(result,indent=2))
