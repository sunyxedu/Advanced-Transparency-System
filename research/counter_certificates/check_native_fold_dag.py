"""Independently rebuild native trees at each selected snapshot and compare complete structural hash-preimage DAGs."""

import argparse
from collections import Counter,defaultdict
from dataclasses import replace
from hashlib import sha256
from itertools import combinations
import json
from pathlib import Path
from random import Random
from unittest.mock import patch

import age_hash_forest as forest
from birth_registry import head as birth_head
from check_shared_native_histories import obtain
from ct_cold_disclosure import TreeHash
import nested_postings as hist
from nested_binary_control import head
from nested_terminal import Frontier
import registered_rows as registered
from shared_manifest_source import stored_frame
from shared_window_service import release
import single_posting_merkle as pat
import temporal_native_fold as timefold


class Ledger:
    def __init__(self):
        self.bags=defaultdict(set)
        self.calls=Counter()
    def take(self,kind,*args):
        self.bags[kind].add(args)
        self.calls[kind]+=1


def patricia(leaves,kind,ledger):
    keys=sorted(leaves)
    def top(lo,hi):
        if lo==hi:return pat.EMPTY
        if lo+1==hi:return leaves[keys[lo]]
        split=256-(keys[lo]^keys[hi-1]).bit_length()
        bit=1<<(255-split)
        mid=lo+1
        while keys[mid]&bit==0:mid+=1
        a,b=top(lo,mid),top(mid,hi);ledger.take(kind,split,a,b)
        return pat.fork_hash(split,a,b)
    return top(0,len(keys))


def full_forest(suite,values,birth,p,ledger):
    def perfect(h,start):
        if not h:return values[start]
        a=perfect(h-1,start);b=perfect(h-1,start+(1<<(h-1)))
        ledger.take('row_forks',h,a,b)
        return suite.join(h,a,b)
    peaks=[];stop=len(values)
    for h in forest.ranks(len(values)):
        stop-=1<<h;peaks.append((h,perfect(h,stop)))
    assert stop==0
    d=suite.empty
    for h,v in reversed(peaks):
        ledger.take('row_headers',h,v,d)
        d=suite.header(h,v,d)
    ledger.take('row_roots',len(values),d);root=suite.root(len(values),d)
    ledger.take('combined_roots',root,birth)
    return registered.combined(p,root,birth)


def snapshots(frames,policy,genuine=None):
    ends={};bi={};registry={};entries=[];last={};counts=[];snap=[];rows=[];suite=forest.Suite(policy.scope)
    for i,frame in enumerate(frames):
        for k,ref in frame:
            if k not in ends:ends[k]=Frontier()
            h=head(ends[k].append_leaf(ref));bi[k]=pat.leaf(k,h).digest
            ordinal=len(entries);rows.append((k,i,ordinal,ref))
            if k in last:
                j=last[k];old=entries[j];assert not old.following
                entries[j]=replace(old,following=ordinal+1);rank=old.rank+1;prior=old.chain(policy)
            else:
                rank=1;prior=policy.start(k);registry[k]=pat.leaf(k,birth_head(policy.scope,k,ref.first)).digest
            entries.append(registered.Entry(k,rank,ref.first,TreeHash.leaf(ref.encode()),prior))
            last[k]=ordinal
        l=Ledger();b=patricia(bi,'bi_forks',l);g=patricia(registry,'birth_forks',l)
        f=full_forest(suite,[x.tag(policy) for x in entries],g,policy,l)
        if genuine is not None:
            assert (b,f)==tuple(release(kind,genuine.views[kind][i])[2] for kind in ('ordinary','grouped'))
        snap.append((b,g,f,l));counts.append(len(entries))
    return rows,counts,snap


def selected(rows,counts,sn,epochs,p):
    needed=rows[:counts[epochs[-1]]];ordered=sorted(needed);sizes=[counts[t] for t in epochs];staged=[]
    bi,br,x=timefold.collect(ordered,epochs,sizes,p,staged.append)
    emitted=Counter();root=forest.Suite.root;combo=timefold.combined
    def root_call(suite,n,top):
        emitted['row_roots']+=1
        return root(suite,n,top)
    def combined_call(policy,r,b):
        emitted['combined_roots']+=1
        return combo(policy,r,b)
    with patch.object(forest.Suite,'root',root_call),patch.object(timefold,'combined',combined_call):
        group,y=timefold.finish_rows(sorted(staged,key=lambda r:r.ordinal),sizes,p,br)
    y.update(emitted)
    assert bi==[sn[t][0] for t in epochs] and br==[sn[t][1] for t in epochs] and group==[sn[t][2] for t in epochs]
    exact=defaultdict(set);unshared=Counter()
    for t in epochs:
        l=sn[t][3];unshared.update(l.calls)
        for k,s in l.bags.items():exact[k].update(s)
    counts_dag={k:len(v) for k,v in exact.items()}
    metrics=dict(**x,**y)
    for k in ('bi_forks','birth_forks','row_forks'):
        assert metrics[k]==counts_dag.get(k,0),(k,epochs,metrics[k],counts_dag.get(k,0))
    for k in ('row_headers','row_roots','combined_roots'):
        assert metrics[k]==counts_dag.get(k,0),(k,epochs,metrics[k],counts_dag.get(k,0))
    return dict(requests=list(epochs),native_counts={k:metrics[k] for k in ('bi_forks','birth_forks','row_forks','row_headers','row_roots','combined_roots') if k in metrics},
                minimal_whole_hashes=counts_dag,independent_per_epoch=dict(unshared))


def real(case,n):
    s=obtain(case,n);frames=[[]]
    for i,(a,b) in enumerate(zip(s.views['ordinary'],s.views['ordinary'][1:])):
        _,children=stored_frame(s,i,a.size,b.size,rows=True)
        frames.append([(k,node.ref) for k,node in children])
    p=s.trust.rules();rows,counts,sn=snapshots(frames,p,s)
    end=len(frames)
    out=[selected(rows,counts,sn,slots,p) for l in range(1,end+1)for slots in combinations(range(end),l)]
    return dict(checked=len(out),all=out[-1],largest_duplicate_header_count=max(v['native_counts']['row_headers']-v['minimal_whole_hashes'].get('row_headers',0)for v in out)),p


def random_checks(p):
    rng=Random(3210);cases=0;skipped_counts=0
    corner=0
    for n in range(1,34):
        frames=[[]];pos=0
        for j in range(n):
            frame=[]
            for k in rng.sample(range(1,9),rng.choice([0,0,1,2,4,7])):
                ref=hist.atom(pos,TreeHash.leaf(f'r{pos}'.encode()));pos+=1;frame.append((k,ref))
            frames.append(frame)
        rows,counts,sn=snapshots(frames,p)
        subsets=[tuple(range(len(frames))),tuple(range(0,len(frames),3)),tuple(sorted({n,*rng.sample(range(n+1),min(5,n+1))}))]
        for slots in subsets:
            v=selected(rows,counts,sn,slots,p)
            skipped_counts+=len(slots)-len({counts[j]for j in slots})
            corner=max(corner,v['native_counts']['row_headers']-v['minimal_whole_hashes'].get('row_headers',0));cases+=1
    return dict(instances=cases,repeated_count_slots=skipped_counts,largest_duplicate_header_count=corner)


def repeats(p):
    # True monotonically growing history: all data for two independent original keys. Even strictly increasing counts may share header expressions.
    rows,c,s=snapshots([[],[(3,hist.atom(0,TreeHash.leaf(b'a')))],[(6,hist.atom(1,TreeHash.leaf(b'b')))],[]],p)
    real=selected(rows,c,s,(1,2,3),p)
    # For arbitrarily rewritable leaves, equality need not recur consecutively; such a leaf is outside native append-only semantics.
    f=timefold.PatriciaHistory()
    A,B,C=map(TreeHash.leaf,[b'A',b'B',b'C'])
    f.add(0,[(0,A),(1,B),(2,A)]);f.add(1,[(0,C)]);roots=f.finish(3)
    assert roots[0]==roots[2] and roots[0]!=roots[1] and f.forks>=2
    return dict(true_distinct_and_empty_frames=real,generic_rewrite_forks=f.forks,generic_distinct_forks=2)


def comb(p,versions=32,levels=8):
    f=[[]]+[[(0,hist.atom(i,TreeHash.leaf(str(i).encode())))] for i in range(versions)]
    f[-1].extend((1<<j,hist.atom(versions+j,TreeHash.leaf(bytes([j])))) for j in range(levels))
    rows,ct,sn=snapshots(f,p);stages=list(range(1,len(f)))
    selected(rows,ct,sn,stages,p)
    _,_,stats=timefold.collect(sorted(rows),stages,None,p,lambda _:None,ordinary=True,grouped=False)
    assert stats['bi_forks']==levels
    return dict(versions=versions,height=levels,native_forks=stats['bi_forks'],metadata_visits=stats['bi_merge_steps'],naive_full_run_scan=versions*levels)


def large():
    from bench_temporal_native_source import inputs
    from measure_run_source_controls import large_source
    from shared_window_service import read_questions
    import shared_window_codec as wire
    s=large_source();out={};original=[];lengths=[0];policy=s.trust.rules()
    for i,(a,b) in enumerate(zip(s.views['ordinary'],s.views['ordinary'][1:])):
        _,children=stored_frame(s,i,a.size,b.size,rows=True)
        for key,child in children:original.append((key,i+1,len(original),child.ref))
        lengths.append(len(original))
    for label in ['fullkeys','allpins','archive','tip-single']:
        calendar,_,request,_=inputs('large','ordinary',label)
        q=read_questions(wire.decode(request.read_bytes()));slots=sorted({v[0] for v in q})
        emitted=set();leaves=set();repeated=0
        for i in slots:
            expected=s.views['ordinary'][i].mapping;node=s.ordinary.native[i]
            assert (node.digest if node else pat.EMPTY)==expected
            pending=[node] if node else []
            while pending:
                n=pending.pop()
                if type(n) is pat.Leaf:
                    leaves.add(n.digest)
                elif n.digest in emitted:
                    repeated+=1
                else:
                    assert n.digest==pat.fork_hash(n.bit,n.left.digest,n.right.digest)
                    emitted.add(n.digest);pending.extend((n.left,n.right))
        roots,_,cost=timefold.collect(sorted(original[:lengths[slots[-1]]]),slots,None,policy,
                                      lambda x:None,ordinary=True,grouped=False)
        assert roots==[s.views['ordinary'][i].mapping for i in slots]
        assert cost['bi_forks']==len(emitted) and cost['bi_leaf_versions']==len(leaves)
        out[label]=dict(slots=len(slots),native_forks=len(emitted),native_leaf_versions=len(leaves),already_reached_subtrees=repeated)
    return out


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('--out',type=Path,required=True);parser.add_argument('--large',action='store_true')
    a=parser.parse_args();out={}
    out['go144'],p=real('go',144);out['sabre464'],_=real('sabre',464)
    out['random']=random_checks(p);out['counterexamples']=repeats(p);out['comb']=comb(p)
    if a.large:out['go49152']=large()
    a.out.parent.mkdir(parents=True,exist_ok=True);a.out.write_text(json.dumps(out,indent=2)+'\n')
    print(json.dumps(out,indent=1))
