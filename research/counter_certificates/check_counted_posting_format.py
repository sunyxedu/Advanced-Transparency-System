"""Replay old-format and count-committing dictionaries over the same approved real raw histories."""

from bisect import bisect_left
from collections import defaultdict
import json
from pathlib import Path
import sys

import zstandard

from check_ct_native_transitions import AREA as CT_AREA,calendar
from check_four_slot_workloads import SAMPLES
from check_named_prefix_patricia import inputs
from check_native_posting_appends import replay
from check_vindex_batch_map import AREA as GO_MAP
from check_vindex_external_audit import AREA as CT_MAP
from check_vindex_map_cut_edges import Tree
from counted_posting_format import compact,pair,value,window
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from length_hidden_append import make as fixed
from monotone_graph import Reader
from optimal_posting_guards import make as guarded
from packed_digit_runs import require
from posting_append_controls import count_proof,full_pair,position_proofs
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path,verify_inclusion
from reusable_posting_controls import full_runs
from universal_posting_append import make as reusable
from vindex_batch_map import Prepared,apply
from vindex_external_audit import EMPTY,ExternalAudit,verify_lookup
from vindex_history import leaf
from vindex_signed_extension import AREA as GO_AREA,CUTS,signed_corpus


OUT=Path('tmp/counted-native-format-2026-11-24')
CODEC=zstandard.ZstdCompressor(level=3)


def source(case):
    if case=='go':
        rows,raw,_,_,signed=signed_corpus()
        refs=json.loads((GO_AREA/'all-multi-independent.json').read_bytes())
        return CUTS,replay(rows),[r['map'] for r in refs],signed['signed_size'],rows,raw,list(CUTS),GO_MAP/'native'
    rows,labels,_,sample,_,_=inputs(case,SAMPLES[case])
    posts=defaultdict(list)
    for p,names in enumerate(labels):
        for k in set(names):
            posts[k].append(p)
    verified=json.loads((CT_AREA/case/'report.json').read_bytes())
    db=CT_MAP/(case+str(len(rows)))
    return (calendar(case),posts,[r['Map'] for r in verified['count']['cuts']],sample.signed_size,
            rows,sample.tree,json.loads((db/'calendar').read_bytes()),db/'dated')


def census(cuts,posts):
    stages=[[] for _ in cuts]
    for key,ps in sorted(posts.items()):
        tree=Directory(TreeHash,True)
        for p in ps:
            tree.append_leaf(leaf(p))
        a=0
        for j,t in enumerate(cuts):
            s=cuts[j-1] if j else 0
            b=bisect_left(ps,t)
            if a==b:
                continue
            old=tree.at(a)
            current=tree.at(b).root
            prior=old.root if a else None
            expected=(value(a,prior),value(b,current))
            compact_wire=compact(old)
            old_menu=[compact_wire]
            native_menu=[]
            if a:
                packed=[*position_proofs(old,ps,0,s),full_runs(ps,a)]
                for proof in packed:
                    reader=Reader(proof)
                    count,v0,v1=full_pair(0,s,ps[a:b],reader,reader.take(4))
                    require((count,v0,v1)==(a,prior,current),'full native control reconstructed different roots')
                old_menu+=packed
                native_menu=packed+[count_proof(old,ps),fixed(old,ps,b-a)]
                for counted in (False,True):
                    native_menu.extend((guarded(old,ps,b-a,counted),guarded(old,ps,b-a,counted,ordinal_start=0),
                                        reusable(old,ps,b-a,counted=counted)))
            else:
                packed=native_menu=[b'']
            for p in old_menu:
                require(pair(0,s,t,ps[a:b],p)==expected,'counted schema failed genuine native value extension')
            stages[j].append((key,(prior,current),expected,compact_wire,min(old_menu,key=len),
                              min(native_menu,key=len),packed[0],packed[-1]))
            a=b
    return stages


def queries(db,epoch,t,current,posts,rows,raw,old_map):
    ranked=sorted(((bisect_left(ps,t),k) for k,ps in posts.items()))
    existing=[k for n,k in ranked if n]
    missing=next((k for n,k in ranked if not n),b'!!declared-absent!!')
    names={existing[0],existing[len(existing)//2],existing[-1],missing,b'!!absent-counted-history!!'}
    checked=returned=wrong_counts=0
    cut=raw.at(t)
    for k in sorted(names):
        prior,original_point,data=db.lookup(epoch,k)
        verify_lookup(old_map,k,prior,original_point)
        ps=posts.get(k,[])
        n=bisect_left(ps,t)
        point=current.point(k)
        if prior is not None:
            try:
                verify_lookup(current.hash(current.root),k,value(n+1,prior),point)
            except ValueError:
                wrong_counts+=1
            else:
                raise AssertionError('a different count opened the same indexed binding')
        for lo,hi,latest in ((0,t,True),(t//3,2*t//3,False),(max(0,t-31),t,False),(t,t,False)):
            opening=db.window(data,lo,hi,latest)
            hits=window(current.hash(current.root),k,n,prior,point,0,t,lo,hi,latest,opening)
            expected=ps[bisect_left(ps,lo):bisect_left(ps,hi)]
            require(list(hits)==(expected[-1:] if latest else expected),'changed original historical answer')
            for p in hits:
                verify_inclusion(t,p,TreeHash.leaf(rows[p]),cut.root,inclusion_path(cut,p))
            checked+=1
            returned+=len(hits)
    return dict(queries=checked,individually_verified_source_rows=returned,wrong_counts_rejected=wrong_counts)


def assay(case):
    cuts,posts,refs,signed_size,rows,raw,all_dates,path=source(case)
    stages=census(cuts,posts)
    states=[{},{}]
    prior=[EMPTY,EMPTY]
    rates=[]
    for t,frame,ref in zip(cuts,stages,refs,strict=True):
        report={}
        for side,family in enumerate(('bare','counted')):
            before=Tree(states[side])
            changes=[(v[0],*v[side+1]) for v in frame]
            cut=Prepared(before)
            candidates=[cut.prove(changes),cut.whole(changes)]
            for k,(old,new) in ((v[0],v[side+1]) for v in frame):
                require(states[side].get(k)==old,'old indexed value differs')
                states[side][k]=new
            current=Tree(states[side])
            expected=current.hash(current.root)
            require(before.hash(before.root)==prior[side] and all(apply(prior[side],changes,w)==expected for w in candidates),
                    'sparse source extension differs from entire independent map rebuild')
            if not side:
                require(expected.hex()==ref,'original map differs from a native release')
            # Four eligible menus include globally pure full-gap and run coding, which can compress well.
            columns=(5,6,7) if not side else (3,4,6,7)
            offers=[encode([w,[v[i] for v in frame]]) for w in candidates for i in columns]
            report[family]=dict(map=expected.hex(),smallest_aux=len(min(offers,key=len)),zstd_aux=min(len(CODEC.compress(p)) for p in offers))
            if side:
                db=ExternalAudit(path,existing=True)
                try:
                    report[family].update(queries(db,all_dates.index(t)+1,t,current,posts,rows,raw,bytes.fromhex(ref)))
                finally:
                    db.close()
            prior[side]=expected
        rates.append(dict(end=t,changed=len(frame),**report))
    result=dict(external_size=signed_size,distinct=len(posts),epochs=rates,
                scope='Identical signed source and approved mapping. Counted roots use a different derived dictionary schema, rebuilt from genesis here. Only native map and posting transition material priced; no new signature or cold source transport counted.')
    OUT.mkdir(exist_ok=True)
    (OUT/(case+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(case,{s:[sum(v[s][k] for v in rates) for k in ('smallest_aux','zstd_aux')] for s in ('bare','counted')},flush=True)


if __name__=='__main__':
    for item in sys.argv[1:]:
        assay(item)
