"""Matched old-head proofs for an adaptive classical treap and a clairvoyant static Huffman control."""

import argparse
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from bench_incidence_directory import OUT as BASE,information,queries,source_batches
from check_carry_splice_source import compress
from check_catalog_splice_source import OUT as ORIGINAL,collect
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode
from incidence_weighted_finger_bound import registered_or_birth_ids
from incidence_directory import key_id
from incidence_merkle import digest as post_digest
from packed_digit_runs import require
from traffic_aware_merkle import _huffman
from vindex_external_audit import SourceValues
from weighted_incidence_treap import EMPTY,Pin,branch,checkpoint,compact_edit,epoch,make_row,prio,read_attached,serve


OUT=Path('tmp/incidence-hmt-prior-2026-11-25')
SEED=sha256(b'published classical weighted treap comparison v1').digest()


def static_huffman(frames):
    g=Counter(k for group in frames for k,_ in group)
    tree=_huffman([(n,k,k) for k,n in g.items()])
    if tree is None:
        return {}
    parent={}
    # Address internal nodes by their chronological discovery IDs, not nested tuple hashes.
    def descend(node,p=None):
        index=len(parent)
        parent[index]=p
        if isinstance(node,bytes):
            leaves[node]=index
        else:
            descend(node[0],index); descend(node[1],index)
    leaves={}
    descend(tree)
    sizes=[]
    for group in frames:
        dirty=set()
        for name,_ in group:
            v=parent[leaves[name]]
            while v is not None and v not in dirty:
                dirty.add(v);v=parent[v]
        sizes.append(len(dirty))
    return dict(registered_in_advance=len(leaves),initial_internal=len(leaves)-1,internal_in_each_batch=sizes,
                internal_total=sum(sizes),scope='static Huffman of final incidence marginals; true sets on common paths; future keys and weights prepaid')


def archive(snaps):
    unique,posts=set(),set()
    for _,tree in snaps:
        if tree is None:
            continue
        todo=[tree]
        while todo:
            v=todo.pop()
            if v.root in unique:
                continue
            unique.add(v.root);posts.add(v.row.val)
            if v.left is not None:todo.append(v.left)
            if v.right is not None:todo.append(v.right)
    # Independently obtain the maximum final head height (the historical set above deduplicates).
    def height(v):
        if v is None:return 0
        return 1+max(height(v.left),height(v.right))
    return dict(native_distinct_search_nodes=len(unique),native_distinct_posting_descriptors=len(posts),
                maximum_issued_height=max(height(v) for _,v in snaps))


def rejected(thunk):
    try:
        thunk()
    except (ValueError,IndexError,TypeError,EOFError):
        return True
    return False


def oracle_trial():
    """Independently form the literal full Cartesian tree on every old date by root minimum."""
    rng=Random(19)
    root_state=None
    pin=Pin(SEED)
    names=[f'name-{k:02d}'.encode() for k in range(35)]
    positions=defaultdict(list)
    priors={}
    for e in range(85):
        changed=sorted(rng.sample(names,rng.randrange(1,22)))
        for name in changed:
            positions[name].append((e,TreeHash.leaf(str(e).encode())))
            p=prio(SEED,key_id(name),len(positions[name]))
            priors[name]=min(p,priors.get(name,p))
        incoming=[(name,[positions[name][-1]]) for name in changed]
        before=root_state
        new,root_state,wire,_=epoch(pin,incoming,old=root_state)
        checked,_,_,_=epoch(pin,incoming,wire=wire)
        require(new==checked,'detached update differs')
        from incidence_merkle import posting_transition
        def full(ks):
            if not ks:return EMPTY
            m=min(range(len(ks)),key=lambda i:(priors[ks[i]],ks[i]))
            k=ks[m]; _,post,_=posting_transition(0,positions[k],[])
            row=make_row(k,priors[k],len(positions[k]),len(positions[k]),post)
            return branch(k,row.body,full(ks[:m]),full(ks[m+1:]))
        require(full(sorted(positions))==new.root,'independent full Cartesian oracle differs')
        if pin.keys and e%4==0:
            w2=compact_edit(pin,before,incoming,wire)
            checked2,_,_,_=epoch(pin,incoming,wire=w2)
            require(checked2==new,'correct winning index did not reopen')
            small,rr,gg=decode(w2)
            if rr:
                rr[0][1]=pin.touches+1
                require(rejected(lambda:epoch(pin,incoming,wire=encode([small,rr,gg]))),'future winning draw accepted')
            tag,r,gaps=decode(wire)
            if r:
                r[0][1]=bytes(i^1 for i in r[0][1])
                require(rejected(lambda:epoch(pin,incoming,wire=encode([tag,r,gaps]))),'changed priority accepted')
        pin=new


def run(case):
    rows,raw,dates,labels,authority,policy,origin=collect(case)
    frames,source=source_batches(rows,labels,dates),source_batches(rows,authority,dates)
    p=Pin(SEED); tree=None; snaps=[]; prices=Counter()
    observed=[k for group in frames for k,_ in group]
    positions={k:[] for k in set(observed)}
    for group,licensed in zip(frames,source,strict=True):
        previous=tree
        before=process_time();new,tree,w,price=epoch(p,group,old=tree);prices['publisher_s']+=process_time()-before
        before=process_time();checked,_,_,expected=epoch(p,licensed,wire=w);prices['audit_s']+=process_time()-before
        require(new==checked and price==expected,'original source batch disagrees under old root')
        short=compact_edit(p,previous,group,w)
        sc,_,_,_=epoch(p,licensed,wire=short)
        require(sc==new,'compact winning draw changed the native root')
        choices=[len(compress(blob)[0]) for blob in (w,short)]
        prices.update(price);prices.update(witness_raw=len(w),witness_packed=choices[0],
                                           winning_draw_witness=len(short),winning_draw_packed=choices[1],
                                           selected_packed=min(choices))
        snaps.append((new,tree));p=new
        for k,vals in group:positions[k].extend(i for i,_ in vals)
    attachments=[checkpoint(pin,t,raw.at(t).root,policy) for t,(pin,_) in zip(dates,snaps,strict=True)]
    fees=Counter()
    source_files=SourceValues(ORIGINAL/case,existing=True)
    try:
        for e,t,k,lo,hi,last,hits,records,sides in queries(rows,raw,dates,authority,source_files):
            pin,tree=snaps[e]
            w,ps=serve(pin,tree,positions,t,k,lo,hi,latest=last)
            ans=read_attached(attachments[e],pin,t,raw.at(t).root,policy,k,lo,hi,w,records,latest=last)
            require(ps==hits==ans,'held historical answer differs from the authorized original raw answer')
            short,_=serve(pin,tree,positions,t,k,lo,hi,latest=last,compact=True)
            require(read_attached(attachments[e],pin,t,raw.at(t).root,policy,k,lo,hi,short,records,latest=last)==hits,
                    'compact old membership failed')
            if e and (lo,hi)==(0,t):
                require(rejected(lambda:read_attached(attachments[e-1],pin,t,raw.at(t).root,policy,
                                                      k,lo,hi,short,records,latest=last)),'different real issuance accepted')
            whole=len(compress([w,records,sides])[0])
            compact=len(compress([short,records,sides])[0])
            fees.update(queries=1,returned=len(hits),index_bytes=len(w),held_complete_bytes=whole,
                        winning_draw_complete_bytes=compact,selected_complete_bytes=min(whole,compact))
    finally:
        source_files.close()
    base=json.loads((BASE/case/'report.json').read_bytes())
    others={}
    for cfg in ('adaptive-1','adaptive-4'):
        v=json.loads((BASE/case/(cfg+'.json')).read_bytes())
        others[cfg]={k:v.get(k) for k in ('migrated_keys','resident_keys')}
        others[cfg].update(compressed_witness=v['totals']['compressed_witness'],
                           held_complete_bytes=v['held_windows']['held_complete_bytes'])
    return dict(case=case,rows=len(rows),dates=dates,source=origin,distribution=information(frames),
                fixed_hash_seed=SEED.hex(),local_seed_byte_cost=32,
                attached_original_dates=len(attachments),checkpoint_only_hashes_sha256=sha256(b''.join(attachments)).hexdigest(),
                update=prices,storage=archive(snaps),queries=fees,
                prior_one_way=others,prior_registered_modes=list(base['arms']),clairvoyant_huffman=static_huffman(frames),
                weighted_finger_prior={k:registered_or_birth_ids(frames,known=flag) for k,flag in
                                       [('registered_names',True),('growing_birth_slots',False)]},
                scope='all original mapper labels and raw windows independently replayed; held locally verified derived root; no new stock zk receipt for the treap')


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('cases',nargs='*')
    args=p.parse_args()
    oracle_trial()
    OUT.mkdir(parents=True,exist_ok=True)
    for c in args.cases:
        report=run(c)
        (OUT/(c+'-weighted-treap.json')).write_text(json.dumps(report,indent=2)+'\n')
        print(c,report['distribution'],report['update'],report['queries'],flush=True)
