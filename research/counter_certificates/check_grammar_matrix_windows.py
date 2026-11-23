"""Construct original RFC heads for Boolean matrix products and verify compressed historical answers."""

import argparse
from hashlib import sha256
from itertools import combinations,permutations,product
from fractions import Fraction
from math import comb
import json
from pathlib import Path
from random import Random
from time import perf_counter_ns
from unittest.mock import patch

import external_prefix_caps as caps
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import grammar_window_projection as gw
from rank_page_cover import Directory
from verified_merkle_grammar import MAGIC, encodings, verify


class Builder:
    def __init__(self):
        self.terms=[]
        self.hashes=[]
        self.idx={}

    def term(self,obj):
        if obj in self.idx:return self.idx[obj]
        v=TreeHash.leaf(obj) if type(obj) is bytes else TreeHash.join(*(self.hashes[i] for i in obj))
        i=len(self.terms);self.idx[obj]=i;self.terms.append(obj);self.hashes.append(v)
        return i

    def perfect(self,values):
        nodes=list(values)
        while len(nodes)>1:
            nodes=[self.term((nodes[i],nodes[i+1])) for i in range(0,len(nodes),2)]
        return nodes[0]

    def packet(self):
        wire=bytearray(MAGIC+b'G'+varint(len(self.terms)))
        for v in self.terms:
            if type(v) is bytes:wire.extend(b'L'+varint(len(v))+v)
            else:wire.extend(b'B'+varint(v[0])+varint(v[1]))
        return bytes(wire)


def name(j):
    return b'K'+j.to_bytes(4,'big')


def matrix_source(a,b):
    d=len(a)
    assert d and d&(d-1)==0 and len(b)==d and all(len(row)==d for rows in (a,b) for row in rows)
    builder=Builder();basis={};pins={};heads=Directory(TreeHash,False)
    def block(k):
        if k not in basis:
            vals=[name(j) if k is not None and b[k][j] else b'' for j in range(d)]
            basis[k]=builder.perfect(builder.term(x) for x in vals)
        return basis[k]
    rows=[]
    for i,row in enumerate(a,1):
        node=builder.perfect(block(k if value else None) for k,value in enumerate(row))
        rows.append(node);heads.append_leaf(builder.hashes[node])
        pins[i*d*d]=heads.root()
    root=builder.perfect(rows)
    assert root+1==len(builder.terms) and builder.hashes[root]==pins[d**3]
    raw=verify(d**3,pins[d**3],builder.packet(),lambda rows:((v,) if v else () for v in rows))
    return raw,pins,len(builder.packet())


def query_matrix(d,mode):
    return [((i+1)*d*d,i*d*d,(i+1)*d*d,name(j),mode) for i in range(d) for j in range(d)]


def check_matrix(a,b,*,full,measure=False):
    d=len(a);n=d**3
    source,pins,wire=matrix_source(a,b)
    trace=gw.Trace.from_machine(source,b'',lambda state,raw:(state,(raw,) if raw else ()))
    assert len(trace.nodes)==len(source.nodes)
    before=perf_counter_ns()
    left=[sum(int(bit)<<i for i,bit in enumerate(row)) for row in a]
    right=[sum(int(b[i][j])<<i for i in range(d)) for j in range(d)]
    overlap=[x&y for x in left for y in right]
    counts=[v.bit_count() for v in overlap]
    matrix_ns=perf_counter_ns()-before
    q=query_matrix(d,'count')
    t=perf_counter_ns()
    for _ in range(1 if measure else 0):
        deterministic=[]
        for j in range(d):
            vals=trace.projection({name(j):1})
            deterministic.append([sum(vals[s] for s in trace.cover(i*d*d,(i+1)*d*d)) for i in range(d)])
        assert counts==[deterministic[j][i] for i in range(d) for j in range(d)]
    exact_ns=perf_counter_ns()-t
    packed_ns=0;packed_limbs=0
    if measure:
        # Honest deterministic packed all-key counters from the grammar. A
        # big-int operation touches all its live limbs; the wall time uses
        # Python's compiled big-integer implementation.
        t=perf_counter_ns()
        packed_limbs=gw.certified_counts_packed(trace,q,counts,pins)['packed_node_limbs']
        packed_ns=perf_counter_ns()-t
    t=perf_counter_ns();result=gw.certified_counts(trace,q,counts,pins);check_ns=perf_counter_ns()-t
    assert result['channels']==1
    latest=[]
    if full:
        rows=[name(j) if a[i][k] and b[k][j] else b'' for i in range(d) for k in range(d) for j in range(d)]
        direct=Directory(TreeHash,False)
        for i,v in enumerate(rows,1):
            direct.append_leaf(TreeHash.leaf(v))
            if i in pins:assert direct.root()==pins[i]
        lists=[]
        for h,mask in enumerate(overlap):
            i,j=divmod(h,d);points=[i*d*d+k*d+j for k in range(d) if mask>>k&1]
            lists.append(points);latest.append(points[-1] if points else None)
            assert points==[p for p in range(i*d*d,(i+1)*d*d) if rows[p]==name(j)]
            if points:assert (points[-1]//d)%d==mask.bit_length()-1
        gw.certified_reports(trace,query_matrix(d,'full'),lists,pins)
        gw.certified_reports(trace,query_matrix(d,'latest'),latest,pins)
    return dict(d=d,original_records=n,raw_grammar_nodes=len(source.nodes),source_wire_bytes=wire,
                semantic_nodes=len(trace.nodes),returned_counts=d*d,full_expanded_tree_nodes=2*n-1,
                original_frontier_anchors=len(pins),count_proof_bytes=len(caps.encode(counts)),
                deterministic_column_nodes=d*len(trace.nodes),two_round_projected_nodes=result['projected_nodes'],
                column_baseline_ns=exact_ns if measure else None,randomized_verification_ns=check_ns,
                packed_deterministic_counts_ns=packed_ns if measure else None,bitset_matrix_counts_ns=matrix_ns,
                packed_limb_storage=packed_limbs if measure else None,
                latest_and_complete_native_windows=(2*d*d if full else 0),root=pins[n].hex())


def reject(f):
    try:f()
    except ValueError:return
    raise AssertionError('invalid window evidence accepted')


def stateful():
    # With the same native term, an even/odd entering state can yield different outputs.
    raw=[b'a',b'a',b'b',b'a']*17
    tree=Directory(TreeHash,True)
    for v in raw:tree.append_leaf(TreeHash.leaf(v))
    n=len(raw);wire=encodings(raw)[1];src=verify(n,tree.at(n).root,wire,lambda rows:(() for _ in rows))
    def step(s,v):
        t=(s[0]+1+(v==b'b'))%3
        return bytes([t]),(v,bytes([t])) if s[0] else (v,)
    source=gw.Trace.from_machine(src,b'\0',step)
    s=b'\0';labels=[]
    for v in raw:
        s,ks=step(s,v);labels.append(set(ks))
    assert source.end==s and source.leaf_calls>len(set(raw))
    assert [source.at(i)[1] for i in range(n)]==labels
    req=[];claims=[];pins={r:tree.at(r).root for r in (0,3,12,31,51,n)}
    for k in [b'a',b'b',b'never',b'\0',b'\1',b'\2']:
        for r in sorted(pins):
            for lo in {0,r//3,r}:
                hits=[i for i in range(lo,r) if k in labels[i]]
                for mode,value in [('full',hits),('latest',hits[-1] if hits else None)]:
                    req.append((r,lo,r,k,mode));claims.append(value)
    counts=gw.certified_reports(source,req,claims,pins)
    missing=[claims[i] for i in range(len(claims))]
    j=next(i for i,(q,v) in enumerate(zip(req,claims)) if q[-1]=='full' and len(v)>1)
    missing[j]=missing[j][:-1]
    reject(lambda:gw.certified_reports(source,req,missing,pins))
    reject(lambda:gw.certified_reports(source,req,claims,{**pins,12:bytes(32)}))
    reject(lambda:verify(n,tree.at(n).root,wire[:-1]+bytes([wire[-1]^1]),lambda r:(() for _ in r)))
    return dict(original=n,grammar=len(src.nodes),reached_pairs=len(source.nodes),terminal_calls=source.leaf_calls,
                windows=len(req),channels=counts['channels'])


def support_tests():
    source,pins,_=matrix_source([[1,1],[1,0]],[[1,0],[0,1]])
    t=gw.Trace.from_machine(source,b'',lambda s,r:(s,(r,) if r else ()))
    q=query_matrix(2,'count');v=[1,1,1,0]
    ranges,keys,cells,_,_=gw.compile_obligations(t,q,v,pins)
    cover=[t.cover(a,b) for a,b in ranges]
    tests=[]
    with patch('grammar_window_projection.FIELD',5):
        honest=gw.support_packet(cells)
        tag,edge,factor=caps.decode(honest)
        # The mask is false for the second row, since its U coefficient is now 2.
        dishonest=caps.decode(honest);dishonest[2][0][0][1][1]=2
        invalid=dict(cells);invalid[0,1]=2
        for packet,claimed in [(honest,cells),(honest,invalid),(caps.encode(dishonest),cells),
                               (caps.encode(dishonest),invalid)]:
            w,fac=gw._support(packet,claimed,2,2)
            accepted=sum(gw._trial(t,keys,claimed,cover,w,fac,x) for x in product(range(5),repeat=2))
            tests.append(accepted)
        no=caps.decode(honest);no[1][0][2]=0
        reject(lambda:gw._support(caps.encode(no),cells,2,2))
    assert tests[0]==25 and max(tests[1:])<=5
    # Rank-two off-diagonal mask M_ij=i-j on the real large field, tested for
    # correct weighted sparse support independently of public rectangle grouping.
    d=6;xs=[i+1 for i in range(d)]
    raw=[name(j) for j in range(d) for _ in range(2)]
    base=Directory(TreeHash,False)
    for v in raw:base.append_leaf(TreeHash.leaf(v))
    s=verify(len(raw),base.root(),encodings(raw)[1],lambda rows:(() for _ in rows))
    t=gw.Trace.from_machine(s,b'',lambda state,row:(state,(row,)))
    req=[(len(raw),i,i+2,name(j),'count') for i in range(d) for j in range(d) if i!=j]
    values=[raw[a:b].count(k) for _,a,b,k,_ in req]
    rg,ks,cs,_,_=gw.compile_obligations(t,req,values,{len(raw):base.root()})
    weights=[[i,j,(xs[i]-xs[j])%gw.FIELD] for i,j in sorted(cs)]
    ones=[[i,1] for i in range(d)]
    fac=[[[[i,xs[i]] for i in range(d)],ones],[ones,[[j,(-xs[j])%gw.FIELD] for j in range(d)]]]
    packet=caps.encode([b'GRmask01',weights,fac])
    out=gw.certified_counts(t,req,values,{len(raw):base.root()},packet)
    return dict(exhaustive_private_challenges=tests,two_term_hollow_matrix=out['channels'])


def bucket_start(x):
    return 0 if x==0 else 1<<(x.bit_length()-1)


def sampling_bound():
    tested=0
    for d in (1,2,4,8,16,32,64,128,256):
        for t in range(1,d+1):
            predicted=Fraction(sum(comb(d-1-bucket_start(x),t-1) for x in range(d))*t,
                               d*comb(d-1,t-1))
            assert predicted<=2-Fraction(t,d)
            if d<=8:
                all_hits=0
                for ids in combinations(range(d),t):
                    bucket=bucket_start(min(ids))
                    all_hits+=sum(bucket_start(x)==bucket for x in ids)
                assert Fraction(all_hits,comb(d,t))==predicted
            tested+=1
    return tested


def adaptive_reports(a,b,order):
    """Execute all actual complete-report queries before retaining their Boolean product."""
    d=len(order)
    shifted=[[row[k] for k in order] for row in a]
    source,pins,_=matrix_source(shifted,[b[k] for k in order])
    trace=gw.Trace.from_machine(source,b'',lambda state,raw:(state,(raw,) if raw else ()))
    cols=[source.column(name(j)) for j in range(d)]
    remaining={(i,j) for i in range(d) for j in range(d)}
    found={};queries=records=0
    for lo,hi in [(0,1),*((1<<h,2<<h) for h in range(d.bit_length()-1))]:
        todo=sorted(remaining);req=[];answers=[]
        for i,j in todo:
            start,stop=i*d*d+lo*d,i*d*d+hi*d
            req.append(((i+1)*d*d,start,stop,name(j),'full'))
            answers.append([p for p,_ in cols[j].history(start,stop)])
        gw.certified_reports(trace,req,answers,pins)
        for (i,j),ps in zip(todo,answers,strict=True):
            if ps:
                found[i,j]=[order[(p//d)%d] for p in ps]
                remaining.remove((i,j))
        queries+=len(todo);records+=sum(map(len,answers))
    assert queries<=(1+d.bit_length()-1)*d*d
    assert all(((i,j) in found)==any(a[i][k] and b[k][j] for k in range(d)) for i in range(d) for j in range(d))
    assert all(a[i][k] and b[k][j] for (i,j),ks in found.items() for k in ks)
    return queries,records,len(found)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--scale',type=int,nargs='*',default=[8,16,32,64,128])
    a=p.parse_args()
    cases=0
    for bits in product(range(2),repeat=8):
        check_matrix([bits[0:2],bits[2:4]],[bits[4:6],bits[6:8]],full=True);cases+=1
    rng=Random(770671);sizes=[]
    for d in a.scale:
        matrices=[[[rng.getrandbits(1) for _ in range(d)] for _ in range(d)] for _ in range(2)]
        sizes.append(check_matrix(*matrices,full=d<=8,measure=True))
    sample_matrices=[[[rng.getrandbits(1) for _ in range(4)] for _ in range(4)] for _ in range(2)]
    sample=[adaptive_reports(*sample_matrices,p) for p in permutations(range(4))]
    assert sum(x[1] for x in sample)<=2*sum(x[2] for x in sample)
    print(json.dumps(dict(exhaustive_two_by_two_products=cases,stateful=stateful(),support=support_tests(),sizes=sizes,
                          cost_distributions=sampling_bound(),verified_sampling_permutations=len(sample),
                          sampled_complete_queries=sum(x[0] for x in sample),sampled_all_returned=sum(x[1] for x in sample)),
                     sort_keys=True))
