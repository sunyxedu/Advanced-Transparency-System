"""Check simultaneous disjoint band gates in genuine fixed Patricia point proof syntax."""

from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from random import Random

from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from native_archive_orbit import boundaries,reverse_bits
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_external_audit import mpt_leaf,mpt_join,verify_lookup,split


@dataclass(frozen=True)
class Node:
    born:int
    digest:bytes


class History:
    def __init__(self,h):
        self.h=h;self.d=1<<h
        self.names=[b'k'+format(i,f'0{h}b').encode() for i in range(self.d)]
        self.post=[Directory(TreeHash,True) for _ in self.names]
        self.levels=[[] for _ in range(h+1)]
        self.bits=[None]
        for i,k in enumerate(self.names):
            self.post[i].append_leaf(TreeHash.leaf(i.to_bytes(8,'big')))
            self.levels[0].append(Node(-1,mpt_leaf(k,self.post[i].root())))
        for j in range(1,h+1):
            half=1<<(j-1)
            self.bits.append(split(self.names[0],self.names[half]))
            layer=self.levels[j-1]
            for i in range(0,len(layer),2):
                assert split(self.names[i*half],self.names[(i+1)*half])==self.bits[j]
                self.levels[j].append(Node(-1,mpt_join(self.bits[j],layer[i].digest,layer[i+1].digest)))

    def update(self,t):
        i=reverse_bits(t%self.d,self.h)
        self.post[i].append_leaf(TreeHash.leaf((self.d+t).to_bytes(8,'big')))
        self.levels[0][i]=Node(t,mpt_leaf(self.names[i],self.post[i].root()))
        made=[]
        for j in range(1,self.h+1):
            i>>=1
            l,r=self.levels[j-1][2*i:2*i+2]
            v=Node(t,mpt_join(self.bits[j],l.digest,r.digest))
            self.levels[j][i]=v;made.append(v.digest)
        return made

    def proof(self,slot):
        i=slot
        proof=bytearray();words=[]
        for j in range(self.h):
            sibling=self.levels[j][i^1].digest
            proof.extend(varint(self.bits[j+1])+sibling);words.append(sibling);i>>=1
        verify_lookup(self.levels[-1][0].digest,self.names[slot],self.post[slot].root(),bytes(proof))
        return words

    def actual_band(self,j,root,depth,first):
        chosen={}
        todo=[(j,root)]
        while todo:
            level,site=todo.pop()
            node=self.levels[level][site]
            if node.born<first:continue
            l,r=self.levels[level-1][2*site:2*site+2]
            address=b'\1'+varint(self.bits[level])+l.digest+r.digest
            assert sha256(address).digest()==node.digest
            chosen[level,site]=(node,address)
            if j-level+1<depth:
                todo.extend(((level-1,2*site),(level-1,2*site+1)))
        return chosen


def expected_shape(height,j,t,depth,stride):
    period=1<<(height-j)
    writes=[t-period//2-k*period for k in range(stride)]
    output={}
    for u in reversed(writes):
        slot=reverse_bits(u%(1<<height),height)
        for a in range(depth):
            level=j-a
            output[level,slot>>level]=u
    return output,writes[-1]


def witness_patterns(chosen,root,exposed):
    keys=sorted(chosen,key=lambda p:(-p[0],p[1]))
    assert keys[0]==root and chosen[root][0].digest==exposed
    n=len(keys)
    samples=range((1<<n)-1) if n<=11 else [Random(91+n+i).randrange((1<<n)-1) for i in range(128)]
    tested=0
    for bits in samples:
        missing=next(k for i,k in enumerate(keys) if not (bits>>i&1))
        j,b=missing;value=chosen[missing][0].digest
        if missing==root:
            assert value==exposed
        else:
            parent=(j+1,b//2)
            assert bits>>keys.index(parent)&1
            assert chosen[parent][1][-64+32*(b%2):][:32]==value
        tested+=1
    return tested


def check(h,depth,stride,batch,*,require_disjoint=True):
    D=1<<h
    assert 1<=stride<=1<<depth and batch>0 and batch&(batch-1)==0 and batch<=D
    if require_disjoint:assert stride%2==1
    hmax=h-(batch.bit_length()-1)-1
    bands=list(range(depth,hmax+1,depth))
    assert bands
    expected_width=sum(min(stride,1<<a) for a in range(depth))
    history=History(h)
    warm={n.digest for level in history.levels for n in level}
    heads=set();charged=set();addresses=set();versions=set()
    overlaps=0;queries=0;roots=0;patterns=0;seen={}
    samples=[]
    for t in range(4*D):
        updated=history.update(t)
        if t<D:warm.update(updated)
        if (t+1)%batch:continue
        heads.add(history.levels[-1][0].digest)
        # The middle window excludes every warm-up version and a tail cycle
        # ensures even the complete last snapshot can be supplied for free.
        for moment in range(max(t+1-batch,2*D),min(t+1,3*D)):
            if moment%stride:continue
            slot=reverse_bits(moment%D,h)
            words=history.proof(slot);queries+=1
            for j in bands:
                root=(slot>>j)^1
                period=1<<(h-j)
                assert t-moment<period//2
                expected,first=expected_shape(h,j,moment,depth,stride)
                assert first>=D
                actual=history.actual_band(j,root,depth,first)
                assert {site:n.born for site,(n,_) in actual.items()}==expected
                assert len(actual)==expected_width and actual[j,root][0].born==moment-period//2
                assert actual[j,root][0].digest==words[j]
                if (j,root) in seen and require_disjoint:
                    assert moment-seen[j,root]==stride*period
                seen[j,root]=moment
                for (level,site),(node,address) in actual.items():
                    token=(level,site,node.born)
                    repeated=token in versions
                    assert repeated==(address in addresses)==(node.digest in charged)
                    overlaps+=repeated
                    charged.add(node.digest);versions.add(token);addresses.add(address)
                    if level!=j:assert (level+1,site//2) in actual
                if roots==0 or len(samples)<len(bands):
                    patterns+=witness_patterns(actual,(j,root),words[j])
                    samples.append({'query_update':moment,'actual_release_after':t,'height':j,'site':root,
                                    'root_sha256':words[j].hex(),'gates':len(actual)})
                roots+=1
    last={n.digest for level in history.levels for n in level}
    assert not charged.intersection(warm|heads|last)
    assert roots==queries*len(bands)
    if require_disjoint:
        assert overlaps==0 and len(addresses)==roots*expected_width
    else:assert overlaps>0
    return dict(height=h,band_depth=depth,stride=stride,batch=batch,real_point_proofs=queries,
                charged_roots=roots,distinct_charged_hash_addresses=len(addresses),gates_per_root=expected_width,
                first_exposure_patterns=patterns,shared_gate_occurrences=overlaps,samples=samples)


def joint(h,k,depth,stride):
    size=1<<h;extra=k.bit_length()-1
    assert k==1<<extra and stride%2==1
    tree=History(h+extra);seen=set();queries=targets=0
    for t in range(3*size):
        for a in range(k):tree.update(k*t+a)
        if t<2*size or t%stride:continue
        selected=[region*size+reverse_bits(t%size,h) for region in range(k)]
        frontier={where:tree.levels[where[0]][where[1]].digest for where in boundaries(h+extra,selected)}
        known={**frontier,**{(0,i):tree.levels[0][i].digest for i in selected}}
        def rebuild(j,i):
            if (j,i) in known:return known[j,i]
            return mpt_join(tree.bits[j],rebuild(j-1,2*i),rebuild(j-1,2*i+1))
        assert rebuild(h+extra,0)==tree.levels[-1][0].digest
        for region,slot in enumerate(selected):
            for j in range(depth,h,depth):
                root=(slot>>j)^1
                expected,oldest=expected_shape(h,j,t,depth,stride)
                offset=reverse_bits(region,extra)
                actual=tree.actual_band(j,root,depth,k*oldest+offset)
                assert actual[j,root][0].digest==frontier[j,root]
                assert {(lev,(region<<(h-lev))+i):k*bt+offset for (lev,i),bt in expected.items()}=={
                    point:v[0].born for point,v in actual.items()}
                for _,address in actual.values():assert address not in seen;seen.add(address)
                targets+=1
        queries+=1
    return dict(local_height=h,regions=k,queries=queries,band_roots=targets,native_gate_addresses=len(seen))


if __name__=='__main__':
    result=[check(*args) for args in [(6,2,1,1),(8,3,3,1),(8,3,3,4),(9,4,5,2),(9,3,7,1),(10,4,9,2)]]
    shared=[joint(*args) for args in [(6,4,2,3),(8,2,3,3)]]
    bad=check(6,2,2,1,require_disjoint=False)
    output=Path('tmp/coded-historical-bands-2026-11-25/check.json')
    output.parent.mkdir(exist_ok=True,parents=True)
    output.write_text(json.dumps({'valid':result,'joint':shared,'even_stride_counterexample':bad},indent=2)+'\n')
    print([(d['height'],d['stride'],d['batch'],d['real_point_proofs'],d['charged_roots'],
            d['distinct_charged_hash_addresses']) for d in result],'even-stride overlaps',bad['shared_gate_occurrences'])
