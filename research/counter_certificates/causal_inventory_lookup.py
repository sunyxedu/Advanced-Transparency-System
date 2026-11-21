"""Use one verified live-row inventory for key gaps, latest values and complete earlier original windows."""

from bisect import bisect_left, bisect_right

import causal_inventory as inv
from counted_occurrence_log import anchors
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
import hash_row_forest as hashes
from packed_digit_runs import require
from rfc_catalog_query import verify_consistency
from vindex_history import digest, uint


def all_witnesses(be, factors, selected=None):
    """Spend one scan on nonrequested factors; batch only the distinct requested addresses."""
    ids=sorted(factors) if selected is None else sorted(set(selected))
    chosen=set(ids)
    require(chosen <= factors.keys(),"unknown requested live token")
    base=be.base
    for i,p in factors.items():
        if i not in chosen:
            base=pow(base,p,be.modulus)
    levels=[[(i,factors[i]) for i in ids]]
    while len(levels[-1])>1:
        nodes=levels[-1]
        parent=[(nodes[j][0],nodes[j][1]*nodes[j+1][1]) for j in range(0,len(nodes)-1,2)]
        if len(nodes)%2:
            parent.append(nodes[-1])
        levels.append(parent)
    table={}
    def visit(level,index,g):
        if level==0:
            table[levels[0][index][0]]=be.wire(g)
            return
        j=2*index
        lower=levels[level-1]
        if j+1==len(lower):
            visit(level-1,j,g)
        else:
            visit(level-1,j,pow(g,lower[j+1][1],be.modulus))
            visit(level-1,j+1,pow(g,lower[j][1],be.modulus))
    if ids:
        visit(len(levels)-1,0,base)
    return table


class Snapshot:
    def __init__(self,archive,cut,seal,*,labels=None):
        self.archive,self.p,self.cut,self.state,self.seal=archive,archive.p,cut,cut.state,seal
        self.z=self.p.seal.verify(cut.anchor(self.p),seal)
        self.live=archive.live_at(cut.state.size)
        self.keys=sorted(k for k in self.live if k is not None)
        factors={row.ordinal:archive.factors[row.ordinal] for row in self.live.values()}
        selected=None if labels is None else [self.row(route(name)).ordinal for name in labels]
        self.witnesses=all_witnesses(self.p.seal.be,factors,selected)

    def row(self,key):
        i=bisect_right(self.keys,key)
        return self.live[self.keys[i-1] if i else None]

    def query(self,label,low,high,latest):
        require(uint(low) and uint(high) and low<=high<=self.state.size and type(latest) is bool,"invalid raw window")
        key=route(label)
        row=self.row(key)
        require(row.ordinal in self.witnesses,"uncached live-row witness")
        identity=[row.wire(),self.witnesses[row.ordinal]]
        if row.key!=key:
            return caps.encode([identity,None,None,[],[]])
        a=self.archive
        positions=a.positions[key]
        left=None if latest else bisect_left(positions,low,0,row.count)
        right=bisect_left(positions,high,0,row.count)
        indices=[r for r in anchors(left,right,row.count) if r!=row.count]
        opened=[[a.events[key][r-1],a.postings[key].opening(row.count,r-1)] for r in indices]
        selected=([right] if right and positions[right-1]>=low else []) if latest else range(left+1,right+1)
        values=[[positions[r-1],a.records[positions[r-1]]] for r in selected]
        return caps.encode([identity,left,right,opened,values])


def query(p,state,z,label,low,high,latest,packet):
    p.valid(state)
    require(uint(low) and uint(high) and low<=high<=state.size and type(latest) is bool,"invalid original extent")
    v=caps.decode(packet)
    require(type(v) is list and len(v)==5 and type(v[0]) is list and len(v[0])==2 and
            type(v[3]) is list and type(v[4]) is list,"incorrect inventory query")
    identity,left,right,opened,values=v
    row=inv.Row.parse(identity[0],state.produced)
    be=p.seal.be
    witness=be.unit(identity[1])
    require(be.normalize(pow(witness,p.factor(row),be.modulus))==be.unit(z),"row missing from the certified live inventory")
    key=route(label)
    if row.key!=key:
        require((row.key is None or row.key<key) and (row.successor is None or key<row.successor) and left is None
                and right is None and not opened and not values,"unproven key gap")
        return ()
    c=row.count
    require(row.last<state.size and uint(right) and right<=c and
            (left is None if latest else uint(left) and left<=right),"incorrect occurrence ranks")
    ranks=[r for r in anchors(left,right,c) if r!=c]
    require(len(opened)==len(ranks),"missing or additional rank boundary")
    events={c:[c,row.last,row.leaf,row.chain]}
    pp=p.posts(key)
    pin=hashes.Pin(c,row.postings)
    for r,entry in zip(ranks,opened,strict=True):
        require(type(entry) is list and len(entry)==2 and type(entry[0]) is list and len(entry[0])==4,"invalid occurrence")
        item,proof=entry
        require(uint(item[0]) and item[0]==r and uint(item[1]) and item[1]<state.size and digest(item[2]) and
                digest(item[3]) and hashes.read(pp,pin,r-1,proof)==p.event_leaf(key,item),"incorrect historical occurrence")
        events[r]=item
    require((not right or events[right][1]<high) and (right==c or events[right+1][1]>=high),"bad upper cutoff")
    if latest:
        needed=bool(right and events[right][1]>=low)
        require(len(values)==int(needed),"wrong latest value count")
        if not needed:
            return ()
        item=values[0]
        require(type(item) is list and len(item)==2 and uint(item[0]) and item[0]==events[right][1] and
                type(item[1]) is bytes and TreeHash.leaf(item[1])==events[right][2],"different raw latest record")
        return ((item[0],item[1]),)
    require((not left or events[left][1]<low) and len(values)==right-left,"bad lower cutoff or output size")
    chain=events[left][3] if left else p.start(key)
    last=events[left][1] if left else -1
    answer=[]
    for r,item in enumerate(values,left+1):
        require(type(item) is list and len(item)==2 and uint(item[0]) and low<=item[0]<high and last<item[0] and
                type(item[1]) is bytes,"invalid raw occurrence")
        last,data=item
        event=p.event(key,r,last,TreeHash.leaf(data),chain)
        chain=event[3]
        answer.append((last,data))
    if right>left:
        require(event==events[right],"different original history chain")
    return tuple(answer)


def read_original(p,cut,seal,size,raw,bridge,label,low,high,latest,packet):
    state=cut.state
    require(uint(size) and size<=state.size and uint(high) and high<=size,"query beyond the pinned original")
    verify_consistency(size,state.size,raw,state.raw,bridge)
    z=p.seal.verify(cut.anchor(p),seal)
    return query(p,state,z,label,low,high,latest,packet)
