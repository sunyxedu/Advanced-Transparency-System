"""Use nonempty historical route patterns to interpret the unmodified bit-index-only BI Patricia forks."""

from dataclasses import dataclass
from functools import lru_cache

from balance_radix import Head
from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require
import single_posting_merkle as pat


ALL=(1<<256)-1
UNKNOWN=object()


@dataclass(frozen=True,slots=True)
class Cell:
    digest: bytes
    bit: int=-1
    left: object=None
    right: object=None
    key: int|None=None
    head: Head|None=None
    sample: int|None=None


class Bank:
    def __init__(self,route_dictionary=()):
        self.cells=[]
        self.indices={}
        self.patterns={}
        self.snapshots=[]
        self.high=-1
        self.births={}
        self.names=sorted(set(route_dictionary))
        self.name_ids={k:j for j,k in enumerate(self.names)}

    def remember(self,cell):
        if cell is None:return
        previous=self.indices.get(cell.digest)
        if previous is not None and (self.cells[previous].sample is not None or cell.sample is None):return
        self.indices[cell.digest]=len(self.cells);self.cells.append(cell)
        if cell.key is not None and cell.key not in self.name_ids:
            self.name_ids[cell.key]=len(self.names);self.names.append(cell.key)

    def licensed(self,at):
        return [p for p,bound in self.patterns.items() if bound<=at]

    def carried(self,k,at):
        if k in self.births and at<self.births[k]:return None
        if at>self.high:return UNKNOWN
        for later,node in self.snapshots:
            if later<at:continue
            v=node
            while v is not None and v.bit>=0:
                if v.sample is not None and ((k^v.sample)>>(256-v.bit)):
                    v=None;break
                v=v.right if pat.direction(k,v.bit) else v.left
            if v is None:return None
            if v.key is None:continue
            if v.key!=k:return None
            if v.head.last<=at:return v.head
            if v.head.count==1:return None
        return UNKNOWN


def common(bit,known,sample=None):
    mask=ALL^((1<<(256-bit))-1)
    if sample is not None:return mask,sample&mask
    which=value=0
    for m,x in known:
        m=m&mask;x=x&m
        require(not ((value^x)&which&m),'incompatible authentic route patterns')
        which|=m;value|=x
    return which,value


def split_known(known,bit):
    mask=1<<(255-bit)
    return ([(m,x) for m,x in known if m&mask and not x&mask],
            [(m,x) for m,x in known if m&mask and x&mask])


def material_leaf(node,query_ids,heads,bank):
    k=node.key
    if k in query_ids:
        j=query_ids[k]
        require(heads[j]==node.head,'incorrect locally supplied native terminal')
        return b'\x04'+varint(j)
    suffix=varint(node.head.last)+varint(node.head.count)+node.head.posting
    if k in bank.name_ids:return b'\x05'+varint(bank.name_ids[k])+suffix
    return b'\x03'+k.to_bytes(32,'big')+suffix


def hidden(node,bank):
    if node is None:return b'\0'
    j=bank.indices.get(node.digest)
    return b'\x02'+varint(j) if j is not None else b'\x01'+node.digest


def encode(root,routes,heads,bank,*,at,reuse=True,depth=0):
    """Return a proof, optionally exposing the first depth fork levels to seed later reads."""
    key_ids={k:j for j,k in enumerate(routes)}
    require(len(key_ids)==len(routes)==len(heads),'repeated target route')
    pending=[k for k in routes if not reuse or bank.carried(k,at) is UNKNOWN]
    if not pending and not depth:return b''
    def branch(node,left,right):
        return b'\x06'+bytes([node.bit])+left+right
    def atom(node):
        carry=bank.indices.get(node.digest)
        if carry is not None and bank.cells[carry].key is not None:return hidden(node,bank)
        return material_leaf(node,key_ids,heads,bank)
    @lru_cache(maxsize=None)
    def anchor_key(digest):
        node=anchors[digest]
        if type(node) is pat.Leaf:return atom(node)
        carry=bank.indices.get(node.digest)
        if carry is not None and bank.cells[carry].sample is not None:return hidden(node,bank)
        a,b=node.left,node.right
        # Exact current wire size includes prefix-compressed names and previously
        # authenticated digest references. A closest leaf need not be cheapest.
        anchors[a.digest]=a;anchors[b.digest]=b
        first=branch(node,anchor_key(a.digest),hidden(b,bank))
        second=branch(node,hidden(a,bank),anchor_key(b.digest))
        return first if len(first)<=len(second) else second
    anchors={}
    def visit(node,queries,known,remaining):
        if node is None:return b'\0'
        if not queries and remaining<=0:return hidden(node,bank)
        if type(node) is pat.Leaf:return atom(node)
        bit=node.bit;digit=1<<(255-bit)
        if reuse:lo,prefix=common(bit,known)
        else:lo,prefix=0,0
        work=[k for k in queries if k&lo==prefix]
        actual=node.anchor.key
        width=ALL^((1<<(256-bit))-1)
        within=[k for k in work if (k^actual)&width==0]
        if not within and work and remaining<=0:
            anchors[node.digest]=node
            return anchor_key(node.digest)
        if work!=within and remaining<=0:
            # Any concrete current descendant reached by the retained targets can
            # certify *all* skipped prefix bits. An opaque temporal fork alone
            # cannot, so compare the safe lane-routing and explicit-anchor forms.
            if not known:work=within
        left,right=split_known(known,bit)
        return branch(node,visit(node.left,[k for k in work if not k&digit],left,remaining-1),
                           visit(node.right,[k for k in work if k&digit],right,remaining-1))
    return visit(root,pending,bank.licensed(at) if reuse else (),depth)


def decode(packet,root,routes,heads,bank,*,at,reuse=True,items=None):
    require(type(at) is int and 0<=at<1<<64 and len(routes)==len(heads)==len(set(routes)),
            'incorrect native lookup declarations')
    pending=[];cross=0
    for k,w in zip(routes,heads,strict=True):
        previous=bank.carried(k,at) if reuse else UNKNOWN
        if previous is UNKNOWN:pending.append((k,w))
        else:require(previous==w,'wrong cross-time terminal');cross+=1
    if not packet:
        require(not pending,'missing original directory verification')
        return dict(forks=0,leaves=0,previous_cells=0,temporal_exclusions=0,cross_time_terminals=cross,new_patterns=0)
    r=Reader(packet);new=[];referenced=set();forks=leaves=references=0
    def parse(parent=-1):
        nonlocal forks,leaves,references
        tag=r.number(1)
        if tag==0:
            require(parent<0,'empty historical branch child');return None
        if tag==1:node=Cell(r.take(32))
        elif tag==2:
            j=natural(r);require(j<len(bank.cells),'unknown earlier native cell');node=bank.cells[j]
            require(node.bit<0 or parent<node.bit,'misplaced historical fork');references+=1;referenced.add(node.digest)
        elif tag in (3,4,5):
            if tag==4:
                j=natural(r);require(j<len(routes) and heads[j] is not None,'incorrect current target leaf')
                k,h=routes[j],heads[j]
            else:
                if tag==3:k=int.from_bytes(r.take(32),'big')
                else:
                    j=natural(r);require(j<len(bank.names),'unknown route key');k=bank.names[j]
                h=Head(natural(r),natural(r),r.take(32))
            require(h.last<=at,'posting head exceeds its authenticated source prefix')
            node=Cell(pat.leaf(k,h).digest,key=k,head=h,sample=k);leaves+=1
        else:
            require(tag==6,'invalid historical Patricia operation');bit=r.number(1)
            require(parent<bit<256,'invalid split order')
            a,b=parse(bit),parse(bit)
            for child,side in ((a,0),(b,1)):
                require(child.sample is None or pat.direction(child.sample,bit)==side,'invalid known branch side')
            if a.sample is not None and b.sample is not None:
                require((a.sample^b.sample).bit_length()==256-bit,'different native compressed prefix')
            sample=a.sample if a.sample is not None else b.sample
            node=Cell(pat.fork_hash(bit,a.digest,b.digest),bit,a,b,sample=sample);forks+=1
        new.append(node);return node
    node=parse();r.done()
    require((node.digest if node else pat.EMPTY)==root,'incorrect native source directory')
    learned={};named={};stops=0
    def learn(pattern,bound):
        learned[pattern]=min(learned.get(pattern,bound),bound)
    def inspect(v,targets,known,carried,cached=False):
        nonlocal stops
        if v is None:
            require(all(w is None for _,w in targets),'positive in empty original state');return
        cached=cached or v.digest in referenced
        if cached and not targets:
            if carried[0]:learn(carried,at)
            if v.sample is not None:learn((ALL,v.sample),at)
            return
        if v.key is not None:
            require(v.head.last<=at,'reused leaf is newer than original issuance')
            require(all((v.head if v.key==k else None)==w for k,w in targets),'wrong present/absent native route')
            learn((ALL,v.key),v.head.last-v.head.count+1)
            if v.head.count==1:named[v.key]=v.head.last
            return
        if v.bit<0:
            require(not targets,'target hidden inside uncertified fork')
            if carried[0]:learn(carried,at)
            return
        m,x=common(v.bit,known,v.sample)
        # The old witnesses are licensed by independently checked earlier
        # canonical monotone source roots; a producer-provided name is insufficient.
        if v.sample is None and m:stops+=sum((k&m)!=x for k,_ in targets)
        wrong=[w for k,w in targets if k&m!=x]
        require(all(w is None for w in wrong),'rejected historical present route')
        keep=[(k,w) for k,w in targets if k&m==x]
        left,right=split_known(known,v.bit)
        require(not ((x^carried[1])&m&carried[0]),'inconsistent ancestor routing facts')
        m|=carried[0];x|=carried[1]
        digit=1<<(255-v.bit)
        inspect(v.left,[(k,w) for k,w in keep if not k&digit],left,(m|digit,x),cached)
        inspect(v.right,[(k,w) for k,w in keep if k&digit],right,(m|digit,x|digit),cached)
    inspect(node,pending,bank.licensed(at) if reuse else (),(0,0))
    for v in new:bank.remember(v)
    if items is not None:
        from nested_binary_control import head as commitment
        require(len(items)==len(heads),'wrong proven native birth vector')
        for k,h,item in zip(routes,heads,items,strict=True):
            if item is not None:
                require(commitment(item)==h,'unverified native birth preimage')
                first=item.ref.first+1
                named[k]=first;learn((ALL,k),first)
    for k,first in named.items():
        require(bank.births.setdefault(k,first)==first,'contradictory original key birth')
    for p,bound in learned.items():bank.patterns[p]=min(bank.patterns.get(p,bound),bound)
    bank.snapshots.append((at,node))
    bank.high=max(bank.high,at)
    return dict(forks=forks,leaves=leaves,previous_cells=references,temporal_exclusions=stops,
                cross_time_terminals=cross,new_patterns=len(learned))
