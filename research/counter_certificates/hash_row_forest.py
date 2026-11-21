"""Hash-only historical ordinal backend for the same stable-slot and counted-event log interfaces."""

from struct import pack

import external_prefix_caps as caps
from immutable_run_forest import Pin
from packed_digit_runs import require
import rfc_typed_belt as belt
from vindex_history import digest, uint


class Profile:
    def __init__(self, backend, context, horizon):
        require(backend is None and digest(context) and uint(horizon) and 0 < horizon <= belt.MAX_COUNT,
                "invalid typed belt profile")
        self.backend, self.horizon = None,horizon
        self.context = caps.hashed(b"HB-suite",context,pack(">Q",horizon))
        self.stream = belt.Stream.PAYLOAD
        self.end = belt.commitment(self.stream,None)

    def pin(self,n,root):
        return Pin(n,caps.hashed(b"HB-root1",self.context,pack(">Q",n),root))

    def leaf(self,value):
        require(digest(value),"invalid row digest")
        return caps.hashed(b"HB-leaf1",self.context,value)


def parse(wire):
    require(type(wire) is bytes and len(wire)==36,"invalid typed sibling")
    tag = int.from_bytes(wire[:4],"big")
    item = belt.Item(tag//2,not tag%2,wire[4:])
    require(item.encoding()==wire,"noncanonical typed sibling")
    return item


def advance(p,old,row,packet):
    require(isinstance(old,Pin) and uint(old.count) and old.count < p.horizon,"invalid row transition")
    v = caps.decode(packet)
    require(type(v) is list and len(v)==4 and digest(v[0]) and p.pin(old.count,v[0])==old and
            type(v[1]) is list and len(v[1]) < belt.MAX_STEP_PIECES, "bad typed row carry")
    proof = belt.Increment(tuple(map(parse,v[1])),v[2],v[3])
    root = belt.verify_increment(p.stream,old.count,v[0],p.leaf(row),proof)
    return p.pin(old.count+1,root)


class Archive:
    def __init__(self,p):
        self.p,self.tree=p,belt.TypedBelt(p.stream)
        self.tops,self.values=[None],[]
        self.cuts=[p.pin(0,p.end)]

    def append(self,row):
        require(self.tree.manager.count < self.p.horizon,"row horizon reached")
        old = self.tree.root
        cut = self.tree.append_leaf(self.p.leaf(row))
        self.tops.append(self.tree._get(self.tree.manager.root))
        self.values.append(row)
        pin = self.p.pin(len(self.values),self.tree.root)
        self.cuts.append(pin)
        return pin,caps.encode([old,[x.encoding() for x in cut.prior],cut.old_program,cut.new_program])

    def opening(self,count,index):
        require(uint(count) and count < len(self.cuts) and uint(index) and index < count,"unknown typed belt leaf")
        node = self.tops[count]
        path=[]
        while node.left:
            if index < node.right.start:
                path.append([False,node.right.item.encoding()])
                node=node.left
            else:
                path.append([True,node.left.item.encoding()])
                node=node.right
        return caps.encode([self.values[index],list(reversed(path))])

    def consistency(self,m,n):
        require(uint(m) and uint(n) and m <= n < len(self.cuts),"unknown typed belt cuts")
        if not m or m==n:
            return caps.encode([])
        left,right=self.tops[m],self.tops[n]
        parts=belt.common(left,right)
        stop=sum(node.stop <= m for node in parts)
        require(stop and parts[stop-1].stop==m,"missing old cut")
        return caps.encode([[node.item.encoding() for node in parts],belt.program(left,parts[:stop]),belt.program(right,parts)])


def read(p,cp,index,packet):
    require(isinstance(cp,Pin) and uint(index) and uint(cp.count) and index < cp.count <= p.horizon,"invalid row lookup")
    v=caps.decode(packet)
    require(type(v) is list and len(v)==2 and type(v[1]) is list,"bad belt opening")
    row,path=v
    item,offset=belt.Item(1,True,p.leaf(row)),0
    for entry in path:
        require(type(entry) is list and len(entry)==2 and type(entry[0]) is bool,"bad sibling direction")
        sibling=parse(entry[1])
        if entry[0]:
            offset += sibling.count
            item=belt.joined(p.stream,sibling,item)
        else:
            item=belt.joined(p.stream,item,sibling)
    require(index==offset and cp.count==item.count and p.pin(item.count,belt.commitment(p.stream,item))==cp,
            "incorrect original row or index")
    return row


def check_consistency(p,old,new,packet):
    require(isinstance(old,Pin) and isinstance(new,Pin) and uint(old.count) and uint(new.count) and
            old.count <= new.count <= p.horizon and digest(old.root) and digest(new.root),"illegal typed belt endpoints")
    v=caps.decode(packet)
    if not old.count or old.count==new.count:
        require(v==[] and (old.count>0 or old==p.pin(0,p.end)) and (old.count!=new.count or old==new),
                "different empty/equal typed roots")
        return
    require(type(v) is list and len(v)==3 and type(v[0]) is list,"invalid typed common cut")
    parts=[parse(x) for x in v[0]]
    covered=stop=0
    while covered < old.count and stop < len(parts):
        covered += parts[stop].count
        stop += 1
    require(covered==old.count,"different old extent")
    first,last=belt.close(p.stream,parts[:stop],v[1]),belt.close(p.stream,parts,v[2])
    require(first.count==old.count and last.count==new.count and p.pin(old.count,belt.commitment(p.stream,first))==old
            and p.pin(new.count,belt.commitment(p.stream,last))==new,"different typed archive prefix")
