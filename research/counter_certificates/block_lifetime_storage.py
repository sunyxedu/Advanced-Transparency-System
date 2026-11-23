"""Use the existing chronological row catalogue as the leaf dictionary of every local archive."""

from block_lifetime_directory import Row, label
import external_prefix_caps as wire
from lifetime_transpose import EMPTY, atom
from packed_digit_runs import require


class Catalogue:
    def __init__(self,keys,history,*,index):
        self.labels = [label(k) for k in keys]
        self.slots = {k:i for i,k in enumerate(self.labels)} if index else None
        self.versions = []
        self.ids = {} if index else None
        self.by_digest = {} if index else None
        for slot,rows in enumerate(history):
            for _,head,following in rows:
                require(0<=following<len(keys),'invalid original successor')
                digest = Row(keys[slot],head,keys[following]).digest()
                term = self.labels[slot],digest
                value = atom(*term)
                i = len(self.versions)
                if index:
                    self.ids[term] = i
                    self.by_digest[value.digest] = i
                self.versions.append((value,*term))

    def part(self,part,packing):
        nodes,rules,entries,roots = part
        out = [[EMPTY.wire()]] if not packing else [None]
        for row in nodes[1:]:
            if packing:
                ref,a,b = row
                out.append(self.ids[a,b] if type(a) is bytes else [ref[8:],a,b])
            elif type(row) is int:
                value,key,head = self.version(row)
                out.append([value.wire(),key,head])
            else:
                digest,a,b = row
                require(0<a<len(out) and 0<b<len(out),'non-topological stored operands')
                count = int.from_bytes(out[a][0][:8],'big')+int.from_bytes(out[b][0][:8],'big')
                out.append([count.to_bytes(8,'big')+digest,a,b])
        if packing:
            entries = [[self.slots[k],rs] for k,rs in entries]
        else:
            entries = [[self.labels[k],rs] for k,rs in entries]
        return [out,rules,entries,roots]

    def version(self, i):
        require(type(i) is int and 0<=i<len(self.versions),'invalid chronological leaf reference')
        return self.versions[i]

    def local(self,value,packing):
        if packing:
            tag,width,births,macro,blocks = wire.decode(value)
            require(tag==b'LHfile01','wrong inner history')
            births = [[self.slots[k],t] for k,t in births]
        else:
            width,births,macro,blocks = value
            births = [[self.labels[k],t] for k,t in births]
        out = []
        for n,kept,pieces,roots in blocks:
            if kept is not None:
                kept = self.part(kept,packing)
            if packing:
                pieces = [[a,b,self.ids[k,h]] for a,b,k,h in pieces]
            else:
                pieces = [[a,b,*self.version(v)[1:]] for a,b,v in pieces]
            out.append([n,kept,pieces,roots])
        transformed = [width,births,self.part(macro,packing),out]
        return transformed if packing else wire.encode([b'LHfile01',*transformed])


def encode(fields):
    tag,keys,history,nodes,blocks,roots = fields
    require(tag in (b'BLfile01',b'BLfile02'), 'unknown directory storage')
    cat = Catalogue(keys,history,index=True)
    stored = [None]
    for a,b,_,digest in nodes[1:]:
        stored.append([a,b,digest] if a else cat.by_digest[digest])
    batch = [[first,outer,cat.local(local,True) if type(local) is bytes else local,slots,type(local) is bytes]
             for first,outer,local,slots in blocks]
    return [b'BLstore1',tag,keys,history,stored,batch,roots]


def decode(fields):
    _,tag,keys,history,stored,batch,roots = fields
    cat = Catalogue(keys,history,index=False)
    nodes = [[0,0,0,EMPTY.digest]]
    for row in stored[1:]:
        if type(row) is int:
            ref,_,_ = cat.version(row)
            nodes.append([0,0,1,ref.digest])
        else:
            a,b,digest = row
            require(0<a<len(nodes) and 0<b<len(nodes),'invalid archived fork')
            nodes.append([a,b,nodes[a][2]+nodes[b][2],digest])
    blocks = [[first,outer,cat.local(local,False) if compact else local,slots]
              for first,outer,local,slots,compact in batch]
    return [tag,keys,history,nodes,blocks,roots]
