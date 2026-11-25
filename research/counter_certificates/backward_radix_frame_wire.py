"""Transport old semantic hints with source-name references and one copy of each original posting peak."""

from backward_radix_joint import Words
from batch_spine_literals import ordered_names
from backward_radix_rows import POST_EMPTY,natural
from compact_manifest_projection import natural as take_int
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
from packed_digit_runs import require


class Names:
    def __init__(self,groups,stream=None):
        self.names=[None,*ordered_names(groups)]
        self.table={k:i for i,k in enumerate(self.names)}
        self.write=stream is None
        self.stream=bytearray() if self.write else Reader(stream)

    def number(self,v=None):
        if self.write:
            self.stream.extend(varint(v))
            return v
        return take_int(self.stream)

    def name(self,k=None):
        code=self.number(self.table.get(k,len(self.names)) if self.write else None)
        if code<len(self.names):return self.names[code]
        require(code==len(self.names),"unknown frame dictionary name")
        if self.write:
            self.number(len(k))
            self.stream.extend(k)
        else:
            k=self.stream.take(self.number())
            require(k not in self.table,"repeated noncanonical frame name")
        self.table[k]=len(self.names)
        self.names.append(k)
        return k


def pack(groups,hints):
    names=Names(groups)
    words=Words()
    names.number(len(hints))
    last=-1
    for slot,(k,s,count,post),peaks in hints:
        require(natural(slot) and slot>last,"unordered old semantic hints")
        names.number(slot-last-1)
        last=slot
        names.name(k)
        names.name(s)
        names.number(count)
        if peaks:
            for v in peaks:words.get(v)
        elif count:words.get(post)
        words.remember(post)
    return [bytes(names.stream),bytes(words.tags),bytes(words.literals)]


def unpack(groups,packet):
    require(isinstance(packet,(list,tuple)) and len(packet)==3 and all(type(s) is bytes for s in packet),
            "bad compact frame hints")
    names=Names(groups,packet[0])
    words=Words(packet[1],packet[2])
    n=names.number()
    require(n<=len(groups),"too many old semantic hints")
    last=-1
    out=[]
    for _ in range(n):
        last+=1+names.number()
        k,s,count=names.name(),names.name(),names.number()
        peaks=[]
        if not count:post=POST_EMPTY
        elif k in groups and count.bit_count()>1:
            peaks=[words.get() for _ in range(count.bit_count())]
            post=peaks[-1]
            for v in reversed(peaks[:-1]):post=TreeHash.join(v,post)
        else:post=words.get()
        words.remember(post)
        out.append([last,[k,s,count,post],peaks])
    words.tags.done()
    words.literals.done()
    names.stream.done()
    return out
