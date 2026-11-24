"""Causal XOR check histories restricted to connected regions of a permanent native Patricia tree."""

from bisect import bisect_right
from collections import Counter,defaultdict

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from coded_native_archive import xor
from packed_digit_runs import require
from vindex_external_audit import mpt_join,mpt_leaf
from vindex_history import digest


def region(b,key,width):
    depth=b-b%width
    q,r=divmod(depth,8)
    name=key+b'\0'
    require(q<=len(name) and (not r or q<len(name)),'fork outside the occupied representative')
    return depth,name[:q]+(bytes([name[q] & (255<<(8-r))]) if r else b'')


class GroupHistory:
    def __init__(self,width):
        require(type(width) is int and 1<=width<=8192,'invalid native address-band width')
        self.width=width
        self.epoch=0
        self.series={}

    def append(self,deltas):
        require(all(type(b) is int and 0<=b<8192 and type(p) is bytes
                    and len(p)==(b-b%self.width+7)//8 and digest(v)
                    for (b,p),v in deltas.items()),'invalid connected split event')
        self.epoch+=1
        for key,v in deltas.items():
            if v!=bytes(32):
                ts,values=self.series.setdefault(key,([],[]))
                ts.append(self.epoch)
                values.append(xor(values[-1],v) if values else v)

    def get(self,epoch,b,prefix):
        require(0<=epoch<=self.epoch,'unavailable connected split release')
        ts,values=self.series.get((b,prefix),((),()))
        j=bisect_right(ts,epoch)
        return values[j-1] if j else bytes(32)

    def save(self):
        out=bytearray(b'VIbands1'+varint(self.width)+varint(self.epoch)+varint(len(self.series)))
        for (b,p),(ts,values) in sorted(self.series.items()):
            out.extend(varint(b)+p+varint(len(ts)))
            previous=0
            for t,v in zip(ts,values,strict=True):
                out.extend(varint(t-previous)+v)
                previous=t
        return bytes(out)

    @classmethod
    def read(cls,data):
        src=Reader(data)
        require(src.take(8)==b'VIbands1','wrong connected split archive')
        store=cls(natural(src))
        store.epoch=natural(src)
        for _ in range(natural(src)):
            b=natural(src)
            require(b<8192,'unknown native fork discriminator')
            p=src.take((b-b%store.width+7)//8)
            key=b,p
            n=natural(src)
            require(0<n<=store.epoch and key not in store.series,'repeated or empty split history')
            clock=0
            ts,values=[],[]
            for _ in range(n):
                gap=natural(src)
                clock+=gap
                require(gap and clock<=store.epoch,'invalid connected split dates')
                ts.append(clock)
                values.append(src.take(32))
            store.series[key]=ts,values
        src.done()
        return store


def group_words(bank,epoch,holes,parent_ids,reps,leaf_start,hidden):
    bands=[region(b,reps[p],bank.width) for p,(b,_) in zip(parent_ids,holes,strict=True)]
    chosen={}
    for i,(c,(b,_)) in enumerate(zip(bands,holes,strict=True)):
        if c not in chosen or (b,i)<chosen[c]:
            chosen[c]=b,i
    checks={c:int.from_bytes(bank.get(epoch,b,c[1]),'little') for c,(b,_) in chosen.items()}
    out=bytearray()
    for i,(c,(b,v)) in enumerate(zip(bands,holes,strict=True)):
        level,target=chosen[c]
        if i==target and v<leaf_start:
            out.extend(bytes(32))
            continue
        word=hidden(v)
        if level==b and v>=leaf_start:
            checks[c]^=int.from_bytes(word,'little')
        out.extend(word)
    for c,(_,i) in chosen.items():
        out[32*i:32*(i+1)]=checks[c].to_bytes(32,'little')
    return out,len(chosen)


def decode_groups(tree,bits,terms,symbols,width):
    require(1<=width<=8192,'invalid connected band geometry')
    reps={i:name for i,(name,_) in terms.items()}
    values={i:mpt_leaf(*pair) for i,pair in terms.items()}
    stats=Counter(native_leaves=len(values))
    bands={}
    by_bit=defaultdict(list)
    chosen={}
    for i in reversed(range(len(bits))):
        b=bits[i]
        if b is None:
            continue
        a,z=i+1,tree.right[i]
        rep=reps.get(a) or reps.get(z)
        require(rep is not None,'unused fork has no opened native representative')
        reps[i]=rep
        c=region(b,rep,width)
        bands[i]=c
        by_bit[b].append(i)
        for child in (a,z):
            if child in symbols and (c not in chosen or (b,child)<chosen[c]):
                chosen[c]=b,child
    targets={hole for _,hole in chosen.values()}
    values.update((i,v) for i,v in symbols.items() if i not in targets)
    solving=defaultdict(dict)
    for c,(b,hole) in chosen.items():
        solving[b][c]=int.from_bytes(symbols[hole],'little')
    for b in sorted(by_bit,reverse=True):
        sums=solving[b]
        for i in by_bit[b]:
            c=bands[i]
            if c in sums:
                for child in (i+1,tree.right[i]):
                    if child!=chosen[c][1] and (bits[child] is not None or child in symbols):
                        require(child in values,'ambiguous connected native side')
                        sums[c]^=int.from_bytes(values[child],'little')
                        stats['xor_operands']+=1
        for c,v in sums.items():
            values[chosen[c][1]]=v.to_bytes(32,'little')
        for i in by_bit[b]:
            values[i]=mpt_join(b,values[i+1],values[tree.right[i]])
            stats['native_forks']+=1
    return values,stats
