"""Time-indexed XOR of proper child digests at an original Patricia split, with no new authenticated root."""

from bisect import bisect_right
from collections import defaultdict

from compact_manifest_projection import natural
from ct_semantic_index import varint
from monotone_graph import Reader
from coded_native_archive import xor
from packed_digit_runs import require
from vindex_history import digest
from native_cluster_masks import GroupHistory,region


MAGIC=b'VIsplit1'


class SplitHistory:
    def __init__(self):
        self.epoch=0
        self.series={}

    def append(self,deltas):
        require(all(type(b) is int and 0<=b<8192 and digest(v) for b,v in deltas.items()),'invalid native split update')
        self.epoch+=1
        for b,change in deltas.items():
            if change==bytes(32):
                continue
            dates,values=self.series.setdefault(b,([],[]))
            old=values[-1] if values else bytes(32)
            dates.append(self.epoch)
            values.append(xor(old,change))

    def get(self,epoch,b):
        require(type(epoch) is int and 0<=epoch<=self.epoch and 0<=b<8192,'unknown original release or split bit')
        dates,vals=self.series.get(b,((),()))
        pos=bisect_right(dates,epoch)
        return vals[pos-1] if pos else bytes(32)

    def save(self):
        out=bytearray(MAGIC+varint(self.epoch)+varint(len(self.series)))
        for b,(dates,values) in sorted(self.series.items()):
            out.extend(varint(b)+varint(len(dates)))
            last=0
            for t,v in zip(dates,values,strict=True):
                out.extend(varint(t-last)+v)
                last=t
        return bytes(out)

    @classmethod
    def read(cls,data):
        src=Reader(data)
        require(src.take(len(MAGIC))==MAGIC,'incorrect native split archive')
        result=cls()
        result.epoch=natural(src)
        n=natural(src)
        require(n<=8192,'too many split columns')
        before=-1
        for _ in range(n):
            b=natural(src)
            count=natural(src)
            require(before<b<8192 and 0<count<=result.epoch,'invalid split column')
            last=0
            dates=[]
            values=[]
            for _ in range(count):
                step=natural(src)
                last+=step
                require(step>0 and last<=result.epoch,'invalid split release')
                dates.append(last)
                values.append(src.take(32))
            result.series[b]=dates,values
            before=b
        src.done()
        return result


def from_versions(plan,*,width=None):
    pending=[defaultdict(int) for _ in range(plan.epochs+1)]
    keys=(plan.source/'keys').read_bytes() if width is not None else None
    for site,start in enumerate(plan.branch_starts):
        before=0
        split=plan.splits[site]
        index=split
        if width is not None:
            v=start
            while v<plan.branch_rows:
                v=plan.pairs[v][0]
            at=plan.key_offsets[plan.site_of[v]-len(plan.branch_starts)]
            n=int.from_bytes(keys[at:at+2],'big')
            _,prefix=region(split,keys[at+2:at+2+n],width)
            index=split,prefix
        for j,e in enumerate(plan.site_epochs[site],start):
            current=0
            for v in plan.pairs[j]:
                if v<plan.branch_rows:
                    current^=int.from_bytes(plan.hashes[v],'little')
            pending[e][index]^=before^current
            before=current
    history=SplitHistory() if width is None else GroupHistory(width)
    for delta in pending[1:]:
        history.append({b:v.to_bytes(32,'little') for b,v in delta.items() if v})
    return history
