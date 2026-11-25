"""Direct addresses for selected perfect posting digests; all other chronological shapes follow from the count."""

from functools import cached_property

from incidence_merkle import POST,hash_bytes,post_leaf,post_split
from packed_digit_runs import require
from vindex_dated_storage import _packed


def cumulative(end,width):
    cells = end//width
    return 2*cells-cells.bit_count()


class Policy:
    def __init__(self,name):
        require(name == 'adaptive' or (type(name) is int and name >= 2 and name & (name-1) == 0),'invalid posting cache policy')
        self.name = name
        self.widths = []
        self.offsets = []
        previous = 0
        for era in range(64):
            start = 1 << era
            w = max(2,1 << era.bit_length()) if name == 'adaptive' else name
            self.widths.append(w)
            self.offsets.append(previous-cumulative(start-1,w))
            previous = self.offsets[-1]+cumulative(2*start-1,w)

    def threshold(self,end):
        return self.widths[end.bit_length()-1]

    def count(self,end):
        if not end:
            return 0
        era = end.bit_length()-1
        return self.offsets[era]+cumulative(end,self.widths[era])

    def address(self,end,size):
        cutoff = self.threshold(end)
        require(size >= cutoff and size & (size-1) == 0 and end%size == 0,'uncached posting address')
        return self.count(end-1)+(size//cutoff).bit_length()-1

    def build(self,owner,names,key_id,raw):
        starts,hashes = [0],bytearray()
        for k in names:
            stack = []
            n = 0
            for p in owner.positions[key_id(k)]:
                n += 1
                width,h = 1,post_leaf(p,raw.subroot(p,1)).digest
                while stack and stack[-1][0] == width:
                    h = hash_bytes(POST,stack.pop()[1]+h)
                    width *= 2
                    if width >= self.threshold(n):
                        require(len(hashes)//32 == starts[-1]+self.address(n,width),'wrong streaming posting-cache address')
                        hashes.extend(h)
                stack.append((width,h))
            require(len(hashes)//32-starts[-1] == self.count(n),'different per-key retained population')
            starts.append(len(hashes)//32)
        return {'post_base':_packed(starts),'post':(bytes(hashes),[])}


class Posting:
    def __init__(self,db,key,start,n):
        self.db,self.key,self.start,self.n = db,key,start,n

    @cached_property
    def value(self):
        if self.n != 1:
            return None
        db = self.db
        p = db.table.number('pos',db.table.number('ploc',self.key)+self.start)
        db.post_leaves += 1
        return p,db.raw.subroot(p,1)

    @cached_property
    def left(self):
        return None if self.n == 1 else Posting(self.db,self.key,self.start,post_split(self.n))

    @cached_property
    def right(self):
        if self.n == 1:
            return None
        left = post_split(self.n)
        return Posting(self.db,self.key,self.start+left,self.n-left)

    @cached_property
    def digest(self):
        if self.n == 1:
            return post_leaf(*self.value).digest
        end = self.start+self.n
        if self.n & (self.n-1) == 0 and self.n >= self.db.policy.threshold(end):
            rank = self.db.table.number('post_base',self.key)+self.db.policy.address(end,self.n)
            self.db.post_cache_hits += 1
            return self.db.table.digest('post',rank)
        self.db.post_joins += 1
        return hash_bytes(POST,self.left.digest+self.right.digest)
