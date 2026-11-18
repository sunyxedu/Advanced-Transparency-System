"""Original-cut digit rank from directly certified immutable sorted and dense pages."""

from dataclasses import dataclass, field

from coarse_rank_catalog import Boundaries, encode, neighbors, number
from coarse_rank_summaries import RowVector, SummaryProfile, check_request
from coarse_rank_tape import Counts, Pin
from packed_digit_runs import merge, require
from rank_page_batches import Batches, Opening, Original, Policy
from rank_page_bounds import PageBounds


class Profile(SummaryProfile):
    def __init__(self, context, width, bits, group, lanes, words, batch, scheme, keys, table_cells=None,
                 mixed=False):
        super().__init__(context,width,bits,group,lanes,words,table_cells)
        self.tape_limit = self.limit*(1+self.depth*(bits+2))
        self.policy = Policy(self.context, batch, scheme, keys, self.tape_limit if mixed else None)
        self.context, self.domain = self.policy.context, self.policy.global_domain


@dataclass(frozen=True)
class Fact:
    kind: bytes
    fields: tuple
    body: bytes

    def encode(self):
        arities = {b'V':3, b'D':4, b'S':5}
        require(self.kind in arities and type(self.fields) is tuple and len(self.fields) == arities[self.kind]
                and type(self.body) is bytes, 'rank fact')
        return self.kind+b''.join(map(number, self.fields))+self.body


@dataclass
class Lane:
    pending: list = field(default_factory=list)
    word: int = 0
    runs: list = field(default_factory=list)


class ArchivedLane(Lane):
    def __init__(self):
        super().__init__()
        self.ordinals, self.catalogs, self.dense = [], [], []

    def keep(self, height, start, size, handle):
        if height == len(self.catalogs):
            self.catalogs.append([])
        require(len(self.catalogs[height]) == start//size, 'sorted page sequence')
        self.catalogs[height].append(handle)


@dataclass(frozen=True)
class Step:
    dense: object
    catalogs: tuple
    tail: object


@dataclass(frozen=True)
class Lookup:
    roots: object
    certificates: object
    levels: tuple
    posting: Opening


class Pages:
    def __init__(self, p, retain=True, certificate=None, on_closed=None):
        self.p, self.retain, self.certificate = p, retain, certificate
        self.tape = Batches(p.policy,p.tape_limit,retain,on_closed)
        self.positions, self.levels = Counts(p), [[] for _ in range(p.depth)]
        self.facts, self.posts, self.by_slot = ([], [], []) if retain else (None, None, None)
        self.writable, self.poisoned = True, False

    def emit(self, fact):
        at = self.tape.append(fact.encode())
        if self.retain:
            self.facts.append(fact)
        return at

    def sorted_pages(self, lane, depth, prefix, end, data):
        p, size = self.p, data.size
        start, first = end-size, self.tape.count
        shape = p.sorted(size)
        for cid in range(shape.chunks):
            word = cid*p.chunk_words
            body = encode(data.words[word:word+p.chunk_words], shape.word_bytes)
            self.emit(Fact(b'S',(depth,prefix,start,size,cid),body))
        if self.retain:
            height = (size//p.group).bit_length()-1
            lane.keep(height, start, size, (first, PageBounds(data, shape.per_chunk)))

    def seal(self, lane, depth, prefix, end):
        p = self.p
        data = p.layout.sorted_run(lane.pending)
        lane.pending.clear()
        lane.word = 0
        self.sorted_pages(lane,depth,prefix,end,data)
        while lane.runs and lane.runs[-1].size == data.size:
            data, _ = merge(lane.runs.pop(),data)
            self.sorted_pages(lane,depth,prefix,end,data)
        if end%p.period:
            lane.runs.append(data)
            return
        require(not lane.runs and data.size == p.period, 'period end')
        first, shape = self.tape.count, p.dense()
        for cid in range(shape.chunks):
            base = cid*shape.per_chunk
            counts = (self.positions.count(depth+1,prefix*p.radix+digit)
                      for digit in range(base,base+shape.length(cid)))
            self.emit(Fact(b'D',(depth,prefix,end,cid),encode(counts,shape.width)))
        if self.retain:
            lane.dense.append(first)

    def append(self, slot):
        p, source = self.p, self.positions
        require(self.writable and not self.poisoned and type(slot) is int and
                0 <= slot <= source.slots and source.rows < p.limit, 'admitted assignment')
        try:
            ordinal, rank = source.rows, source.append(slot)
            fields = []
            for depth, level in enumerate(self.levels):
                prefix, digit = p.prefix(slot,depth), p.prefix(slot,depth+1)%p.radix
                if prefix == len(level):
                    level.append(ArchivedLane() if self.retain else Lane())
                lane = level[prefix]
                end = source.count(depth,prefix)
                lane.word |= digit << (p.layout.bits*len(lane.pending))
                lane.pending.append(digit)
                if self.retain:
                    lane.ordinals.append(ordinal)
                if len(lane.pending) == p.group:
                    self.seal(lane,depth,prefix,end)
                fields.append((end,lane.word))
            vector = tuple(fields)
            at = self.emit(Fact(b'V',(ordinal,slot,rank),p.vector(vector)))
            if self.retain:
                self.posts.append((at,vector))
                if slot == len(self.by_slot):
                    self.by_slot.append([])
                self.by_slot[slot].append(ordinal)
        except Exception:
            self.poisoned = True
            raise

    def pin(self):
        require(not self.poisoned, 'incomplete page replay')
        n = self.tape.count
        return Pin(self.positions.rows,self.positions.slots,n,self.p.policy.anchor(n,self.tape.roots()))

    def detach(self):
        require(self.retain, 'serving archive')
        self.writable = False
        for level in self.levels:
            for lane in level:
                lane.runs.clear()
                lane.pending.clear()
                lane.word = 0

    def prove(self, pin, slot):
        p = self.p
        check_request(p,pin,slot)
        require(self.retain and not self.poisoned, 'available page archive')
        roots = self.tape.archived_roots(pin.items)
        require(p.policy.anchor(pin.items,roots) == pin.root, 'original page cut')
        needed = set()

        def opening(at):
            batch = at//p.policy.size
            if batch < pin.items//p.policy.size:
                needed.add(batch)
            return self.tape.open(pin.items,at,self.facts[at])

        x, levels = pin.rows, []
        for depth, lanes in enumerate(self.levels):
            prefix, digit = p.prefix(slot,depth), p.prefix(slot,depth+1)%p.radix
            lane = lanes[prefix]
            y = x-x%p.period
            count, dense, tail = 0, None, None
            if y:
                shape = p.dense()
                cid, offset = divmod(digit,shape.per_chunk)
                dense = opening(lane.dense[y//p.period-1]+cid)
                start = offset*shape.width
                count = int.from_bytes(dense.entry.body[start:start+shape.width],'little')
            cats = []
            for start, size in p.covering(x):
                height = (size//p.group).bit_length()-1
                first, directory = lane.catalogs[height][start//size]
                left, right = directory.interval(digit)
                ids = sorted({i//directory.per_page for i in neighbors(size,left,right)})
                cats.append(Boundaries(left,right,tuple(opening(first+i) for i in ids)))
                count += right-left
            if x%p.group:
                at, fields = self.posts[lane.ordinals[x-1]]
                tail = RowVector(opening(at),fields)
                count += p.matches(fields[depth][1],x%p.group,digit)
            levels.append(Step(dense,tuple(cats),tail))
            x = count
        posting = opening(self.posts[self.by_slot[slot][x-1]][0])
        certificates = self.tape.authorization(pin.items,needed,self.certificate)
        return Lookup(roots,certificates,tuple(levels),posting)


def opened(original, proof, kind, length, fields=None):
    require(type(proof) is Opening and type(proof.entry) is Fact, 'rank fact opening')
    fact = proof.entry
    require(fact.kind == kind and (fields is None or fact.fields == fields) and type(fact.body) is bytes
            and len(fact.body) == length, 'rank fact coordinate or length')
    original.open(proof,fact.encode())
    return fact


def frequency(p, original, depth, prefix, start, size, digit, bounds):
    require(type(bounds) is Boundaries, 'sorted page proof')
    left, right = bounds.left, bounds.right
    indices = neighbors(size,left,right)
    shape = p.sorted(size)
    ids = sorted({i//shape.per_chunk for i in indices})
    require(type(bounds.chunks) is tuple and len(bounds.chunks) == len(ids), 'sorted page count')
    bodies = {}
    for cid, proof in zip(ids,bounds.chunks):
        words = (shape.length(cid)+p.layout.lanes-1)//p.layout.lanes
        bodies[cid] = opened(original,proof,b'S',words*shape.word_bytes,(depth,prefix,start,size,cid)).body

    def value(i):
        cid, offset = divmod(i,shape.per_chunk)
        word, lane = divmod(offset,p.layout.lanes)
        pos = word*shape.word_bytes
        raw = int.from_bytes(bodies[cid][pos:pos+shape.word_bytes],'little')
        return (raw >> (lane*p.layout.width)) & p.layout.digit_mask

    require((left == 0 or value(left-1) < digit) and (left == size or value(left) >= digit) and
            (right == 0 or value(right-1) <= digit) and (right == size or value(right) > digit),
            'sorted page neighbors')
    return right-left


def read(p, pin, slot, proof):
    check_request(p,pin,slot)
    require(type(proof) is Lookup and type(proof.levels) is tuple and len(proof.levels) == p.depth,
            'rank page levels')
    original = Original(p.policy,pin.items,pin.root,proof.roots,proof.certificates,1+p.depth*(2+4*p.layout.bits))
    x = pin.rows
    for depth, step in enumerate(proof.levels):
        require(type(step) is Step, 'rank page step')
        prefix, digit = p.prefix(slot,depth), p.prefix(slot,depth+1)%p.radix
        y, count = x-x%p.period, 0
        if y:
            shape = p.dense()
            cid, offset = divmod(digit,shape.per_chunk)
            body = opened(original,step.dense,b'D',shape.length(cid)*shape.width,(depth,prefix,y,cid)).body
            start = offset*shape.width
            count = int.from_bytes(body[start:start+shape.width],'little')
            require(count <= y,'dense page count')
        else:
            require(step.dense is None, 'surplus dense page')
        cover = tuple(p.covering(x))
        require(type(step.catalogs) is tuple and len(step.catalogs) == len(cover), 'sorted page cover')
        for (start,size), bounds in zip(cover,step.catalogs):
            count += frequency(p,original,depth,prefix,start,size,digit,bounds)
        if x%p.group:
            tail = step.tail
            require(type(tail) is RowVector, 'terminal row')
            fact = opened(original,tail.posting,b'V',32)
            row, seen, rank = fact.fields
            require(row < pin.rows and seen < pin.slots and 0 < rank <= row+1 and p.prefix(seen,depth) == prefix,
                    'terminal slot')
            require(p.vector(tail.fields) == fact.body and tail.fields[0][0] == row+1 and
                    tail.fields[depth][0] == x and tail.fields[-1][0] >= rank,'terminal count')
            count += p.matches(tail.fields[depth][1],x%p.group,digit)
        else:
            require(step.tail is None, 'surplus row vector')
        require(0 < count <= x, 'allocated child')
        x = count
    row, seen, rank = opened(original,proof.posting,b'V',32).fields
    require(row < pin.rows and seen == slot and rank == x, 'final slot occurrence')
    original.finish()
    return row
