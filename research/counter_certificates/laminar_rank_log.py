"""Verify old keyed windows using a single chronological occurrence tape and certified count marks."""

from bisect import bisect_left
from collections import defaultdict
from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from ct_cold_disclosure import TreeHash, visit
from external_prefix_caps import decode, encode
from laminar_rank_marks import Codec
from laminar_rank_routes import Routes
from packed_digit_runs import require
from rank_page_cover import Directory
from vindex_history import digest, uint, verify_raw_records


EMPTY = sha256(b'LMRchain0').digest()


def link(key, rank, position, raw, before):
    return sha256(b'LMRchain1'+key+pack('>QQ',rank,position)+raw+before).digest()


@dataclass(frozen=True)
class Row:
    key: bytes
    rank: int
    p: int
    raw: bytes
    before: bytes
    marks: bytes

    def wire(self):
        return encode([self.key,self.rank,self.p,self.raw,self.before,self.marks])

    @staticmethod
    def parse(data, codec, held):
        row = Row(*decode(data))
        require(type(row.key) is bytes and len(row.key) == (codec.height+7)//8 and
                int.from_bytes(row.key) < 1 << codec.height and type(row.rank) is int and
                0 < row.rank <= held.count and uint(row.p) and row.p < held.raw_len and
                digest(row.raw) and digest(row.before) and type(row.marks) is bytes,
                'invalid chronological occurrence row')
        return row


@dataclass(frozen=True)
class Pin:
    raw_len: int
    raw_root: bytes
    count: int
    root: bytes


class Log:
    def __init__(self, codec):
        self.codec = codec
        self.routes = Routes(codec.height)
        self.rows, self.wires = [], []
        self.ids, self.positions, self.chains = defaultdict(list), defaultdict(list), {}
        self.tape = Directory(TreeHash,True)
        self.mark_bytes = 0

    def append(self, key, p, raw):
        require(type(key) is bytes and len(key) == (self.codec.height+7)//8 and digest(raw) and uint(p) and
                len(self.rows)+1 < 1 << self.codec.word and (not self.rows or (self.rows[-1].p,self.rows[-1].key) < (p,key)),
                'invalid chronological normalized occurrence')
        runs = self.routes.append(int.from_bytes(key))
        rank = len(self.ids[key])+1
        require(runs[-1][1] == rank, 'inconsistent routed count')
        marks = self.codec.encode(runs)
        self.mark_bytes += len(marks)
        before = self.chains.get(key,EMPTY)
        self.chains[key] = link(key,rank,p,raw,before)
        row = Row(key,rank,p,raw,before,marks)
        self.ids[key].append(len(self.rows))
        self.positions[key].append(p)
        self.rows.append(row)
        wire = row.wire()
        self.wires.append(wire)
        self.tape.append_leaf(TreeHash.leaf(wire))

    def pin(self, raw_len, raw_root):
        require(uint(raw_len) and digest(raw_root) and (not self.rows or self.rows[-1].p<raw_len), 'bad original cut')
        return Pin(raw_len,raw_root,len(self.rows),self.tape.root())

    def mass_rows(self, held, key):
        """Choose markers or a one-key absolute rank for each genuine complementary prefix."""
        if self.codec.scheme == 'none':
            chosen = []
            for entries in self.ids.values():
                rank = bisect_left(entries,held.count)
                if rank:
                    chosen.append(entries[rank-1])
            return chosen
        chosen = []
        for depth, count, path in self.routes.groups(int.from_bytes(key), held.count):
            last = self.routes.locate(path,count)
            if depth > self.codec.height or self.rows[last].rank == count:
                chosen.append(last)
            else:
                chosen.extend(self.routes.locate(path,k) for k in self.codec.witness(count))
        return chosen

    def prove(self, held, key, low, high, latest, originals, *, strict=False, raw_cut=None):
        require(type(latest) is bool and 0 <= low <= high <= held.raw_len and
                self.tape.at(held.count).root == held.root, 'unsupported old view')
        ids = self.ids.get(key,())
        ps = self.positions.get(key,())
        total = bisect_left(ids,held.count)
        r = bisect_left(ps,high,0,total)
        a = bisect_left(ps,low,0,r)
        if latest:
            a = max(a,r-1)
        hit_positions = ps[a:r]
        chosen = self.mass_rows(held,key) if total==r else []
        right = ids[r] if r<total else ids[r-1] if r else -1
        if right >= 0:
            chosen.append(right)
        if a and latest and hit_positions:
            start = self.rows[ids[a]].before
        elif a:
            prev = self.rows[ids[a-1]]
            start = [prev.p,prev.raw,prev.before]
        else:
            start = None
        selected = sorted(set(chosen))
        sides = frontier(self.tape.at(held.count),selected)
        raw_sides = frontier(raw_cut,hit_positions) if strict and hit_positions else b''
        packet = [b'LMRwin01', r==total, right, [[i,self.wires[i]] for i in selected], sides, start,
                  [[p,originals[p]] for p in hit_positions], raw_sides]
        if self.codec.scheme == 'pages':
            packet[0] = b'LMRwin02'
            extras = []
            if r == total:
                query = int.from_bytes(key)
                for i in selected:
                    row = self.rows[i]
                    diff = int.from_bytes(row.key) ^ query
                    if diff:
                        page = self.codec.reveal(row.marks,self.codec.height-diff.bit_length()+1)
                        if page is not None:
                            extras.append([i,page])
            packet.append(extras)
        return encode(packet)


def frontier(cut, positions):
    if not positions:
        return b''
    sides = []
    def outside(a, n):
        node = cut.subroot(a,n)
        sides.append(node)
        return node
    root = visit(cut.n,[(p,p+1) for p in positions],outside,lambda p:cut.subroot(p,1),TreeHash.join)
    require(root == cut.root, 'different chronological Merkle cut')
    return b''.join(sides)


def hashes(wire):
    require(type(wire) is bytes and not len(wire)%32,'invalid native frontier')
    return tuple(wire[i:i+32] for i in range(0,len(wire),32))


def cardinality(held, key, rows, codec, extras):
    query = int.from_bytes(key)
    floors, names = {}, defaultdict(dict)
    for i,row in rows.items():
        diff = int.from_bytes(row.key) ^ query
        depth = codec.height-diff.bit_length()+1
        names[depth][row.key] = max(names[depth].get(row.key,0),row.rank)
        if depth <= codec.height:
            mark = codec.decoded(row.marks,depth,extras.pop(i,None)) if codec.scheme == 'pages' else codec.decode_at(row.marks,depth)
            floors[depth] = mark.after(floors.get(depth,0),row.rank)
    require(not extras, 'unexpected auxiliary rank pages')
    counts = {depth:max(floors.get(depth,0),sum(by_key.values())) for depth,by_key in names.items()}
    require(sum(counts.values()) == held.count,'count certificates leave unpaid normalized occurrences')
    return counts.get(codec.height+1,0)


def read(held, key, low, high, latest, packet, codec, *, strict=False):
    require(type(key) is bytes and len(key)==(codec.height+7)//8 and int.from_bytes(key)<1<<codec.height and
            uint(low) and uint(high) and low<=high<=held.raw_len and type(latest) is bool and type(strict) is bool,
            'invalid historical request')
    fields = decode(packet)
    extras = {}
    if codec.scheme == 'pages':
        require(len(fields)==9 and fields[0]==b'LMRwin02','invalid paged rank opening')
        extra = fields.pop()
        for i,page in extra:
            require(uint(i) and (not extras or i>next(reversed(extras))) and page is not None,'unordered rank pages')
            extras[i]=page
    else:
        require(len(fields)==8 and fields[0]==b'LMRwin01','invalid explicit rank opening')
    _, terminal, right, entries, sides, start, found, raw_sides = fields
    require(type(terminal) is bool and type(right) is int,'invalid rank opening')
    ids = tuple(i for i,_ in entries)
    require(all(uint(i) and i<held.count for i in ids) and all(a<b for a,b in zip(ids,ids[1:])),
            'duplicated or unbound chronological occurrence')
    verify_raw_records(held.count,held.root,ids,tuple(s for _,s in entries),hashes(sides))
    rows = {i:Row.parse(wire,codec,held) for i,wire in entries}
    anchor = rows.get(right)
    require((right == -1 and terminal) or (anchor is not None and anchor.key==key), 'missing native right anchor')
    if terminal:
        r = cardinality(held,key,rows,codec,extras)
        require((not r and right==-1) or (r and anchor is not None and anchor.rank==r and anchor.p<high),
                'wrong terminal occurrence')
        final = EMPTY if not r else link(key,r,anchor.p,anchor.raw,anchor.before)
    else:
        require(len(rows)==1 and anchor.p>=high and not extras, 'wrong right successor')
        r, final = anchor.rank-1, anchor.before
    ps = tuple(p for p,_ in found)
    bodies = tuple(body for _,body in found)
    require(all(uint(p) and low<=p<high and type(body) is bytes for p,body in found) and
            all(a<b for a,b in zip(ps,ps[1:])) and (not latest or len(found)<=1),'wrong original output interval')
    a = r-len(found)
    require(a>=0,'too many returned rows')
    if not a:
        require(start is None,'noncanonical genesis')
        state=EMPTY
    elif latest and found:
        require(digest(start),'missing latest predecessor hash')
        state=start
    else:
        prev,raw,before = start
        require(uint(prev) and prev<low and digest(raw) and digest(before),'wrong left guard')
        state=link(key,a,prev,raw,before)
    for rank,(p,body) in enumerate(found,a+1):
        state=link(key,rank,p,TreeHash.leaf(body),state)
    require(state==final,'incomplete or substituted original records')
    if strict:
        verify_raw_records(held.raw_len,held.raw_root,ps,bodies,hashes(raw_sides))
    else:
        require(not raw_sides,'unrequested original path')
    return list(zip(ps,bodies))
