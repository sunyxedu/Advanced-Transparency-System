"""Physical cold archive for backward radix history, literal gaps, postings, and original records."""

from bisect import bisect_left
from contextlib import ExitStack
from dataclasses import astuple
from functools import lru_cache
from pathlib import Path
from types import SimpleNamespace

import backward_radix_joint as joint
from backward_radix_nav import FrozenNavigation, Navigation
from backward_radix_nav_bank import RowBank, write as write_bank
from backward_radix_rows import POST_EMPTY, natural
from backward_radix_service import Archive as MemoryArchive, State, read_window
from backward_radix_source import Cut, IssueHash
from ct_cold_disclosure import TreeHash, visit
from external_prefix_caps import decode, encode
from laminar_rank_log import frontier, hashes
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path
from vindex_dated_storage import Source, _Sections, _packed, _write
from vindex_external_audit import U64, indexed_window
from vindex_history import verify_raw_records


MAGIC = b"RdDisk01"


def _push(stream, frontier, count, digest, grain, join):
    """Postorder perfect roots at or above the chosen physical leaf block."""
    level = 0
    while True:
        if 1 << level >= grain:
            stream.write(digest)
        if not count & (1 << level):
            frontier.append(digest)
            return
        digest = join(frontier.pop(), digest)
        level += 1


def _rank(end, size):
    return 2*(end-1) - (end-1).bit_count() + size.bit_length()-1


def _perfect_count(length, grain):
    n = length // grain
    return 2*n - n.bit_count()


def _rightmost_min_slots(slot_ids, slots):
    height = max(1, len(slot_ids)-1).bit_length() if slot_ids else 0
    width = 1 if len(slot_ids) <= 1 else 1 << height
    heap = [slots] * (2*width)
    heap[width:width+len(slot_ids)] = slot_ids
    for i in range(width-1, 0, -1):
        heap[i] = min(heap[2*i], heap[2*i+1])
    return width, heap[1:]


def _cut_sections(folder, cuts):
    with (folder/"history").open("wb") as f:
        peaks = []
        for i,row in enumerate(cuts):
            require(i == row.index, "out-of-order original release")
            _push(f,peaks,i,row.leaf(),1,IssueHash.join)
    return {"ends": _packed(row.end for row in cuts), "cuts": _packed(row.seq for row in cuts),
            "raw_roots": (b"".join(row.raw for row in cuts), []),
            "chains": (b"".join(row.chain for row in cuts), [])}


def write(folder, archive, records, cuts, authority, *, grain=8, raw_grain=8, post_roots=False):
    """Serialize from a publisher once. All private lookup state is reconstructed from these files."""
    folder = Path(folder)
    folder.mkdir(parents=True, exist_ok=True)
    require(grain > 0 and grain & (grain-1) == 0 and raw_grain > 0 and raw_grain & (raw_grain-1) == 0,
            "invalid physical perfect block")
    require(len(cuts) == len(archive.cuts) and len(records) == archive.ends[-1], "different physical source extent")
    for cut, seq, end in zip(cuts, archive.cuts, archive.ends, strict=True):
        row = archive.bank[seq-1]
        require((cut.end,cut.seq,cut.slots,cut.last) == (end,seq,row.slots,row.root),
                "different registered backward checkpoint")
    nav = Navigation(profile=archive.writer.profile)
    for row in archive.bank:
        nav.append(row.slot)
    nav.write(folder/"navigation")
    write_bank(folder/"rows",archive.bank)
    names = sorted(archive.names[1:])
    rank_slots = [archive.ids[k] for k in names]
    slot_ranks = [0]*len(archive.names)
    name_offsets = [0]
    with (folder/"names").open("wb") as f:
        for i,(name,slot) in enumerate(zip(names,rank_slots,strict=True)):
            slot_ranks[slot] = i
            f.write(name)
            name_offsets.append(f.tell())
    width, minima = _rightmost_min_slots(rank_slots,len(archive.names))
    positions, position_starts, perfect_starts = [], [0], [0]
    with (folder/"post-perfect").open("wb") as f:
        for ps in archive.positions:
            peaks = []
            for j, p in enumerate(ps):
                positions.append(p)
                _push(f,peaks,j,TreeHash.leaf(U64.pack(p)),grain,TreeHash.join)
            position_starts.append(len(positions))
            perfect_starts.append(f.tell()//32)
    raw_offsets = [0]
    with (folder/"raw").open("wb") as f, (folder/"raw-perfect").open("wb") as hashes_out:
        peaks = []
        for i, body in enumerate(records):
            f.write(body)
            raw_offsets.append(f.tell())
            _push(hashes_out,peaks,i,TreeHash.leaf(body),raw_grain,TreeHash.join)
    from compare_backward_workload import compress
    signed = compress(authority,major=True)[0]
    (folder/"authority").write_bytes(signed)
    sections = _cut_sections(folder,cuts)
    sections.update(name_offsets=_packed(name_offsets), slot_ranks=_packed(slot_ranks), minima=_packed(minima),
                    successors=_packed(0 if b.successor is None else archive.ids[b.successor] for b in archive.bodies),
                    counts=_packed(b.count for b in archive.bodies), positions=_packed(positions),
                    position_starts=_packed(position_starts), perfect_starts=_packed(perfect_starts),
                    raw_offsets=_packed(raw_offsets))
    if post_roots:
        sections["post_roots"] = (b"".join(b.post for b in archive.bodies), [])
    header = [archive.writer.profile, len(cuts), len(records), len(archive.names), len(archive.bank),
              width, grain, raw_grain, post_roots]
    accounting = _write(folder/"directory",MAGIC,header,sections)
    return {"physical": {k.name: k.stat().st_size for k in folder.iterdir() if k.is_file()},
            "sections": accounting}


class _Numbers:
    def __init__(self, source, section):
        self.source, self.section = source, section
        self.size = source.tables[section][2]

    def __len__(self):
        return self.size

    def __getitem__(self, i):
        if i < 0:
            i += self.size
        return self.source.number(self.section,i)


class _Bodies:
    def __init__(self, owner):
        self.owner = owner

    def __getitem__(self, i):
        a = self.owner
        s = a.bank[i].slot
        count = a.meta.number("counts",i)
        successor = a.meta.number("successors",i)
        root = (a.meta.digest("post_roots",i) if a.saved_posts else
                a.post_root(s,0,count) if count else POST_EMPTY)
        return State(a.name(s),a.name(successor),count,root)


class Archive:
    def __init__(self, folder, *, mapped=True, meter=True, indexed=False):
        self.folder = Path(folder)
        self.stack = ExitStack()
        def opened(item):
            self.stack.callback(item.close)
            return item
        try:
            access = "mmap" if mapped else "pread"
            self.meta = opened(_Sections(self.folder/"directory",(MAGIC,),mapped=mapped,meter=meter))
            (profile,self.epochs,self.raw_count,self.slots,self.rows,self.width,self.grain,
             self.raw_grain,self.saved_posts) = self.meta.config
            self.writer = SimpleNamespace(profile=profile)
            self.cuts, self.ends = _Numbers(self.meta,"cuts"), _Numbers(self.meta,"ends")
            self.nav = opened(FrozenNavigation.open(self.folder/"navigation",indexed=indexed,access=access))
            self.bank = opened(RowBank(self.folder/"rows",self.nav,access=access))
            self.files = {name: opened(Source(self.folder/name,mapped=mapped,meter=meter)) for name in
                          ("names","post-perfect","raw","raw-perfect","history","authority")}
            require(len(self.cuts) == self.epochs == len(self.ends) and self.nav.slots == self.slots
                    and len(self.bank) == self.rows == self.cuts[-1] and self.ends[-1] == self.raw_count
                    and self.files["history"].size == 32*_perfect_count(self.epochs,1)
                    and self.files["raw-perfect"].size == 32*_perfect_count(self.raw_count,self.raw_grain),
                    "inconsistent physical backward archive")
            self.bodies = _Bodies(self)
            self.lex = lru_cache(maxsize=128)(self._lex)
            self.name = lru_cache(maxsize=128)(self._name)
            self.post_root = lru_cache(maxsize=256)(self._post_root)
            self.raw_root = lru_cache(maxsize=256)(self._raw_root)
        except BaseException:
            self.stack.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for fun in (self.lex,self.name,self.post_root,self.raw_root):
            fun.cache_clear()
        self.stack.close()

    def _lex(self,i):
        require(0 <= i < self.slots-1, "unknown literal name ordinal")
        a = self.meta.number("name_offsets",i)
        return self.files["names"].take(a,self.meta.number("name_offsets",i+1)-a)

    def _name(self,slot):
        return self.lex(self.meta.number("slot_ranks",slot)) if slot else None

    def target(self,epoch,key):
        require(natural(epoch) and epoch < self.epochs and type(key) is bytes, "invalid old literal target")
        lo, hi = 0, self.slots-1
        while lo < hi:
            m = (lo+hi)//2
            if self.lex(m) <= key: lo = m+1
            else: hi = m
        if lo == 0:
            return 0
        maximum = self.bank[self.cuts[epoch]-1].slots
        # Decompose [0,lo) from right to left. At most one qualifying subtree
        # needs a descent to its last lexicographic leaf born by this cutoff.
        right = self.width+lo
        while right > 1:
            if right & 1:
                cell = right-1
                if self.meta.number("minima",cell-1) < maximum:
                    while cell < self.width:
                        cell *= 2
                        if self.meta.number("minima",cell) < maximum:
                            cell += 1
                    return self.meta.number("minima",cell-1)
            right //= 2
        if lo == self.width and self.meta.number("minima",0) < maximum:
            cell = 1
            while cell < self.width:
                cell *= 2
                if self.meta.number("minima",cell) < maximum: cell += 1
            return self.meta.number("minima",cell-1)
        return 0

    def raw(self,p):
        require(0 <= p < self.raw_count, "unknown original record")
        start = self.meta.number("raw_offsets",p)
        return self.files["raw"].take(start,self.meta.number("raw_offsets",p+1)-start)

    def _tree(self,start,n,grain,leaf,filename,base=0,domain=TreeHash):
        require(n > 0, "empty native subtree")
        if not n & (n-1):
            require(start % n == 0, "misaligned native subtree")
            if n >= grain:
                i = base + _rank((start+n)//grain,n//grain)
                return self.files[filename].take(32*i,32)
            if n == 1:
                return leaf(start)
        k = split_size(n)
        return domain.join(self._tree(start,k,grain,leaf,filename,base,domain),
                           self._tree(start+k,n-k,grain,leaf,filename,base,domain))

    def _raw_root(self,start,n):
        return self._tree(start,n,self.raw_grain,lambda i:TreeHash.leaf(self.raw(i)),"raw-perfect")

    def _post_root(self,slot,start,n):
        base = self.meta.number("position_starts",slot)
        hashes_at = self.meta.number("perfect_starts",slot)
        return self._tree(start,n,self.grain,
                          lambda i:TreeHash.leaf(U64.pack(self.meta.number("positions",base+i))),
                          "post-perfect",hashes_at)

    def cut(self,epoch):
        seq = self.cuts[epoch]
        row = self.bank[seq-1]
        return Cut(epoch,self.ends[epoch],seq,row.slots,self.meta.digest("raw_roots",epoch),
                   self.meta.digest("chains",epoch),row.root)

    def history_path(self,epoch):
        if epoch == self.epochs-1:
            return b""
        sides = []
        def sub(a,n):
            return self._tree(a,n,1,None,"history",domain=IssueHash)
        def outside(a,n):
            value=sub(a,n);sides.append(value);return value
        visit(self.epochs,[(epoch,epoch+1)],outside,lambda i:sub(i,1),IssueHash.join)
        return b"".join(sides)

    def page(self,slot,n,lo,hi,latest):
        base = self.meta.number("position_starts",slot)
        stop = self.meta.number("position_starts",slot+1)
        require(0<n<=stop-base, "invalid historical occurrence count")
        positions = _Numbers(self.meta,"positions")
        at = lambda i:positions[base+i]
        lower = lambda p: bisect_left(positions,p,base,base+n)-base
        return indexed_window(n,lo,hi,latest,lower,at,lambda a,b:tuple(at(i) for i in range(a,b)),
                              lambda a,b:self.post_root(slot,a,b))

    def key(self,epoch,key):
        return MemoryArchive.key(self,epoch,key,self.nav.lookup)

    def window(self,epoch,key,lo,hi,latest):
        require(0 <= lo <= hi <= self.ends[epoch] and type(latest) is bool, "invalid old posting window")
        point,body = self.key(epoch,key)
        if body is None:
            return [point,None]
        p = self.page(point[0],body.count,lo,hi,latest)
        return [point,[p.before,p.hits,p.after,p.hidden,p.ops]]

    def proof(self,question):
        epoch,n,pin,key,lo,hi,latest,*_ = question
        cut = self.cut(epoch)
        require((cut.end,cut.raw)==(n,pin), "unrelated old signed source request")
        window = self.window(epoch,key,lo,hi,latest)
        ps = read_window(cut.seq,cut.last,n,key,lo,hi,latest,self.writer.profile,window)
        raw = SimpleNamespace(n=n,root=pin,subroot=self.raw_root)
        return [list(astuple(cut)),self.history_path(epoch),window,[self.raw(p) for p in ps],frontier(raw,ps)]

    def joint(self,epoch,names):
        return joint.make(self,epoch,names,self.nav.lookup)

    def authority(self):
        from compare_backward_workload import decompress
        f = self.files["authority"]
        return decompress(f.take(0,f.size))

    def raw_consistency(self,first,last):
        return consistency_path(SimpleNamespace(n=last,subroot=self.raw_root),first)

    def verify_at(self,question,packet,expected):
        epoch,n,pin,key,lo,hi,latest,*_ = question
        cut_wire,_,window,bodies,sides = packet
        require(Cut(*cut_wire)==expected and (expected.index,expected.end,expected.raw)==(epoch,n,pin),
                "different independently enrolled native cutoff")
        ps=read_window(expected.seq,expected.last,n,key,lo,hi,latest,self.writer.profile,window)
        return list(verify_raw_records(n,pin,tuple(ps),tuple(bodies),hashes(sides)))
