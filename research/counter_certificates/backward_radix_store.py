"""Physical cold archive for backward radix history, literal gaps, postings, and original records."""

from bisect import bisect_left, bisect_right
from contextlib import ExitStack
from dataclasses import astuple
from functools import lru_cache
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace

import backward_radix_joint as joint
from backward_radix_nav import FrozenNavigation, Navigation
from backward_radix_nav_bank import Entry, RowBank, write as write_bank
from backward_radix_rows import POST_EMPTY, ZERO, Writer, natural, row_hash, vector_root
from backward_radix_service import Archive as MemoryArchive, State, read_window
from backward_radix_source import Cut, IssueHash
from ct_cold_disclosure import TreeHash, visit
from external_prefix_caps import decode, encode
from laminar_rank_log import frontier, hashes
from packed_digit_runs import require
from rank_page_cover import split_size
from rfc_catalog_query import consistency_path
from vindex_dated_storage import Source, _Sections, _packed, _rank as rank_bits, _write
from vindex_external_audit import U64, indexed_window
from vindex_history import Opening, verify_positions, verify_raw_records


MAGIC = b"RdDisk01"
SHARED = b"RdData01"
SPARSE = b"RdShas01"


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


def _install(staged,dest):
    import filecmp
    import os
    try:
        os.rename(staged,dest)
    except OSError:
        if not dest.is_dir() or {f.name for f in staged.iterdir()}!={f.name for f in dest.iterdir()}:
            raise
        require(all(filecmp.cmp(f,dest/f.name,shallow=False) for f in staged.iterdir()),
                "target already contains a different immutable source archive")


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


def write_source_files(folder,records,lists,authority,*,grain=8,raw_grain=8):
    """Write canonical raw bytes, lexicographic cumulative posts and independently supplied source evidence."""
    folder=Path(folder)
    require(grain>0 and not grain&(grain-1) and raw_grain>0 and not raw_grain&(raw_grain-1),
            "invalid source block width")
    positions, position_starts, perfect_starts = [], [0], [0]
    with (folder/"post-perfect").open("wb") as f:
        for ps in lists:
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
    return _write(folder/"data-index",SHARED,[len(records),len(position_starts)-2,grain,raw_grain],
                    dict(positions=_packed(positions),position_starts=_packed(position_starts),
                         perfect_starts=_packed(perfect_starts),raw_offsets=_packed(raw_offsets)))


def _write_archive(folder, archive, records, cuts, authority, *, grain, raw_grain, post_roots):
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
    common=write_source_files(folder,records,(archive.positions[s] for s in (0,*rank_slots)),authority,
                              grain=grain,raw_grain=raw_grain)
    sections = _cut_sections(folder,cuts)
    sections.update(name_offsets=_packed(name_offsets), slot_ranks=_packed(slot_ranks), minima=_packed(minima),
                    successors=_packed(0 if b.successor is None else archive.ids[b.successor] for b in archive.bodies),
                    counts=_packed(b.count for b in archive.bodies))
    if post_roots:
        sections["post_roots"] = (b"".join(b.post for b in archive.bodies), [])
    header = [archive.writer.profile, len(cuts), len(records), len(archive.names), len(archive.bank),
              width, grain, raw_grain, post_roots]
    accounting = _write(folder/"directory",MAGIC,header,sections)
    return {"physical": {k.name: k.stat().st_size for k in folder.iterdir() if k.is_file()},
            "sections": accounting, "common_sections":common}


def write(folder, archive, records, cuts, authority, *, grain=8, raw_grain=8, post_roots=False):
    """Publish a complete immutable directory. Already installed equal files may be reused on retry."""
    folder = Path(folder)
    folder.parent.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory(dir=folder.parent) as scratch:
        staged = Path(scratch)/"complete"
        report = _write_archive(staged,archive,records,cuts,authority,grain=grain,raw_grain=raw_grain,
                                post_roots=post_roots)
        _install(staged,folder)
        return report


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
        if a.derived:
            # All slot bodies in one transaction see the final literal set and
            # posting extent, even if the repaired predecessor is emitted first.
            epoch=bisect_left(a.cuts,i+1)
            cap=a.bank[a.cuts[epoch]-1].slots
            low=1+a.lex_of(s) if s else 0
            successor=a.neighbor(low,a.slots-1,False,cap)
            rank=1+a.lex_of(s) if s else 0
            left=a.common.meta.number("position_starts",rank)
            right=a.common.meta.number("position_starts",rank+1)
            count=bisect_left(a.common.positions,a.ends[epoch],left,right)-left
        else:
            count = a.meta.number("counts",i)
            successor = a.meta.number("successors",i)
        root = (a.meta.digest("post_roots",i) if a.saved_posts else
                a.post_root(s,0,count) if count else POST_EMPTY)
        return State(a.name(s),a.name(successor),count,root)


def dependencies(store):
    """Last direct consumer of each digest, from a replay of actual immutable row assignments."""
    original=Writer(store.writer.profile)
    last=list(range(store.rows+1))
    for i in range(store.rows):
        prior=store.bank[i]
        row,links=original.append(prior.slot,prior.body,capture=True)
        require(row.root==prior.root,"physical history differs from the original row recurrence")
        for table in links:
            for child in table:
                if child:last[child]=row.seq
    return last


def block_plan(last,limit):
    from lifetime_cache_frontier import snapshot_calendar
    rows=len(last)-1
    require(1<=limit<=max(1,rows),"invalid root restore budget")
    intervals=[(v-1,last[v]-2) for v in range(1,rows+1) if v<last[v]]
    windows=[(i,i+limit-1) for i in range(rows-limit)]
    cost,cells=snapshot_calendar(intervals,[0]*(rows-1),windows) if windows else (0,[])
    boundaries=[c+1 for c in cells]
    mask=bytearray(rows)
    for v in range(1,rows+1):
        i=bisect_left(boundaries,v)
        mask[v-1]=i<len(boundaries) and boundaries[i]<last[v]
    require(sum(mask)==cost and all(b-a<=limit for a,b in zip([0,*boundaries],[*boundaries,rows],strict=True)),
            "wrong cross-block cache or historical restoration certificate")
    return mask,boundaries


def compact_semantics(source,destination,*,block=16,step=8,history_grain=8,tail=False):
    """Remove per-version semantic values, rebuild them from the actual source calendar and ordinal lists."""
    import os
    source,destination=Path(source),Path(destination)
    require(block>0 and step>0 and history_grain>0 and not history_grain&(history_grain-1),"invalid cold sampling widths")
    with Archive(source,mapped=True,meter=False) as archive:
        require(not archive.derived,"already uses derived native state")
        d=archive.slots-1
        p=[archive.meta.number("minima",archive.width-1+i)-1 for i in range(d)]
        require(sorted(p)==list(range(d)),"literal ordering is not a permutation")
        marked={}
        visited=bytearray(d)
        for i in range(d):
            if visited[i]:continue
            cycle=[];x=i
            while not visited[x]:
                cycle.append(x);visited[x]=1;x=p[x]
            if len(cycle)>step:
                stops=cycle[::step]
                for j,n in enumerate(stops):marked[n]=stops[j-1]
        marks=bytearray(d)
        for i in marked:marks[i]=1
        groups=[1+min(p[a:a+block]) for a in range(0,d,block)]
        width,mins=_rightmost_min_slots(groups,archive.slots)
        sections={}
        for k in ("ends","cuts","chains","name_offsets"):
            off,n,*shape=archive.meta.tables[k]
            sections[k]=(archive.meta.take(off,n),shape)
        sections.update(lex_slots=_packed(x+1 for x in p),pivots=rank_bits(marks),
                        back=_packed(marked[k] for k in sorted(marked)),minima=_packed(mins))
        config=[*archive.meta.config[:5],width,archive.grain,archive.raw_grain,False,block,step,history_grain]
        if tail:config.append(True)
        with TemporaryDirectory(dir=destination.parent) as tmp:
            build=Path(tmp)/"complete";build.mkdir()
            for f in source.iterdir():
                if f.name in ("history","directory"):continue
                if tail and f.name=="rows" and isinstance(archive.bank,SparseBank):
                    original=archive.bank.source
                    count=original.tables["roots"][1]//32
                    if count in (0,archive.rows):
                        material={}
                        for k in ("roots","boundaries"):
                            off,n,*shape=original.tables[k]
                            material[k]=(original.take(off,n),shape)
                        _write(build/f.name,SPARSE,[archive.rows,archive.bank.limit,count],material)
                        continue
                os.link(f,build/f.name)
            previous=archive.files["history"]
            with (build/"history").open("wb") as out:
                for n in range(history_grain,archive.epochs+1,history_grain):
                    h=history_grain
                    while not n%h:
                        out.write(previous.take(32*_rank(n,h),32));h*=2
                if tail:
                    for h in range(history_grain.bit_length()-1):
                        size=1<<h
                        if archive.epochs & size:
                            at=archive.epochs & ~(2*size-1)
                            out.write(previous.take(32*_rank(at+size,size),32))
            _write(build/"directory",MAGIC,config,sections)
            _install(build,destination)
    return {f.name:f.stat().st_size for f in destination.iterdir()}


def sparse_archives(source,targets):
    """Publish standalone copies with a bounded-work, directly addressable subset of native root digests."""
    import os
    source=Path(source)
    data={}
    with Archive(source,mapped=True,meter=False) as archive:
        last=dependencies(archive)
        for limit,dest in targets:
            dest=Path(dest)
            if limit==0:
                mask=bytearray([1])*archive.rows;boundaries=[]
            else:
                mask,boundaries=block_plan(last,limit)
            digests=b"".join(archive.bank[i].root for i,kept in enumerate(mask) if kept)
            with TemporaryDirectory(dir=dest.parent) as scratch:
                work=Path(scratch)/"new";work.mkdir()
                for f in source.iterdir():
                    if f.name!="rows":os.link(f,work/f.name)
                _write(work/"rows",SPARSE,[archive.rows,limit],
                       dict(kept=rank_bits(mask),roots=(digests,[]),boundaries=_packed(boundaries)))
                _install(work,dest)
            data[limit]=dict(saved_roots=sum(mask),versions=archive.rows,blocks=len(boundaries)+1,
                             full_files={p.name:p.stat().st_size for p in dest.iterdir()})
    return data


class SparseBank:
    def __init__(self,path,nav,payload,*,mapped=True,meter=True):
        self.source=_Sections(path,(SPARSE,),mapped=mapped,meter=meter)
        self.count,self.limit,*direct=self.source.config
        self.uniform=direct[0] if direct else None
        require(self.count==nav.count and 0<=self.limit<=self.count,"invalid original sparse root extent")
        require(not direct or len(direct)==1 and self.uniform in (0,self.count)
                and self.source.tables["roots"][1]==32*self.uniform,"invalid uniform root cache")
        self.bounds=_Numbers(self.source,"boundaries")
        self.nav=nav
        self.payload=lru_cache(maxsize=512)(payload)
        self._row=lru_cache(maxsize=256)(lambda i:Entry(self,i+1))
        self.literal=lru_cache(maxsize=512)(self._literal)
        self.root=lru_cache(maxsize=512)(self._root)
        self.max_rebuilt=self.rebuilt=self.lookups=0
        self.batch_memo=None
        self.peak_batch_roots=0

    def __len__(self):
        return self.count

    def __getitem__(self,i):
        if not 0<=i<self.count:raise IndexError("unaddressable old native row")
        return self._row(i)

    def _literal(self,seq):
        if self.uniform is not None:
            return self.source.digest("roots",seq-1) if self.uniform else None
        i=seq-1
        rank=self.source.rank("kept",i)
        if (self.source.rank("kept",i-1) if i else 0)==rank:return None
        return self.source.digest("roots",rank-1)

    def _root(self,seq):
        direct=self.literal(seq)
        if direct is not None:return direct
        if self.batch_memo is not None and seq in self.batch_memo:return self.batch_memo[seq]
        # Every edge leaving this block must have a materialized target. A
        # local memo keeps restoration within the certified number of rows.
        where=bisect_left(self.bounds,seq)
        floor=self.bounds[where-1]+1 if where else 1
        ceiling=self.bounds[where] if where<len(self.bounds) else self.count
        require(floor<=seq<=ceiling and ceiling-floor+1<=self.limit,"invalid sparse block geometry")
        known={}
        pending=[(seq,None)]
        count=0
        while pending:
            curr,tables=pending.pop()
            if curr in known:continue
            if tables is not None:
                row=self[curr-1]
                columns=[vector_root([known[j] if j else ZERO for j in table],b"RdTab001") for table in tables]
                known[curr]=row_hash(curr,row.slot,row.slots,self.payload(curr-1),vector_root(columns,b"RdCol001"))
                if self.batch_memo is not None:self.batch_memo[curr]=known[curr]
                count+=1
                continue
            direct=self.literal(curr)
            if direct is not None:
                known[curr]=direct
                continue
            require(floor<=curr<=seq,"missing a necessary cross-block native root")
            if self.batch_memo is not None and curr in self.batch_memo:
                known[curr]=self.batch_memo[curr]
                continue
            links=self.nav.lookup(self[curr-1])
            pending.append((curr,links))
            pending.extend((v,None) for table in links for v in table if v and v not in known)
        require(count<=self.limit,"historical root restore exceeded its certificate")
        self.rebuilt+=count
        self.lookups+=1
        self.max_rebuilt=max(self.max_rebuilt,count)
        return known[seq]

    def begin(self):
        self.batch_memo={}

    def finish(self):
        self.peak_batch_roots=max(self.peak_batch_roots,len(self.batch_memo))
        self.batch_memo=None

    def _word(self,i):
        return self.payload(i-self.count) if i>=self.count else self.root(i+1)

    def close(self):
        for f in (self._row,self.literal,self.root,self.payload):f.cache_clear()
        self.source.close()


class SharedRawRows:
    """Read exactly the existing packed raw stream through a replacement private hash directory."""
    def __init__(self,read):
        self.read=read
        self.reset()

    def reset(self):
        self.provided={}
        self.bytes=0
        self.pages=set()

    def row(self,p):
        if p in self.provided:return self.provided[p]
        value=self.read(p);self.bytes+=len(value);return value

    def close(self):pass


class Common:
    """Seekable raw and posting material shared with the original VIndex page control."""

    filenames = ("data-index","post-perfect","raw","raw-perfect","authority")

    def __init__(self,folder,*,mapped=True,meter=True):
        self.stack = ExitStack()
        folder = Path(folder)
        try:
            self.meta = _Sections(folder/"data-index",(SHARED,),mapped=mapped,meter=meter)
            self.stack.callback(self.meta.close)
            self.raw_count, self.names, self.grain, self.raw_grain = self.meta.config
            self.positions=_Numbers(self.meta,"positions")
            self.files = {}
            self.raw_backend=None
            alternate=(folder/"raw-calendar").is_file()
            selected_postings=(folder/"post-select").is_file()
            for name in self.filenames[1:]:
                if alternate and name=="raw-perfect":continue
                if selected_postings and name=="post-perfect":continue
                f = Source(folder/name,mapped=mapped,meter=meter)
                self.stack.callback(f.close)
                self.files[name] = f
            if alternate:
                dates,roots=decode((folder/"raw-calendar").read_bytes())
                require(len(dates)==len(roots) and dates and dates[-1]==self.raw_count
                        and all(a<b for a,b in zip([0,*dates],dates)) and all(type(v) is bytes and len(v)==32 for v in roots),
                        "unrelated native raw calendar")
                storage=SharedRawRows(self.raw)
                if (folder/"raw-suffix").is_file():
                    from raw_native_fringe_store import Store as Original
                    self.raw_backend=Original(folder,folder,dates,roots,mapped=mapped,raw_rows=storage)
                    lookup=self.raw_backend.value
                elif (folder/"raw-runs").is_file():
                    from raw_priced_runs import Store as Priced
                    self.raw_backend=Priced(folder,folder/"raw-runs",dates,roots,mapped=mapped,raw_rows=storage)
                    lookup=self.raw_backend.value
                else:
                    from causal_raw_levels import Server
                    self.raw_backend=Server(folder/"raw-levels",folder,dates,roots,raw_rows=storage)
                    last=self.raw_backend.cut(len(dates)-1)
                    lookup=lambda a,n:self.raw_backend.value(last,a,n)
                self.stack.callback(self.raw_backend.close)
            else:
                require(self.files["raw-perfect"].size == 32*_perfect_count(self.raw_count,self.raw_grain),
                        "incorrect shared raw perfect directory")
                lookup=self._raw_root
            self.raw_root = lru_cache(maxsize=256)(lookup)
            posting_lookup = self._post_root
            posting_extras = (folder/"post-extra").is_file()
            require(not (selected_postings and posting_extras), "conflicting native posting formats")
            if selected_postings or posting_extras:
                if posting_extras:
                    from regular_posting_exceptions import Store as PostingStore
                    name = "post-extra"
                else:
                    from selected_posting_store import Store as PostingStore
                    name = "post-select"
                self.post_backend = PostingStore(folder, self, mapped=mapped, meter=meter)
                self.stack.callback(self.post_backend.close)
                self.files[name] = self.post_backend.file
                posting_lookup = self.post_backend.root
            self.post_root = lru_cache(maxsize=256)(posting_lookup)
        except BaseException:
            self.stack.close()
            raise

    def begin_query(self):
        self.raw_root.cache_clear()
        self.post_root.cache_clear()
        if self.raw_backend is not None:self.raw_backend.reset()

    def close(self):
        self.raw_root.cache_clear()
        self.post_root.cache_clear()
        self.stack.close()

    def __enter__(self):
        return self

    def __exit__(self,*_):
        self.close()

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

    def _post_root(self,rank,start,n):
        base = self.meta.number("position_starts",rank)
        hashes_at = self.meta.number("perfect_starts",rank)
        return self._tree(start,n,self.grain,
                          lambda i:TreeHash.leaf(U64.pack(self.meta.number("positions",base+i))),
                          "post-perfect",hashes_at)

    def page(self,rank,n,lo,hi,latest):
        base = self.meta.number("position_starts",rank)
        stop = self.meta.number("position_starts",rank+1)
        require(0<n<=stop-base, "invalid historical occurrence count")
        positions = _Numbers(self.meta,"positions")
        at = lambda i:positions[base+i]
        lower = lambda p: bisect_left(positions,p,base,base+n)-base
        return indexed_window(n,lo,hi,latest,lower,at,lambda a,b:tuple(at(i) for i in range(a,b)),
                              lambda a,b:self.post_root(rank,a,b))

    def page_from_ticket(self,ticket,lo,hi,latest):
        if ticket is None: return None
        pstart,_,n,_ = ticket
        require(pstart % 8 == 0, "unaligned original posting ticket")
        starts = _Numbers(self.meta,"position_starts")
        rank = bisect_right(starts,pstart//8)-1
        require(rank > 0 and starts[rank] == pstart//8, "unrelated original position ordinal")
        return self.page(rank,n,lo,hi,latest)

    def authority(self):
        from compare_backward_workload import decompress
        f = self.files["authority"]
        return decompress(f.take(0,f.size))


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
             self.raw_grain,self.saved_posts,*options) = self.meta.config
            require(not options or len(options) in (3,4),"unknown literal archive geometry")
            self.derived=bool(options)
            self.block,self.step,self.history_grain=options[:3] if options else (1,1,1)
            self.tail=bool(options[3:]) and options[3] is True
            self.writer = SimpleNamespace(profile=profile)
            self.cuts, self.ends = _Numbers(self.meta,"cuts"), _Numbers(self.meta,"ends")
            self.nav = opened(FrozenNavigation.open(self.folder/"navigation",indexed=indexed,access=access))
            with (self.folder/"rows").open("rb") as rows:
                sparse=rows.read(8)==SPARSE
            self.bank = opened(SparseBank(self.folder/"rows",self.nav,lambda i:self.bodies[i].digest(),
                               mapped=mapped,meter=meter) if sparse else RowBank(self.folder/"rows",self.nav,access=access))
            self.common = opened(Common(self.folder,mapped=mapped,meter=meter))
            self.files = {name: opened(Source(self.folder/name,mapped=mapped,meter=meter)) for name in
                          ("names","history")}
            require(len(self.cuts) == self.epochs == len(self.ends) and self.nav.slots == self.slots
                    and len(self.bank) == self.rows == self.cuts[-1] and self.ends[-1] == self.raw_count
                    and self.files["history"].size == 32*(_perfect_count(self.epochs,self.history_grain)
                        +((self.epochs % self.history_grain).bit_count() if self.tail else 0))
                    and self.common.meta.config == [self.raw_count,self.slots-1,self.grain,self.raw_grain],
                    "inconsistent physical backward archive")
            self.bodies = _Bodies(self)
            self.lex = lru_cache(maxsize=128)(self._lex)
            self.lex_of=lru_cache(maxsize=256)(self._lex_of)
            self.permutation=lru_cache(maxsize=256)(lambda i:self.meta.number("lex_slots",i)-1)
            self.name = lru_cache(maxsize=128)(self._name)
            self.raw,self.raw_root,self.authority = self.common.raw,self.common.raw_root,self.common.authority
        except BaseException:
            self.stack.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        for fun in (self.lex,self.lex_of,self.permutation,self.name):
            fun.cache_clear()
        self.stack.close()

    def _lex(self,i):
        require(0 <= i < self.slots-1, "unknown literal name ordinal")
        a = self.meta.number("name_offsets",i)
        return self.files["names"].take(a,self.meta.number("name_offsets",i+1)-a)

    def _name(self,slot):
        return self.lex(self.lex_of(slot)) if slot else None

    def _lex_of(self,slot):
        if not self.derived:return self.meta.number("slot_ranks",slot)
        s=slot-1
        current=s
        for _ in range(self.step+1):
            rank=self.meta.rank("pivots",current)
            prior=self.meta.rank("pivots",current-1) if current else 0
            if prior!=rank:
                current=self.meta.number("back",rank-1)
                for _ in range(self.step):
                    nxt=self.permutation(current)
                    if nxt==s:return current
                    current=nxt
                break
            nxt=self.permutation(current)
            if nxt==s:return current
            current=nxt
        raise ValueError("invalid inverse literal permutation")

    def neighbor(self,lo,hi,reverse,cap):
        """Return the nearest allocated literal in a lexicographic half-open interval."""
        pending=[(1,0,self.width)]
        while pending:
            node,first,n=pending.pop()
            start=first*self.block
            end=(first+n)*self.block
            if start>=hi or end<=lo or self.meta.number("minima",node-1)>=cap:continue
            if n==1:
                a,b=max(lo,start),min(hi,end)
                ranks=range(b-1,a-1,-1) if reverse else range(a,b)
                for i in ranks:
                    s=self.permutation(i)+1
                    if s<cap:return s
            else:
                half=n//2
                left,right=(2*node,first,half),(2*node+1,first+half,half)
                pending.extend((left,right) if reverse else (right,left))
        return 0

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
        if self.derived:return self.neighbor(0,lo,True,maximum)
        # Decompose [0,lo) from right to left. At most one qualifying subtree
        # needs a descent to its last lexicographic leaf born by this cutoff.
        right = self.width+lo
        roots = [1] if lo == self.width else []
        while right > 1:
            if right & 1:
                roots.append(right-1)
            right //= 2
        for cell in roots:
            if self.meta.number("minima",cell-1) < maximum:
                while cell < self.width:
                    cell *= 2
                    if self.meta.number("minima",cell) < maximum:
                        cell += 1
                return self.meta.number("minima",cell-1)
        return 0

    def post_root(self,slot,start,n):
        return self.common.post_root(1+self.lex_of(slot),start,n)

    def cut(self,epoch):
        seq = self.cuts[epoch]
        row = self.bank[seq-1]
        end=self.ends[epoch]
        raw=(self.raw_root(0,end) if end else TreeHash.empty) if self.derived else self.meta.digest("raw_roots",epoch)
        return Cut(epoch,end,seq,row.slots,raw,
                   self.meta.digest("chains",epoch),row.root)

    def history_path(self,epoch):
        if epoch == self.epochs-1:
            return b""
        sides = []
        def sub(a,n):
            if not n & (n-1) and n>=self.history_grain:
                return self.files["history"].take(32*_rank((a+n)//self.history_grain,n//self.history_grain),32)
            if self.tail and not n&(n-1) and self.epochs&n and a==self.epochs&~(2*n-1):
                rank=_perfect_count(self.epochs,self.history_grain)+(self.epochs&(n-1)).bit_count()
                return self.files["history"].take(32*rank,32)
            if n==1:return self.cut(a).leaf()
            size = split_size(n)
            return IssueHash.join(sub(a,size),sub(a+size,n-size))
        def outside(a,n):
            value=sub(a,n);sides.append(value);return value
        visit(self.epochs,[(epoch,epoch+1)],outside,lambda i:sub(i,1),IssueHash.join)
        return b"".join(sides)

    def page(self,slot,n,lo,hi,latest):
        return self.common.page(1+self.lex_of(slot),n,lo,hi,latest)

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
        epoch,n,pin,key,lo,hi,latest,*held = question
        cut = self.cut(epoch)
        require((cut.end,cut.raw)==(n,pin), "unrelated old signed source request")
        require(not held or len(held)==1 and held[0]==[cut.seq,cut.slots,cut.last],"different held semantic head")
        window = self.window(epoch,key,lo,hi,latest)
        ps = read_window(cut.seq,cut.last,n,key,lo,hi,latest,self.writer.profile,window)
        raw = SimpleNamespace(n=n,root=pin,subroot=self.raw_root)
        return [list(astuple(cut)),self.history_path(epoch),window,[self.raw(p) for p in ps],frontier(raw,ps)]

    def joint(self,epoch,names):
        return joint.make(self,epoch,names,self.nav.lookup)

    def batch(self,epoch,n,pin,questions):
        if not isinstance(self.bank,SparseBank):
            return self._batch(epoch,n,pin,questions)
        self.bank.begin()
        try:return self._batch(epoch,n,pin,questions)
        finally:self.bank.finish()

    def _batch(self,epoch,n,pin,questions):
        cut = self.cut(epoch)
        require((n,pin)==(cut.end,cut.raw) and questions,"unknown original batch scope")
        point = self.joint(epoch,[q[0] for q in questions])
        matching = {row[0]:row for _,row in point[1]}
        positions = set()
        pages = []
        for k,lo,hi,latest in questions:
            require(type(k) is bytes and 0<=lo<=hi<=n and type(latest) is bool,"invalid historical batch member")
            state = matching.get(k)
            if state is None:
                pages.append(None)
                continue
            page = self.page(self.target(epoch,k),state[2],lo,hi,latest)
            pages.append([page.before,page.hits,page.after,page.hidden,page.ops])
            positions.update(page_hits(page,lo,hi,latest))
        wanted = sorted(positions)
        raw = SimpleNamespace(n=n,root=pin,subroot=self.raw_root)
        return [list(astuple(cut)),self.history_path(epoch),point,pages,[self.raw(p) for p in wanted],frontier(raw,wanted)]

    def raw_consistency(self,first,last):
        return consistency_path(SimpleNamespace(n=last,subroot=self.raw_root),first)

    def verify_at(self,question,packet,expected):
        epoch,n,pin,key,lo,hi,latest,*held = question
        cut_wire,_,window,bodies,sides = packet
        require(Cut(*cut_wire)==expected and (expected.index,expected.end,expected.raw)==(epoch,n,pin),
                "different independently enrolled native cutoff")
        require(not held or len(held)==1 and held[0]==[expected.seq,expected.slots,expected.last],"different held directory")
        ps=read_window(expected.seq,expected.last,n,key,lo,hi,latest,self.writer.profile,window)
        return list(verify_raw_records(n,pin,tuple(ps),tuple(bodies),hashes(sides)))


def page_hits(page,lo,hi,latest):
    if page is None:return ()
    if latest:
        return (page.before,) if page.before is not None and lo<=page.before<hi else ()
    return page.hits


def verify_batch(cut,questions,packet,profile=1,*,journal=None):
    from backward_radix_source import verify_cut
    cut_wire,issuance,point,pages,bodies,sides = packet
    require(Cut(*cut_wire)==cut and len(pages)==len(questions),"incorrect previously enrolled native batch")
    if journal is not None:
        verify_cut(journal,cut,hashes(issuance))
    roots=joint.check(cut.seq,cut.last,[q[0] for q in questions],profile,point)
    groups=[]
    for (k,lo,hi,latest),fields in zip(questions,pages,strict=True):
        page = Opening(fields[0],tuple(fields[1]),fields[2],tuple(fields[3]),fields[4]) if fields is not None else None
        groups.append(tuple(verify_positions(roots[k],0,cut.end,lo,hi,latest,page)))
    needed=tuple(sorted(set(p for group in groups for p in group)))
    data=dict(verify_raw_records(cut.end,cut.raw,needed,tuple(bodies),hashes(sides)))
    return [[(p,data[p]) for p in group] for group in groups]
