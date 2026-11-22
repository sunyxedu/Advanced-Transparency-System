"""Authenticate an individual source-frame catalogue using the same receipt as the historical dictionary."""

from dataclasses import dataclass
from hashlib import sha256
from struct import pack

from causal_graph_cells import emit, finish, frame_seed
import checkpoint_manifest as manifest
import compact_manifest_projection as compact
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
import registered_rows
from vindex_history import digest, uint


@dataclass(frozen=True)
class Opened:
    index: int
    lo: int
    hi: int
    rows: tuple
    expanded: dict


def _forest(hashes):
    return sha256(b"CPRAWS01"+pack(">I",len(hashes))+b"".join(hashes)).digest()


def cut_header(m):
    """The issued journal's two flat fields suffice to recover this frame's raw and ordinal extent."""
    return bytes([int(m.tree_catalogue)])+varint(m.count)+varint(len(m.rows))+m.statement()[-64:]


def cut_bounds(source, views, i, reader):
    require(isinstance(source,registered_rows.VerifiedGroupSource) and i>0 and i in views,
            "no original grouped issuance for the event range")
    cut=views[i].cut
    version=reader.number(1)
    count,terms=compact.natural(reader),compact.natural(reader)
    require(version<=1 and 0<count<=min(cut.size,1<<20) and terms<=cut.events and terms<1<<24,
            "invalid original frame extent")
    base=cut.size-count
    tag=b"CPSRC002" if version else b"CPSRC001"
    statement=tag+source[0].policy+pack(">QQI",base,count,terms)+reader.take(64)
    require(sha256(statement).digest()==cut.journal,"frame geometry differs from the original issued manifest")
    return base,cut.events-terms,cut


def _base(source, views, i):
    require(uint(i) and i>0 and i in views, "missing authenticated original frame endpoint")
    grouped = isinstance(source,registered_rows.VerifiedGroupSource)
    require(grouped or source[0].initial_vm==sha256(b"CPCHAIN0").digest(),
            "standalone binary frame membership needs the cumulative original source ABI")
    end = views[i].cut.size if grouped else views[i].size
    before = None
    if i-1 in views:
        before = views[i-1].cut.size if grouped else views[i-1].size
    elif i == 1:
        before = 0
    return grouped, before, end


def _raw_parts(pool, start, end):
    pieces = []
    for width in aligned_widths(start,end):
        h = pool.nodes.get((start,width))
        if h is None:
            return None
        pieces.append(h)
        start += width
    return pieces


def _rows(pool, m, i, positions, required):
    if m.count != 1:
        return compact.put_rows(pool,m.base,m.rows,i,positions,required)
    out = bytearray(compact.put_keys(pool,[k for k,_ in m.rows]))
    if m.rows:
        ref = m.rows[0][1]
        require(ref.count==1 and ref.first==ref.last==m.base and all(v==ref for _,v in m.rows),
                "single original record has inconsistent groups")
        if m.base in pool.leaves:
            require(ref==hist.atom(m.base,pool.leaves[m.base]), "different original raw value")
        else:
            out.extend(ref.root)
    return bytes(out)


def _read_rows(pool, start, count, terms, i, r):
    if count != 1:
        return compact.get_rows(pool,start,count,terms,i,r)
    require(0<=terms<1<<24 and terms<=max(pool.public,len(r.data)-r.at), "oversized uniform source frame")
    keys = compact.get_keys(pool,terms,r)
    if not keys:
        return (),{}
    value = hist.atom(start,pool.leaves[start]) if start in pool.leaves else hist.Ref(start,start,1,r.take(32))
    return tuple((k,value) for k in keys), {(i,k):(start,) for k in keys}


def encode(source, views, clocks, i, m, routed_keys, payloads, *, extra=None, positions=None,
           required=(), previous_clock=None):
    """views/clocks come from verify_with_clocks. Use the original frame preimage against that existing source."""
    grouped, begin, end = _base(source,views,i)
    require(m.policy==source[0].policy and m.base+m.count==end and (begin is None or begin==m.base),
            "different selected source frame")
    pool = compact.Pool(routed_keys,payloads,extra or {})
    # With both original grouped cuts the checked event tape binds this very sequence,
    # including empty frames. Its difference in event counts also supplies the group count.
    tape = grouped and i-1 in views
    require(grouped or not m.tree_catalogue,"the binary cumulative source admits only the original flat manifest")
    out = bytearray(b"SWframe2" if m.tree_catalogue and not tape else b"SWframe1")
    if begin is None:
        out.extend(varint(m.count))
    if not tape:
        out.extend(varint(len(m.rows)))
        if _raw_parts(pool,m.base,end) is None:
            out.extend(_forest(m.roots))
        if not grouped and i-1 not in clocks and i != 1:
            require(digest(previous_clock), "missing original predecessor carry")
            out.extend(previous_clock)
    out.extend(_rows(pool,m,i,positions or {},set(required)))
    return bytes(out)


def verify(source, views, clocks, i, packet, routed_keys, payloads, *, extra=None):
    """Authenticate only the exposed epoch; neighbouring time or key facts require separate evidence."""
    grouped, begin, end = _base(source,views,i)
    p = source[0]
    pool = compact.Pool(routed_keys,payloads,extra or {})
    r = Reader(packet)
    tag=r.take(8)
    require(tag==b"SWframe1" or grouped and tag==b"SWframe2","unknown single-frame opening")
    count = compact.natural(r) if begin is None else end-begin
    require(0<count<=1<<20 and count<=end, "invalid original frame range")
    start = end-count
    tape = grouped and i-1 in views
    if tape:
        require(tag==b"SWframe1","unexpected alternate tape encoding")
        old, new = views[i-1].cut, views[i].cut
        terms = new.events-old.events
    else:
        terms = compact.natural(r)
        pieces = _raw_parts(pool,start,end)
        forest = r.take(32) if pieces is None else _forest(pieces)
        if not grouped:
            before = clocks.get(i-1)
            if before is None:
                before = p.initial_vm if i==1 else r.take(32)
    require(0<=terms<1<<24, "impossible original source group count")
    rows, expanded = _read_rows(pool,start,count,terms,i,r)
    r.done()
    require(len({k for k,_ in rows})==terms, "duplicate original group")
    if tape:
        chain = frame_seed(p.scope,i,old,new)
        for key,ref in rows:
            chain=emit(chain,key,ref.first,TreeHash.leaf(ref.encode()))
        require(finish(chain)==new.tape,"different certified original group sequence")
    else:
        number=pack(">I",terms)
        if tag==b"SWframe1":
            table=manifest.Manifest(p.policy,start,count,(),rows).entries()
            names=sha256(b"CPGRPS01"+number+table).digest()
            source_tag=b"CPSRC001"
        else:
            # Its group digest is independent of raw subtree values. Use the
            # stock catalogue algorithm, then attach the real authenticated forest.
            placeholder=(bytes(32),)*len(aligned_widths(start,end))
            names=manifest.Manifest(p.policy,start,count,placeholder,rows,True).statement()[-32:]
            source_tag=b"CPSRC002"
        header=source_tag+p.policy+pack(">QQ",start,count)+number+forest+names
        if grouped:
            require(sha256(header).digest()==views[i].cut.journal,"different certified original manifest")
        else:
            require(sha256(b"CPCHAIN1"+before+header).digest()==clocks[i],"different certified original carry")
    return Opened(i,start,end,rows,expanded)
