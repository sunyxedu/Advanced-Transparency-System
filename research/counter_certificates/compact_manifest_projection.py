"""Open the cumulative original mapper using shared routed keys, record leaves, and enumerated group membership."""

from bisect import bisect_left, bisect_right
from math import comb

import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from monotone_graph import Reader
import nested_postings as hist
from packed_digit_runs import require
from rfc_source_batch import aligned_widths
from shared_manifest_source import open_frames
from vindex_history import digest, uint


TAG = b"SWcarry2"


def natural(r):
    value = 0
    for shift in range(0, 64, 7):
        b = r.number(1)
        value |= (b & 127) << shift
        if b < 128:
            require(uint(value) and (not shift or b), "noncanonical manifest integer")
            return value
    raise ValueError("oversized manifest integer")


class Subsets:
    """Bound the combinatorial numbering table before attempting any large integer calculation."""
    def __init__(self, n, k):
        self.n, self.k = n, k
        self.pick = min(k,n-k)
        self.count = 1 if 0 <= k <= n else 0
        for i in range(1, self.pick+1):
            self.count = self.count * (n-i+1) // i
            if self.count.bit_length() > 256:
                self.count = 0
                break
        self.width = ((self.count-1).bit_length()+7)//8 if self.count else None

    def flip(self, values):
        if self.pick == self.k:
            return values
        used = set(values)
        return [x for x in range(self.n) if x not in used]

    def encode(self, values):
        require(self.count and len(values)==self.k and all(0<=x<self.n for x in values)
                and all(a<b for a,b in zip(values,values[1:])), "invalid manifest subset")
        rank = sum(comb(x,i) for i,x in enumerate(self.flip(values),1))
        return rank.to_bytes(self.width,"big")

    def read(self, r):
        require(self.count, "unavailable manifest subset number")
        rank = r.number(self.width)
        require(rank < self.count, "manifest subset number exceeds its support")
        result, limit = [], self.n-1
        for i in range(self.pick,0,-1):
            lo, hi = i-1, limit
            while lo < hi:
                mid = (lo+hi+1)//2
                if comb(mid,i) <= rank:
                    lo = mid
                else:
                    hi = mid-1
            result.append(lo)
            rank -= comb(lo,i)
            limit = lo-1
        return self.flip(list(reversed(result)))


class Pool:
    def __init__(self, routed_keys, payloads, extra):
        self.routes = list(routed_keys)
        require(len(set(self.routes)) == len(self.routes)
                and all(type(k) is int and 0<=k<1<<256 for k in self.routes), "invalid public key list")
        self.public = len(self.routes)
        self.ids = {key:i for i,key in enumerate(self.routes)}
        require(all(uint(i) and type(v) is bytes for i,v in payloads.items())
                and all(uint(i) and digest(v) and i not in payloads for i,v in extra.items()),
                "invalid shared raw material")
        self.leaves = dict(extra)
        self.leaves.update((i,TreeHash.leaf(data)) for i,data in payloads.items())
        self.positions = sorted(self.leaves)
        self.nodes = {}
        for i in self.positions:
            start, width, value = i, 1, self.leaves[i]
            self.nodes[start,width] = value
            while (start^width,width) in self.nodes:
                peer = self.nodes[start^width,width]
                value = TreeHash.join(peer,value) if start & width else TreeHash.join(value,peer)
                start &= ~width
                width *= 2
                self.nodes[start,width] = value

    def add(self, key):
        require(key not in self.ids, "redundant key declaration")
        self.ids[key] = len(self.routes)
        self.routes.append(key)

    def ref(self, positions):
        peaks = []
        for i,p in enumerate(positions):
            require(p in self.leaves, "missing original record leaf")
            hist.carry(i,peaks,hist.atom(p,self.leaves[p]),hist.join)
        return hist.fold(peaks,hist.join)

    def space(self, first, last, count):
        if first not in self.leaves or last not in self.leaves:
            return None
        if count == 1:
            return first, [first]
        lo = bisect_right(self.positions,first)
        hi = bisect_left(self.positions,last)
        if count == 2:
            return first, [first,last]
        if count == last-first+1 and hi-lo == count-2:
            return first, self.positions[lo-1:hi+1]
        if hi-lo < count-2:
            return None
        return lo, Subsets(hi-lo,count-2)


def put_keys(pool, keys):
    ids = [pool.ids.get(k) for k in keys]
    explicit = bytearray()
    for k, i in zip(keys,ids):
        if i is None:
            explicit.extend(b"\x00"+k.to_bytes(32,"big"))
            pool.add(k)
        else:
            explicit.extend(varint(i+1))
    if not keys:
        return b""
    order = Subsets(pool.public,len(keys))
    if order.count and all(i is not None and i<pool.public for i in ids) and all(x<y for x,y in zip(ids,ids[1:])):
        compact = order.encode(ids)
        if len(compact) <= len(explicit):
            return b"\x01" + compact
    return b"\x00" + explicit


def get_keys(pool, count, r):
    if not count:
        return []
    mode = r.number(1)
    if mode == 1:
        return [pool.routes[i] for i in Subsets(pool.public,count).read(r)]
    require(mode==0, "unknown original-key encoding")
    keys = []
    for _ in range(count):
        number = natural(r)
        require(number<=len(pool.routes), "undefined original-key reference")
        if number:
            key = pool.routes[number-1]
        else:
            key = r.number(32)
            pool.add(key)
        keys.append(key)
    require(len(set(keys))==len(keys), "duplicate group key")
    return keys


def put_ref(pool, r, positions, must):
    space = pool.space(r.first,r.last,r.count)
    if space is None:
        require(not must, "a requested group needs more shared original values")
        return r.root
    lo, choices = space
    if isinstance(choices,list):
        require(pool.ref(choices)==r, "shared original records contradict a forced group")
        return b""
    options = [] if must else [b"\x00"+r.root]
    if positions is not None and len(positions)==r.count and all(p in pool.leaves for p in positions):
        require(positions[0]==r.first and positions[-1]==r.last and pool.ref(positions)==r,
                "incorrect source positions supplied by publisher")
        internal = positions[1:-1]
        gaps = b"".join(varint(b-a-1) for a,b in zip(positions,internal))
        options.append(b"\x02"+gaps)
        if choices.count:
            ids=[bisect_left(pool.positions,p)-lo for p in internal]
            options.append(b"\x01"+choices.encode(ids))
    require(options, "unable to disclose required original positions")
    return min(options,key=lambda o:(len(o),o[0]==0))


def get_ref(pool, first, last, count, r):
    space = pool.space(first,last,count)
    if space is None:
        return hist.Ref(first,last,count,r.take(32)),None
    lo, choices = space
    if isinstance(choices,list):
        positions = choices
    else:
        mode = r.number(1)
        if mode==0:
            return hist.Ref(first,last,count,r.take(32)),None
        if mode==1:
            positions = [first,*[pool.positions[lo+i] for i in choices.read(r)],last]
        else:
            require(mode==2, "unknown group materialization")
            positions = [first]
            for _ in range(count-2):
                p = positions[-1]+1+natural(r)
                require(p<last, "unordered reconstructed original positions")
                positions.append(p)
            positions.append(last)
    return pool.ref(positions),tuple(positions)


def put_rows(pool, base, rows, index, positions, required):
    out = bytearray(put_keys(pool,[k for k,_ in rows]))
    for key,ref in rows:
        out.extend(varint(ref.first-base)+varint(ref.last-ref.first))
        if ref.last>ref.first+1:
            out.extend(varint(ref.count-2))
        out.extend(put_ref(pool,ref,positions.get((index,key)),(index,key) in required))
    return bytes(out)


def get_rows(pool, base, count, terms, index, r):
    require(0<count<=1<<20 and uint(base+count) and terms<1<<24 and terms<=(len(r.data)-r.at)//2,
            "invalid original group dimensions")
    rows, expanded = [], {}
    for key in get_keys(pool,terms,r):
        first = base+natural(r)
        last = first+natural(r)
        length = 1 if last==first else 2 if last==first+1 else 2+natural(r)
        require(base<=first<=last<base+count and length<=last-first+1, "group exceeds original frame")
        ref, members = get_ref(pool,first,last,length,r)
        rows.append((key,ref))
        if members is not None:
            expanded[index,key] = members
    return tuple(rows),expanded


def encode(frames, routed_keys, payloads, *, extra=None, positions=None, required=()):
    pool = Pool(routed_keys,payloads,extra or {})
    positions = positions or {}
    required = set(required)
    out = bytearray(TAG)
    for i,m in enumerate(frames,1):
        out.extend(varint(m.count)+varint(len(m.rows)))
        start = m.base
        for width,value in zip(aligned_widths(start,start+m.count),m.roots,strict=True):
            known = pool.nodes.get((start,width))
            if known is None:
                out.extend(value)
            else:
                require(known==value,"different known raw subrange")
            start += width
        out.extend(put_rows(pool,m.base,m.rows,i,positions,required))
    return bytes(out)


def decode_frames(policy, epochs, size, packet, routed_keys, payloads, *, extra=None):
    pool = Pool(routed_keys,payloads,extra or {})
    require(digest(policy) and uint(epochs) and uint(size) and all(p<size for p in pool.positions),
            "unknown public manifest extent")
    r = Reader(packet)
    require(r.take(8)==TAG, "wrong shared source format")
    frames, expanded, base = [], {}, 0
    for i in range(1,epochs+1):
        count, terms = natural(r), natural(r)
        require(0<count<=1<<20 and base+count<=size and terms<1<<24 and terms<=(len(packet)-r.at)//2,
                "invalid shared manifest dimensions")
        roots, start = [], base
        for width in aligned_widths(base,base+count):
            value = pool.nodes.get((start,width))
            roots.append(r.take(32) if value is None else value)
            start += width
        rows, more = get_rows(pool,base,count,terms,i,r)
        expanded.update(more)
        frames.append(manifest.Manifest(policy,base,count,tuple(roots),rows))
        base += count
    r.done()
    require(base==size,"disclosed manifest lengths differ")
    return tuple(frames),expanded


def disclose(source, signed, packet, routed_keys, payloads, *, extra=None, sumdb=None):
    frames, expanded = decode_frames(source.trust.policy,source.epochs,source.size,packet,routed_keys,payloads,extra=extra)
    return open_frames(source,frames,signed,sumdb),expanded
