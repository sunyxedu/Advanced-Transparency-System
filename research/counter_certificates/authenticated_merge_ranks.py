"""Exact native rank/window checks and one-sided refutations for sorted merges."""

from bisect import bisect_left, bisect_right
from heapq import merge

from ct_cold_disclosure import TreeHash, visit
from packed_digit_runs import require
from rank_page_cover import Directory


def uint(value):
    return type(value) is int and 0 <= value < 1 << 64


def token(source, ordinal, row):
    require(uint(source) and uint(ordinal) and type(row) is bytes, 'invalid merged row')
    return b'VMrank01' + source.to_bytes(8, 'big') + ordinal.to_bytes(8, 'big') + row


def split_token(blob):
    require(type(blob) is bytes and len(blob) >= 24 and blob[:8] == b'VMrank01', 'malformed materialized row')
    return int.from_bytes(blob[8:16], 'big'), int.from_bytes(blob[16:24], 'big'), blob[24:]


def order(entry, key):
    source, ordinal, row = entry
    return key(row), source, ordinal, row


class _SourceOrder:
    """Random-access key view; bisect does not need a copied array of row keys."""

    def __init__(self, source, rows, key):
        self.source, self.rows, self.key = source, rows, key

    def __len__(self):
        return len(self.rows)

    def __getitem__(self, i):
        row = self.rows[i]
        return self.key(row), self.source, i, row


class Sequence:
    """Server-side literal array and its original RFC split geometry."""

    def __init__(self, rows, leaf=TreeHash.leaf):
        self.rows = tuple(rows)
        self.leaf = leaf
        tree = Directory(TreeHash, True)
        for row in self.rows:
            tree.append_leaf(leaf(row))
        self.cut = tree.at(len(self.rows))
        self.pin = (self.cut.n, self.cut.root)

    def open(self, first, stop):
        require(0 <= first <= stop <= self.cut.n, 'unexpected source interval')
        siblings = []
        if first < stop:
            visit(self.cut.n, [(first, stop)], lambda i,n:siblings.append(self.cut.subroot(i,n)),
                  lambda _:None, lambda a,b:None)
        return [list(self.rows[first:stop]), siblings]


def verify_open(pin, first, stop, data, leaf=TreeHash.leaf):
    n, root = pin
    require(uint(n) and type(root) is bytes and len(root)==32 and
            uint(first) and uint(stop) and first <= stop <= n, 'bad original pin or interval')
    rows, siblings = data
    require(type(rows) is list and len(rows)==stop-first and all(type(r) is bytes for r in rows)
            and type(siblings) is list and all(type(h) is bytes and len(h)==32 for h in siblings),
            'invalid native disclosures')
    pos = 0
    def hidden(i,k):
        nonlocal pos
        require(pos < len(siblings), 'missing native operand')
        value = siblings[pos]
        pos += 1
        return value
    if first < stop:
        restored = visit(n, [(first,stop)], hidden, lambda i:leaf(rows[i-first]), TreeHash.join)
        require(restored == root, 'different genuine catalog root')
    elif n == 0:
        require(root == TreeHash.empty, 'incorrect empty root')
    require(pos == len(siblings), 'unused native operand')
    return rows


class Merge:
    def __init__(self, children, key=lambda row:row):
        self.children, self.key = tuple(children), key
        # This construction is also the complete materialization comparator.
        # The public checker takes only independently licensed sorted child pins.
        self.keys = [_SourceOrder(s,c.rows,key) for s,c in enumerate(self.children)]
        for keys in self.keys:
            require(all(keys[i-1]<keys[i] for i in range(1,len(keys))), 'unsorted child catalogue')
        self.length = sum(child.cut.n for child in self.children)

    def materialize(self):
        def entries(source,rows):
            for i,row in enumerate(rows):
                yield source,i,row
        ordered = merge(*(entries(s,c.rows) for s,c in enumerate(self.children)),key=lambda e:order(e,self.key))
        return Sequence(token(*entry) for entry in ordered)

    def coranks(self, at):
        require(uint(at) and at<=self.length, 'out-of-range global partition')
        if at == self.length:
            return [len(keys) for keys in self.keys]
        if not at:
            return [0] * len(self.children)
        if len(self.keys) == 2:
            a,b = self.keys
            lo,hi = max(0,at-len(b)), min(at,len(a))
            while lo<=hi:
                i = (lo+hi)//2
                j = at-i
                if i and j<len(b) and a[i-1]>b[j]:
                    hi=i-1
                elif j and i<len(a) and b[j-1]>a[i]:
                    lo=i+1
                else:
                    return [i,j]
            raise ValueError('inconsistent original sorted inputs')
        lo, hi = [0] * len(self.children), [len(keys) for keys in self.keys]
        while True:
            mids = sorted((keys[(a+b)//2], b-a) for keys,a,b in zip(self.keys,lo,hi,strict=True) if a<b)
            weight = sum(n for _,n in mids)
            require(weight>0, 'corank search emptied its authentic candidates')
            seen = 0
            for pivot,n in mids:
                seen += n
                if 2*seen >= weight:
                    break
            left = [bisect_left(keys,pivot,a,b) for keys,a,b in zip(self.keys,lo,hi,strict=True)]
            rank = sum(left)
            if rank == at:
                return left
            if rank > at:
                hi = left
            else:
                lo = [i+int(i<b and keys[i]==pivot) for keys,i,b in zip(self.keys,left,hi,strict=True)]

    def rank_window(self, first, stop, *, parent=None):
        require(uint(first) and uint(stop) and first <= stop <= self.length, 'invalid rank request')
        if first == stop:
            return [[], [] if parent is not None else None]
        return self._make(self.coranks(first),self.coranks(stop),parent)

    def key_window(self, lo, hi, *, parent=None):
        require(lo <= hi, 'invalid key request')
        if lo == hi:
            return [[], [] if parent is not None else None]
        return self._make([bisect_left(keys,(lo,)) for keys in self.keys],
                          [bisect_left(keys,(hi,)) for keys in self.keys],parent)

    def latest(self, lo, hi, *, parent=None):
        require(lo <= hi, 'invalid latest request')
        if lo == hi:
            return [[], [] if parent is not None else None]
        cut = [bisect_left(keys,(hi,)) for keys in self.keys]
        packet = self._make(cut,cut,None)
        if parent is not None:
            before = [keys[i-1] for keys,i in zip(self.keys,cut,strict=True) if i]
            packet[1] = parent.open(sum(cut)-1,sum(cut))[1] if before and max(before)[0]>=lo else []
        return packet

    def _make(self, left, right, parent):
        parts = []
        for a,b,child in zip(left,right,self.children,strict=True):
            parts.append([a,b,child.open(max(0,a-1),min(child.cut.n,b+1))])
        if parent is None:
            return [parts,None]
        first,stop = sum(left),sum(right)
        # Returned parent leaves come from the independently opened child rows.
        return [parts,parent.open(first,stop)[1]]

    def refute(self, parent, at):
        """Supply at most one authentic one-sided guard for each used child."""
        require(parent.cut.n == self.length and 0 <= at < parent.cut.n, 'invalid challenged rank')
        opened = parent.open(at,at+1)
        try:
            entry = split_token(opened[0][0])
        except ValueError:
            return [opened,2,[]]
        if entry[0] >= len(self.children) or entry[1] >= self.children[entry[0]].cut.n:
            return [opened,2,[]]
        candidate = order(entry,self.key)
        low = [bisect_left(keys,candidate) for keys in self.keys]
        high = [len(keys)-bisect_right(keys,candidate) for keys in self.keys]
        if sum(low) >= at+1:
            side, counts, wanted = 0, low, at+1
        else:
            require(sum(high) >= parent.cut.n-at, 'the materialized rank is correct')
            side, counts, wanted = 1, high, parent.cut.n-at
        # Largest supported prefix/suffix first minimizes the number of child
        # openings in this one-sided grammar. Byte-optimal ties can differ.
        total, guards = 0, []
        for s in sorted(range(len(counts)), key=lambda i:(-counts[i],i)):
            if total >= wanted:
                break
            n, k = self.children[s].cut.n, counts[s]
            i = n-k if side else k-1
            guards.append([s,i,self.children[s].open(i,i+1)])
            total += k
        return [opened,side,guards]


def verify_window(pins, request, packet, *, key=lambda row:row, parent=None, source_leaf=TreeHash.leaf):
    require(all(uint(n) and type(root) is bytes and len(root)==32 and (n or root==TreeHash.empty)
                for n,root in pins), 'invalid source pin')
    def lookup(s,first,stop,opened):
        return verify_open(pins[s],first,stop,opened,source_leaf)
    return resolve_views([n for n,_ in pins],request,packet,lookup,key=key,parent=parent)


def resolve_views(counts, request, packet, lookup, *, key=lambda row:row, parent=None):
    """Resolve exact cuts. lookup must authenticate its identified source ranks."""
    kind, lo, hi = request
    require(kind in ('rank','key','latest') and lo <= hi and all(uint(n) for n in counts),'invalid query or view size')
    if kind == 'rank':
        require(uint(lo) and uint(hi) and hi<=sum(counts),'out-of-range global rank')
    if parent is not None:
        require(parent[0]==sum(counts) and type(parent[1]) is bytes and len(parent[1])==32
                and (parent[0] or parent[1]==TreeHash.empty),
                'wrong proposed complete cardinality')
    if lo == hi:
        require(packet==[[], [] if parent is not None else None], 'nonempty vacuous rank proof')
        return []
    require(len(counts)==len(packet[0]), 'missing source partitions')
    runs, ranks, start_bounds, end_bounds = [], [0,0], [[],[]], [[],[]]
    for s,(n,(a,b,opened)) in enumerate(zip(counts,packet[0],strict=True)):
        require(uint(a) and uint(b) and a<=b<=n, 'invalid claimed local ranks')
        require(kind!='latest' or a==b,'latest opens only a predecessor cut')
        first,stop = max(0,a-1),min(n,b+1)
        rows = lookup(s,first,stop,opened)
        require(len(rows)==stop-first and all(type(row) is bytes for row in rows),'unresolved source ranks')
        def entry(at):
            return s,at,rows[at-first]
        for at,bound in ((a,start_bounds),(b,end_bounds)):
            if at:
                bound[0].append(order(entry(at-1),key))
            if at<n:
                bound[1].append(order(entry(at),key))
        runs.append([entry(i) for i in range(a,b)])
        ranks[0] += a
        ranks[1] += b
    if kind == 'rank':
        require(uint(lo) and uint(hi) and [lo,hi] == ranks, 'incorrect global coranks')
        for left,right in (start_bounds,end_bounds):
            require(not left or not right or max(left)<min(right), 'overlapping input sides of rank cut')
    elif kind == 'key':
        for pivot,(left,right) in ((lo,start_bounds),(hi,end_bounds)):
            require(all(x[0] < pivot for x in left) and all(pivot <= x[0] for x in right),
                    'incomplete authenticated key window')
    if kind == 'latest':
        left,right = start_bounds
        require(all(v[0]<hi for v in left) and all(hi<=v[0] for v in right),
                'incorrect upper predecessor cut')
        winner = max(left,default=None)
        all_rows = [] if winner is None or winner[0]<lo else [(winner[1],winner[2],winner[3])]
        if all_rows:
            ranks[0] -= 1
    else:
        all_rows = list(merge(*runs,key=lambda e:order(e,key)))
    if parent is not None:
        require(parent[0] == sum(counts) and packet[1] is not None,
                'wrong claimed merge cardinality or missing parent proof')
        if ranks[0] != ranks[1]:
            verify_open(parent,*ranks,[[token(*e) for e in all_rows],packet[1]])
        else:
            require(not packet[1], 'unexpected empty-window proof')
    else:
        require(packet[1] is None, 'unexpected auxiliary parent')
    return all_rows


def verify_refutation(pins, parent, at, packet, *, key=lambda row:row, source_leaf=TreeHash.leaf):
    """Acceptance proves this materialized parent disagrees with its true children."""
    n = sum(count for count,_ in pins)
    require(parent[0] == n and uint(at) and at<n, 'wrong challenged parent size or rank')
    opened,side,guards = packet
    blob = verify_open(parent,at,at+1,opened)[0]
    require(type(side) is int and side in (0,1,2), 'invalid inequality direction')
    if side == 2:
        require(not guards, 'unnecessary source guards on malformed row')
        try:
            source, ordinal, _ = split_token(blob)
        except ValueError:
            return True
        require(source >= len(pins) or ordinal >= pins[source][0], 'valid parent row identifier')
        return True
    candidate = order(split_token(blob),key)
    used, mass = set(), 0
    for s,i,fact in guards:
        require(uint(s) and s < len(pins) and s not in used and uint(i) and i<pins[s][0],
                'unlicensed or repeated child guard')
        used.add(s)
        row = verify_open(pins[s],i,i+1,fact,source_leaf)[0]
        boundary = order((s,i,row),key)
        require(candidate < boundary if side else boundary < candidate, 'wrong strict rank inequality')
        mass += pins[s][0]-i if side else i+1
    require(mass >= (n-at if side else at+1), 'authenticated rows do not refute this rank')
    return True
