"""Hash-only historical owner catch-up with publicly verified links between frozen buckets."""

from bisect import bisect_right
from dataclasses import dataclass
from hashlib import sha256

from external_prefix_caps import encode
from packed_digit_runs import require


LOW, HIGH = b'', b'\xff' * 41


def capacity(profile, n):
    if profile == 'online':
        return n.bit_length() ** 2
    require(type(profile) is int and profile > 0, 'invalid block capacity profile')
    return profile


def hashed(tag, *items):
    return sha256(tag + encode(items)).digest()


def word(x):
    return type(x) is bytes and len(x) == 32


def branch(left, right):
    return hashed(b'ObList01', left, right)


def check_edge(n, i, h, path):
    require(0 <= i < n and not any(not word(v) for v in path), 'invalid bucket proof')
    dirs = []
    while n > 1:
        m = n//2
        dirs.append(i < m)
        if i < m:
            n = m
        else:
            i, n = i-m, n-m
    require(len(dirs) == len(path), 'wrong bucket path length')
    for left, other in reversed(list(zip(dirs, path))):
        h = branch(h, other) if left else branch(other, h)
    return h


def leaf(row):
    return hashed(b'ObLeaf01', *row)


def fork(sep, left, right):
    return hashed(b'ObFork01', sep, left, right)


def content(rows, a=0, end=None):
    if end is None:
        end = len(rows)
    if end-a == 1:
        return leaf(rows[a])
    m = (a+end)//2
    return fork(rows[m][0], content(rows,a,m), content(rows,m,end))


def local_path(rows, q):
    path = []
    while len(rows) > 1:
        m = len(rows)//2
        sep = rows[m][0]
        if q < sep:
            path.append((sep, content(rows[m:])))
            rows = rows[:m]
        else:
            path.append((sep, content(rows[:m])))
            rows = rows[m:]
    return rows[0], path


def fold_local(lo, hi, count, q, proof):
    row, path = proof
    require(lo <= q < hi and len(q) == 40, 'wrong query cell')
    for sep, side in path:
        require(count > 1 and len(sep) == 40 and lo < sep < hi and word(side), 'invalid local search')
        if q < sep:
            hi, count = sep, count//2
        else:
            lo, count = sep, count-count//2
    require(count == 1 and len(row[0]) == 40 and lo <= row[0] < hi and word(row[1]), 'bad terminal row')
    h = leaf(row)
    for sep, side in reversed(path):
        h = fork(sep, h, side) if q < sep else fork(sep, side, h)
    return h


def read_local(cell, q, proof):
    h = fold_local(*cell[:3],q,proof)
    row = proof[0]
    root = cell[3]
    require(h == root, 'wrong local contents')
    return row[1] if row[0] == q else None


def range_body(rows, fences, window):
    lo, hi = fences
    u, v = window
    if hi <= u or v <= lo:
        return content(rows)
    if len(rows) == 1:
        return rows[0]
    m = len(rows)//2
    sep = rows[m][0]
    return (sep, range_body(rows[:m],(lo,sep),window), range_body(rows[m:],(sep,hi),window))


def open_range(count, fences, window, proof, out):
    lo, hi = fences
    u, v = window
    if hi <= u or v <= lo:
        require(word(proof), 'bad hidden search interval')
        return proof
    if count == 1:
        key, value = proof
        require(len(key) == 40 and lo <= key < hi and word(value), 'row outside routed range')
        if u <= key < v:
            out.append((key,value))
        return leaf(proof)
    sep, left, right = proof
    require(len(sep) == 40 and lo < sep < hi, 'invalid range separator')
    m = count//2
    return fork(sep, open_range(m,(lo,sep),window,left,out), open_range(count-m,(sep,hi),window,right,out))


def cell_hash(a, n, i, cell):
    return hashed(b'ObCell01', a, n, i, *cell)


@dataclass(frozen=True)
class Anchor:
    a: int
    n: int
    table: bytes
    left: bytes = b''
    right: bytes = b''

    def digest(self):
        return hashed(b'ObHead01', self.a, self.n, self.table, self.left, self.right)


class Table:
    def __init__(self, a, n, cells, length, left=b'', right=b''):
        require(0 <= a and n >= 1 and length >= 1 and len(cells) == (n+length-1)//length,
                'invalid frozen table size')
        previous, hashes = LOW, []
        for i, cell in enumerate(cells):
            lo, hi, count, root, _, _ = cell
            require(lo == previous and lo < hi and (hi == HIGH or len(hi) == 40) and
                    count == min(length, n-i*length) and word(root), 'bad bucket boundary')
            hashes.append(cell_hash(a, n, i, cell))
            previous = hi
        require(previous == HIGH, 'table omits terminal gap')
        self.cells, self.hashes = tuple(cells), tuple(hashes)
        self.lows = tuple(c[0] for c in cells)
        self.nodes = {}
        def build(i, count):
            if count == 1:
                h = hashes[i]
            else:
                m = count//2
                h = branch(build(i,m), build(i+m,count-m))
            self.nodes[i,count] = h
            return h
        self.anchor = Anchor(a, n, build(0,len(hashes)), left, right)

    def find(self, q):
        return bisect_right(self.lows, q)-1

    def opening(self, index):
        start, count = 0, len(self.cells)
        path = []
        while count > 1:
            m = count//2
            if index < start+m:
                path.append(self.nodes[start+m,count-m])
                count = m
            else:
                path.append(self.nodes[start,m])
                start, count = start+m, count-m
        return path


def links(bounds, child, limit):
    """Compute all nonempty fence intersections in simultaneous sorted order."""
    at = 0
    for lo, hi in bounds:
        while child.cells[at][1] <= lo:
            at += 1
        out = []
        while child.cells[at][0] < hi:
            out.append((at, child.hashes[at]))
            if hi <= child.cells[at][1]:
                break
            at += 1
        require(1 <= len(out) <= limit, 'a parent bucket crosses too many child buckets')
        yield tuple(out)


def audit(a, n, length, parent_cells, left_anchor=None, left_cells=(), right_anchor=None, right_cells=()):
    """The public checker authenticates the actual older tables and every range link."""
    if n == 1:
        require(left_anchor is right_anchor is None and all(not c[4] and not c[5] for c in parent_cells),
                'singleton with historical links')
        return Table(a, n, parent_cells, capacity(length,n)).anchor
    require(n > 1 and not n & (n-1), 'invalid chronological merge')
    old = []
    smaller, larger = capacity(length,n//2), capacity(length,n)
    for start, pin, cells in ((a,left_anchor,left_cells), (a+n//2,right_anchor,right_cells)):
        require(isinstance(pin, Anchor) and (pin.a,pin.n) == (start,n//2), 'wrong historical source')
        table = Table(start, n//2, cells, smaller, pin.left, pin.right)
        require(table.anchor == pin, 'unanchored child table')
        old.append(table)
    parent = Table(a, n, parent_cells, larger, left_anchor.digest(), right_anchor.digest())
    bounds = [(cell[0], cell[1]) for cell in parent.cells]
    limit = 1 + (larger+smaller-1)//smaller
    for cell, l, r in zip(parent.cells, links(bounds, old[0],limit), links(bounds, old[1],limit), strict=True):
        require(tuple(map(tuple, cell[4])) == l and tuple(map(tuple, cell[5])) == r, 'false chronological bucket link')
    return parent.anchor


class Routing:
    def __init__(self, flags):
        self.words, self.ranks = [], [0]
        for start in range(0, len(flags), 64):
            v = sum(int(b) << i for i, b in enumerate(flags[start:start+64]))
            self.words.append(v)
            self.ranks.append(self.ranks[-1]+v.bit_count())

    def child(self, i):
        block, bit = divmod(i, 64)
        v = self.words[block]
        rhs = self.ranks[block] + (v & ((1 << bit)-1)).bit_count()
        return (1, rhs) if (v >> bit) & 1 else (0, i-rhs)


class Archive:
    """Keep sorted vectors only for current peaks. Old bucket bodies use packed merge routes."""
    def __init__(self, length):
        capacity(length, 1)
        self.length = length
        self.rows, self.active, self.tables, self.routes = [], {}, {}, {}
        self.audit_rows = self.peak_audit = self.built_rows = 0

    def append(self, point, value):
        require(len(point) == 40 and word(value), 'bad original occurrence')
        a, n = len(self.rows), 1
        self.rows.append((point, value))
        rows = [(point, value)]
        first = self.audit_rows
        while True:
            m = capacity(self.length,n)
            lows = [LOW, *(rows[i][0] for i in range(m,n,m))]
            bounds = list(zip(lows, [*lows[1:], HIGH]))
            if n == 1:
                child_args = ()
                ls = rs = [()]
            else:
                l, r = self.tables[a,n//2], self.tables[a+n//2,n//2]
                child_args = l.anchor, l.cells, r.anchor, r.cells
                smaller = capacity(self.length,n//2)
                limit = 1+(m+smaller-1)//smaller
                ls, rs = links(bounds,l,limit), links(bounds,r,limit)
                self.audit_rows += len(l.cells)+len(r.cells)
            cells = []
            for i, ((lo,hi),left,right) in enumerate(zip(bounds,ls,rs,strict=True)):
                start, stop = i*m, min((i+1)*m,n)
                cells.append((lo,hi,stop-start,content(rows,start,stop),left,right))
            pin = audit(a,n,self.length,cells,*child_args)
            self.tables[a,n] = Table(a,n,cells,m,pin.left,pin.right)
            self.audit_rows += len(cells)
            self.built_rows += n
            if (a//n) % 2 == 0:
                break
            old = self.active.pop((a-n,n))
            i, j, flags, combined = 0, 0, [], []
            while i < n or j < n:
                require(i == n or j == n or rows[j][0] != old[i][0], 'duplicate source composite key')
                take_right = i == n or (j < n and rows[j][0] < old[i][0])
                flags.append(take_right)
                if take_right:
                    combined.append(rows[j])
                    j += 1
                else:
                    combined.append(old[i])
                    i += 1
            a, n, rows = a-n, 2*n, combined
            self.routes[a,n] = Routing(flags)
        self.active[a,n] = rows
        self.peak_audit = max(self.peak_audit, self.audit_rows-first)

    def row(self, a, n, i):
        while n > 1:
            side, i = self.routes[a,n].child(i)
            n //= 2
            a += n*side
        return self.rows[a]

    def local(self, a, n, q):
        tab = self.tables[a,n]
        i = tab.find(q)
        cell = tab.cells[i]
        start = i*capacity(self.length,n)
        rows = [self.row(a,n,k) for k in range(start,start+cell[2])]
        return i, cell, local_path(rows, q)

    def range_proof(self, a, n, window):
        u, v = window
        require(LOW <= u < v <= HIGH, 'invalid requested interval')
        table, proof = self.tables[a,n], []
        i = table.find(u)
        while i < len(table.cells) and table.cells[i][0] < v:
            cell = table.cells[i]
            start = i*capacity(self.length,n)
            rows = [self.row(a,n,k) for k in range(start,start+cell[2])]
            proof.append((i,cell,table.opening(i),range_body(rows,cell[:2],window)))
            i += 1
        return proof

    def monitor(self, a, n, position, q, previous=0, *, independent=False, live_only=False):
        require(a <= position < a+n and 0 <= previous < n, 'owner outside peak')
        steps, proofs = [], []
        while n > previous:
            tracked = not live_only or not steps or (a//n)%2 == 0
            tab = self.tables[a,n]
            if tracked:
                i, cell, proof = self.local(a,n,q)
                if independent or not steps:
                    proofs.append(tab.opening(i))
                steps.append((i,cell,proof))
            elif independent:
                steps.append(None)
            else:
                i = tab.find(q)
                steps.append((i,tab.cells[i],None))
            n //= 2
            a += n if position >= a+n else 0
        return proofs, steps


def read_monitor(anchor, length, position, q, value, packet, previous=0, *, prior_tables=None, live_only=False):
    """Independent controls receive all already authentic old table roots as an additional grant."""
    proofs, steps = packet
    a, n = anchor.a, anchor.n
    require(0 <= previous < n and not previous & (previous-1) and a <= position < a+n and not n & (n-1),
            'bad owner monitoring endpoints')
    index = 0
    expected = None
    for level, step in enumerate(steps):
        require(n > previous, 'unrequested monitoring level')
        half = n//2
        right = position >= a+half
        tracked = not live_only or level == 0 or (a//n)%2 == 0
        if step is None:
            require(not tracked and prior_tables is not None, 'missing historical descriptor')
        else:
            i, cell, proof = step
            require(cell[0] <= q < cell[1], 'owner routed to a different range')
            if tracked:
                require(read_local(cell,q,proof) == value, 'missing monitored occurrence')
            else:
                require(proof is None, 'unexpected content at an unused level')
            hv = cell_hash(a,n,i,cell)
            if level == 0 or prior_tables is not None:
                root = anchor.table if level == 0 else prior_tables[a,n]
                cap = capacity(length,n)
                require(check_edge((n+cap-1)//cap,i,hv,proofs[index]) == root, 'wrong original bucket')
                index += 1
            if level and prior_tables is None:
                require((i,hv) in expected, 'historical bucket substitution')
            expected = tuple(map(tuple,cell[5 if right else 4]))
        if right:
            a += half
        n = half
    require(n <= previous and index == len(proofs), 'incomplete owner monitoring')


def read_range(anchor, length, window, proof):
    u, v = window
    require(LOW <= u < v <= HIGH and proof, 'empty range proof')
    result, prior_hi, prior_i = [], None, None
    cap = capacity(length,anchor.n)
    count = (anchor.n+cap-1)//cap
    for i, cell, path, body in proof:
        h = cell_hash(anchor.a,anchor.n,i,cell)
        require(check_edge(count,i,h,path) == anchor.table, 'different published catalogue')
        lo, hi = cell[:2]
        if prior_hi is None:
            require(lo <= u < hi, 'uncovered range start')
        else:
            require(i == prior_i+1 and lo == prior_hi and lo < v, 'skipped or extra bucket')
        require(open_range(cell[2],(lo,hi),window,body,result) == cell[3], 'wrong range contents')
        prior_hi, prior_i = hi, i
    require(v <= prior_hi, 'uncovered range end')
    return result
