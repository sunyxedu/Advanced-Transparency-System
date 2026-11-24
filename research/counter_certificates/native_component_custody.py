"""Store sibling potentials and short native recomputation routes for cold point proofs."""

from collections import Counter
from pathlib import Path

from native_component_routes import Components
from native_parent_words import ZERO, present, xor
from packed_digit_runs import require
from vindex_dated_storage import _Sections, _packed, _rank, _write
from vindex_external_audit import mpt_join


MAGIC = b'VIroute1'


def guide(a, b, j, omitted):
    """An omitted representative is its own locator. Prefer it to a stored offset."""
    for x in (a, b):
        if x < j and omitted(x):
            return x
    return min(a, b, j)


def write(history, path, budget, *, anchors=None):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    j = history.branch_rows
    g = Components(history.pairs, (x-1 for x in history.root_ids))
    if anchors is None:
        anchors, distance, via = g.cover(budget)
    else:
        require(type(budget) is int and budget >= 0, 'invalid absolute recovery budget')
        anchors = set(anchors)
        _, distance, via = g.routes(anchors)
        require(all(distance[c] <= budget for c in g.demands), 'provided anchors miss a native terminal')
    paid = anchors | {j}
    representatives = {v for c,v in via.items() if c not in paid}
    held = bytearray(v not in g.public and v not in representatives for v in range(j))
    words = bytearray()
    for v, keep in enumerate(held):
        if keep:
            c = g.group[v]
            value = history.hashes[v]
            words.extend(value if c in paid else xor(value, history.hashes[via[c]]))
    require(len(words) == 32*(g.relative_words + len(anchors)), 'inconsistent absolute/relative word count')
    needed = {min(a,b) for a,b in history.pairs if min(a,b) < j <= max(a,b)}
    pending = list(g.demands - paid)
    live = set(pending)
    while pending:
        c = pending.pop()
        v = via[c]
        a,b = history.pairs[v]
        x = guide(a, b, j, representatives.__contains__)
        if x < j:
            needed.add(x)
            prev = g.group[x]
            if prev not in paid and prev not in live:
                live.add(prev)
                pending.append(prev)
    indirect = {x:via[g.group[x]] for x in needed if g.group[x] not in paid and x not in representatives}
    links = bytearray(j)
    for x in indirect:
        links[x] = 1
    sections = {'hold': _rank(held), 'words': (words, []), 'link': _rank(links),
                'target': _packed(indirect[x] for x in sorted(indirect))}
    disk = _write(path, MAGIC, [history.identity, j, budget], sections)
    return dict(bytes=sum(disk.values()), sections=disk, words=len(words)//32, relative_words=g.relative_words,
                landmarks=len(anchors), demand_groups=len(g.demands), provisioned_routes=len(live),
                indirect=len(indirect), worst=max((distance[c] for c in g.demands),default=0))


class Bank:
    def __init__(self, path, identity, public):
        self.table = _Sections(path, (MAGIC,), mapped=True, meter=False)
        actual, self.j, self.budget = self.table.config
        if actual != identity:
            self.table.close()
            raise ValueError('component routes belong to different native head history')
        self.public = public

    def close(self):
        self.table.close()

    def query(self, db):
        return Query(self, db)


class Query:
    def __init__(self, bank, db):
        self.bank = bank
        self.db = db
        self.holds = {}
        self.bases = {}
        self.work = Counter()

    def hold(self, x):
        if x not in self.holds:
            self.holds[x] = present(self.bank.table, 'hold', x)
        return self.holds[x]

    def delta(self, x):
        if x in self.bank.public:
            return self.bank.public[x]
        flag, n = self.hold(x)
        if not flag:
            return ZERO
        self.work['word_reads'] += 1
        return self.bank.table.digest('words', n-1)

    def omitted(self, x):
        return x not in self.bank.public and not self.hold(x)[0]

    def representative(self, x):
        if x == self.bank.j or x in self.bank.public:
            return self.bank.j
        if self.omitted(x):
            return x
        flag, n = present(self.bank.table, 'link', x)
        return self.bank.table.number('target', n-1) if flag else self.bank.j

    def absolute(self, x, primitive):
        dest = self.representative(x)
        j = self.bank.j
        current = dest
        gates = []
        while current != j and current not in self.bases:
            require(len(gates) < self.bank.budget, 'native component route exceeds charged hash budget')
            a,b = self.db._children(current)
            other = guide(a,b,j,self.omitted)
            gates.append((current,a,b))
            current = self.representative(other)
        base = ZERO if current == j else self.bases[current]
        for v,a,b in reversed(gates):
            site = self.db.meta.rank('branch_sites',v)-1
            test = self.db.meta.number('bits',site)
            left = primitive(a) if a >= j else xor(self.delta(a),base)
            right = primitive(b) if b >= j else xor(self.delta(b),base)
            base = mpt_join(test,left,right)
            self.bases[v] = base
            self.work['fresh_joins'] += 1
        return xor(self.delta(x), base)

    def side(self, x, peer, primitive):
        j = self.bank.j
        if x >= j:
            return primitive(x), False
        if peer < j:
            self.work['paired_frontiers'] += 1
            return xor(self.delta(x), self.delta(peer)), True
        self.work['absolute_frontiers'] += 1
        return self.absolute(x, primitive), False
