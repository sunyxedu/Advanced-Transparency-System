"""Rebuild compressed tables independently and check accepted reads in a free abelian group."""

from collections import Counter
import argparse
from hashlib import sha256
from itertools import product
from random import Random

from balance_radix import Head
from compact_balance_radix import Directory, Fork, Layout, Leaf


def append_head(old, key, ordinal):
    assert old is None or old.last < ordinal
    digest = old.posting if old else bytes(32)
    raw = key.to_bytes(32, "big") + ordinal.to_bytes(8, "big")
    return Head(ordinal, 1+(old.count if old else 0), sha256(digest+raw).digest())


def static_tables(layout, heads):
    rows = {}
    def build(level, keys):
        slots = {}
        for key in keys:
            slots.setdefault(layout.slot(key, level), []).append(key)
        table, root = [], layout.group.zero
        for j, entries in sorted(slots.items()):
            representative = entries[0]
            if len(entries) == 1:
                desc = Leaf(representative, heads[representative])
            else:
                fork = level+1
                while len({layout.slot(k, fork) for k in entries}) == 1:
                    fork += 1
                desc = Fork(fork, layout.prefix(representative, fork), build(fork, entries))
            root = layout.group.add(root, layout.contribution(level, j, desc))
            table.append((j, desc))
        rows[level,layout.prefix(keys[0],level) if keys else 0] = tuple(table)
        return root
    return build(0, list(heads)), rows


def check_archive(group=None):
    rng, checks = Random(1441), 0
    for width, bits in [(4,1), (7,3), (32,8), (256,5), (256,8)]:
        layout = Layout(width,bits,group)
        directory, heads = Directory(layout), {}
        pool = [rng.getrandbits(width) for _ in range(24)] + [0,1,(1<<width)-1]
        pool += [1<<i for i in range(0,width,max(1,width//12))]
        for n in range(1,72):
            key = rng.choice(pool)
            head = append_head(heads.get(key),key,n)
            before = directory.state
            hints, old = directory.put(key,head)
            assert old == heads.get(key)
            assert layout.rewrite(before,key,hints,head)[0] == directory.state
            heads[key] = head
            root, rows = static_tables(layout,heads)
            assert root == directory.state
            assert len(directory.rows) <= max(1,len(heads))
            assert set(rows) == set(directory.rows)
            for address, row in directory.rows.items():
                assert tuple(zip(row.slots,row.edges)) == rows[address]
            for q in pool+[rng.getrandbits(width)]:
                assert layout.open(root,q,directory.open(q)) == heads.get(q)
                checks += 1
    return checks


class FormalGroup:
    """Intern exact signed integer coefficient vectors; distinct formal sums never collide."""
    zero = bytes(16)

    def __init__(self):
        self.values = {self.zero: ()}
        self.ids = {(): self.zero}
        self.tokens = {}

    def check(self,value):
        assert value in self.values

    def intern(self,coefficients):
        key = tuple(sorted((j,n) for j,n in coefficients.items() if n))
        if key not in self.ids:
            ident = len(self.ids).to_bytes(16,"big")
            self.ids[key] = ident
            self.values[ident] = key
        return self.ids[key]

    def token(self,message):
        atom = self.tokens.setdefault(message,len(self.tokens))
        return self.intern({atom:1})

    def add(self,a,b):
        v = Counter(dict(self.values[a]))
        v.update(dict(self.values[b]))
        return self.intern(v)

    def subtract(self,a,b):
        v = Counter(dict(self.values[a]))
        v.subtract(dict(self.values[b]))
        return self.intern(v)


class FormalLayout(Layout):
    def __init__(self,width,bits):
        super().__init__(width,bits,FormalGroup())
        self.atoms = {}

    def token(self,level,slot,child):
        value = super().token(level,slot,child)
        atom, = self.group.values[value]
        self.atoms[atom[0]] = level,slot,child
        return value

    def possible_table(self,level,state):
        positives, defaults = {}, set()
        for atom, coefficient in self.group.values[state]:
            h, j, child = self.atoms[atom]
            if h != level:
                return None
            if child is None and coefficient == -1:
                defaults.add(j)
            elif child is not None and coefficient == 1 and j not in positives:
                positives[j] = child
            else:
                return None
        return tuple(sorted(positives.items())) if defaults == set(positives) else None

    def any_opening(self,root,key):
        state, level, proof = root, 0, []
        while state != self.group.zero:
            table = self.possible_table(level,state)
            if table is None:
                return False,None
            proof.append(table)
            child = dict(table).get(self.slot(key,level))
            if not self.descends(child,key):
                break
            level, state = child.level, child.state
        try:
            return True,self.open(root,key,tuple(proof))
        except ValueError:
            return False,None


def check_untrusted_hints():
    layout = FormalLayout(3,1)
    opened = unavailable = traces = 0
    for sequence in product((0,1,2,4),repeat=3):
        honest = Directory(layout)
        reference = {}
        states = {layout.group.zero}
        for n, key in enumerate(sequence,1):
            old_head = reference.get(key)
            next_head = append_head(old_head,key,n)
            honest_path, _ = honest._walk(key,False)
            # Include genuine compressed hints, an alleged absent path, a different
            # leaf, a stale same-key head, and arbitrary well-scoped branch reads.
            hints = {(None,), honest_path}
            alternate = key ^ 1
            hints.add((Leaf(alternate,append_head(None,alternate,1)),))
            if n > 1:
                hints.add((Leaf(key,append_head(None,key,1)),))
            for level in (1,2):
                base = layout.prefix(key,level)
                for state in (layout.group.zero,honest.state):
                    hints.add((Fork(level,base,state),None))
                    if old_head:
                        hints.add((Fork(level,base,state),Leaf(key,old_head)))
            candidates = set()
            for path in hints:
                stop = path[-1]
                old = stop.head if type(stop) is Leaf and stop.key == key else None
                updated = append_head(old,key,n)
                for prior in states:
                    candidates.add(layout.rewrite(prior,key,path,updated)[0])
                    traces += 1
            honest.put(key,next_head)
            reference[key] = next_head
            assert honest.state in candidates
            states = candidates
            for candidate in states:
                for q in range(8):
                    accepted, result = layout.any_opening(candidate,q)
                    if accepted:
                        assert result == reference.get(q)
                        opened += 1
                    else:
                        unavailable += 1
    assert opened and unavailable
    return traces,opened,unavailable


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--ristretto",action="store_true")
    args = parser.parse_args()
    print("independent compressed-table queries",check_archive())
    print("formal transitions, accepted and unavailable openings",check_untrusted_hints())
    if args.ristretto:
        from balance_ristretto import Ristretto
        print("Ristretto compressed-table queries",check_archive(Ristretto()))
