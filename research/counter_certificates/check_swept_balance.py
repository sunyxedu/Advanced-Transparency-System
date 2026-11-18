"""Reconstruct bounded local balance equations and child-state paths at real stopping cuts."""

from collections import Counter
from dataclasses import dataclass
from random import Random

from check_compact_balance import append_head
from swept_balance_radix import Directory, Hints, Layout
from swept_balance_archive import Directory as CompactArchive


@dataclass(frozen=True)
class Event:
    ordinal: int
    key: int
    before: tuple
    after: tuple
    audit: tuple


def append(directory,key,head):
    before = directory.root
    hints, after = directory.put(key,head)
    return Event(head.last,key,(before,*hints.children),after,hints.audit)


def recover(layout,root,key,tables,events,stats):
    terminal = layout.open(root,key,tables)
    digits = layout.shifts(key)
    ordered = events
    for level, selected in enumerate(digits):
        state, frozen = None, {}
        snapshots = [(0,{})]
        for i,event in enumerate(ordered):
            assert event.before[level] == state
            phase = (state.serial if state else 0) % layout.arity
            assert phase == i % layout.arity
            value = event.audit[level]
            if value is not None:
                frozen[phase] = value
            state = event.after[level]
            if phase == layout.arity-1:
                start = i+1-layout.arity
                balance = layout.group.zero
                for j,v in frozen.items():
                    balance = layout.group.add(balance,layout.contribution(level,j,v))
                assert balance == (ordered[start-1].after[level].balance if start else layout.group.zero)
                if start:
                    snapshots.append((start,frozen))
                frozen = {}
        final = dict(tables[level]) if level < len(tables) else {}
        snapshots.append((len(ordered),final))
        children = []
        for (start,initial),(stop,last) in zip(snapshots,snapshots[1:]):
            segment = ordered[start:stop]
            assert len(segment) <= 2*layout.arity-1
            produced = Counter((j,initial.get(j)) for j in range(layout.arity))
            consumed = Counter((j,last.get(j)) for j in range(layout.arity))
            outgoing = {}
            for event in segment:
                j = layout.slot(event.key,level)
                old,new = event.before[level+1],event.after[level+1]
                produced[j,new] += 1
                consumed[j,old] += 1
                if j == selected:
                    assert old not in outgoing
                    outgoing[old] = event
            assert produced == consumed
            stats["intervals"] += 1
            stats["longest_interval"] = max(stats["longest_interval"],len(segment))
            stats["largest_two_sides"] = max(stats["largest_two_sides"],2*sum(produced.values()))
            assert 2*sum(produced.values()) <= 6*layout.arity
            value = initial.get(selected)
            while value in outgoing:
                event = outgoing.pop(value)
                children.append(event)
                value = event.after[level+1]
            assert not outgoing and value == last.get(selected)
        if any(a.ordinal > b.ordinal for a,b in zip(children,children[1:])):
            stats["nonchronological_interior_paths"] += 1
        ordered = children
    positions = [e.ordinal for e in ordered]
    assert positions == sorted(e.ordinal for e in events if e.key == key)
    assert (ordered[-1].after[-1] if ordered else None) == terminal


def normal_stream(bits):
    layout = Layout(8,bits)
    archive = Directory(layout)
    rng = Random(4140+bits)
    events, heads, stats = [], {}, Counter()
    for t in range(1,1146):
        key = rng.choice([0,1,2,rng.randrange(256)])
        head = append_head(heads.get(key),key,t)
        heads[key] = head
        events.append(append(archive,key,head))
        if t <= 19 or t % 113 == 0 or t % (81*layout.arity) == 2*layout.arity-1:
            for q in (key,0,2,197,255):
                tables = archive.open(q)
                assert layout.open(archive.root,q,tables) == heads.get(q)
                recover(layout,archive.root,q,tables,events,stats)
    assert stats["longest_interval"] == 2*layout.arity-1
    return dict(stats)


def reordered_child():
    layout = Layout(2,1)
    scratch = Directory(layout)
    second = append(scratch,1,append_head(None,1,2))
    first = append(scratch,0,append_head(None,0,1))
    root, events = None,[]
    for e in (first,second):
        hints = Hints(e.before[1:],(None,*e.audit[1:]))
        after = layout.update_states(root,e.key,hints,e.after[-1])
        events.append(Event(e.ordinal,e.key,(root,*hints.children),after,hints.audit))
        root = after[0]
    assert root == scratch.root
    stats = Counter()
    for q in range(4):
        recover(layout,root,q,scratch.open(q),events,stats)
    assert stats["nonchronological_interior_paths"] > 0
    return dict(stats)


def check_compressed_storage():
    rng, checks, max_nodes = Random(2477),0,0
    for width,bits in ((16,2),(23,4),(32,3),(256,8)):
        layout = Layout(width,bits)
        dense, sparse, heads = Directory(layout),CompactArchive(layout),{}
        # Split unary edges before and after their aligned frozen boundaries.
        run = [0]*(layout.arity+2) + [1,1<<(width-1),2] + [0]*(layout.arity+3)
        pool = [0,1,2,(1<<width)-1] + [1<<rng.randrange(width) for _ in range(15)]
        run += [rng.choice(pool) for _ in range(100)]
        for n,key in enumerate(run,1):
            head = append_head(heads.get(key),key,n)
            assert dense.put(key,head) == sparse.put(key,head)
            heads[key] = head
            assert dense.root == sparse.root
            if n < 12 or n % 11 == 0 or n in (layout.arity,layout.arity+3,len(run)):
                for q in (key,0,1,rng.getrandbits(width)):
                    table = sparse.open(q)
                    assert table == dense.open(q)
                    assert layout.open(sparse.root,q,table) == heads.get(q)
                    checks += 1
        nodes = [sparse.top]
        total = 0
        while nodes:
            node = nodes.pop()
            total += 1
            if node.children:
                nodes.extend(edge.node for edge in node.children.edges)
        assert total <= 2*len(heads)
        max_nodes = max(max_nodes,total)
    return checks,max_nodes


if __name__ == "__main__":
    for b in (1,2,3,4):
        print("radix",1<<b,normal_stream(b))
    print("reordered",reordered_child())
    print("two-version compressed archive",check_compressed_storage())
