"""Check synchronous hash-only batch closure, selective reads and the amortized workload."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_compact_balance import append_head
from check_vindex_history import rejected
from hash_replay_batch import ABSENT, EMPTY, Closing, Event, open_slot, update
from hash_replay_directory import Directory, Layout


def single_table():
    values = [sha256(bytes([i])).digest() for i in range(5)]
    first = Event(0,ABSENT,values[0])
    state = update(4,EMPTY,first,Closing(((0,ABSENT),),(),(0,)))
    second = Event(1,ABSENT,values[1])
    state = update(4,state,second,Closing(((0,values[0]),(1,ABSENT)),(),(1,)))
    base = ((0,values[0]),(1,values[1]))
    pending = Event(0,values[2],values[3])
    current = update(4,state,pending,None)
    assert open_slot(4,current,1,base,(pending,)) == values[1]
    rejected(open_slot,4,current,0,base,(pending,))
    rejected(open_slot,4,current,1,base,())
    next_event = Event(1,values[1],values[4])
    rejected(update,4,current,next_event,Closing(base,(pending,),(0,1)))
    good = Event(0,values[0],values[3])
    current = update(4,state,good,None)
    rejected(update,4,current,next_event,Closing(base,(good,),(1,1)))
    checked = update(4,current,next_event,Closing(base,(good,),(0,1)))
    assert open_slot(4,checked,0,((0,values[3]),(1,values[4])),()) == values[3]


def trial(width,bits,keys):
    layout = Layout(width,bits)
    directory, heads = Directory(layout),{}
    visits = closing_units = peak = reads = 0
    rng = Random(229)
    for n,key in enumerate(keys,1):
        head = append_head(heads.get(key),key,n)
        root = directory.root
        hints,old = directory.put(key,head)
        assert old == heads.get(key)
        heads[key] = head
        assert layout.rewrite(root,key,hints,head)[0] == directory.root
        visits += len(hints)
        work = sum(len(frame.closing.union)+len(frame.closing.events)+1
                   for frame in hints if frame.closing is not None)
        closing_units += work
        peak = max(peak,work)
        assert work <= 3*(1<<bits)*len(hints)
        if n <= 15 or n % 17 == 0:
            for q in (key,0,rng.choice(list(heads)),rng.getrandbits(width)):
                proof = directory.open(q)
                assert layout.open(directory.root,q,proof) == heads.get(q)
                reads += 1
    assert closing_units <= 3*visits
    entries = sum(len(row.children.slots) for row in directory.rows.values())
    auxiliary = sum(len(row.base)+len(row.pending) for row in directory.rows.values())
    assert len(directory.rows) <= max(1,len(heads)) and entries <= 2*len(heads)
    assert auxiliary <= 2*entries
    key = keys[-1]
    evidence = directory.open(key)
    rejected(layout.open,directory.root,key,evidence[:-1])
    rejected(layout.open,directory.root,key,evidence[:-1]+(replace(evidence[-1],child=None),))
    return dict(visits=visits,closing_units=closing_units,peak_closing_units=peak,
                reads=reads,distinct=len(heads),branch_nodes=len(directory.rows),auxiliary_rows=auxiliary)


def backwards():
    rng = Random(9438)
    layout = Layout(16,3)
    directory = Directory(layout)
    seeded = [0,1,2,3,4,8,1<<5,1<<7,1<<10,1<<14,65535]
    keys = seeded + [rng.choice(seeded) for _ in range(113)]
    heads,trace = {},[]
    for n,key in enumerate(keys,1):
        head = append_head(heads.get(key),key,n)
        root = directory.root
        hints,_ = directory.put(key,head)
        heads[key] = head
        trace.append((root,key,hints,head))
    checked = 0
    for q in [*seeded,5,9,32768]:
        proof = directory.open(q)
        for before,key,hints,head in reversed(trace):
            proof = layout.rewind(before,key,hints,head,q,proof)
            checked += 1
        assert layout.open(EMPTY.seal(),q,proof) is None
    return checked


def simultaneous_closures(bits,depth):
    arity = 1<<bits
    layout = Layout(bits*depth,bits)
    directory = Directory(layout)
    heads = {}
    ordinal = 0
    def put(k):
        nonlocal ordinal
        ordinal += 1
        head = append_head(heads.get(k),k,ordinal)
        heads[k] = head
        return directory.put(k,head)[0]
    put(0)
    for level in range(depth):
        for j in range(1,arity):
            put(j << (bits*(depth-1-level)))
    for level in reversed(range(depth)):
        side = 1 << (bits*(depth-1-level))
        row = directory.rows[level,0]
        visits = 0
        while (row.header.occupied,row.header.pending) != (arity,arity-1):
            put(side)
            visits += 1
            assert visits <= 2*arity
    evidence = directory.open(0)
    assert layout.open(directory.root,0,evidence) == heads[0]
    assert sum(len(row.base)+len(row.events) for row in evidence) == depth*(2*arity-1)
    hints = put(0)
    assert len(hints) == depth and all(len(h.closing.union) == arity and
                                      len(h.closing.events) == arity-1 for h in hints)
    return dict(radix=arity,depth=depth,keys=len(heads),records=ordinal,
                queried_base_and_tail_rows=depth*(2*arity-1),closing_units=2*arity*depth)


if __name__ == "__main__":
    single_table()
    print("backward transports",backwards())
    for b in (1,2,3,4):
        print("simultaneous closes",simultaneous_closures(b,6))
    rng = Random(6491)
    for width,bits in ((8,1),(14,3),(32,4),(256,8)):
        keys = [rng.getrandbits(width) for _ in range(400)]
        keys += [1<<i for i in range(0,width,max(1,width//16))]
        keys += [rng.choice(keys[:100]) for _ in range(512)]
        print(width,bits,trial(width,bits,keys))
