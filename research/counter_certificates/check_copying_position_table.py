"""Compare two-generation vector and spatial updates with a plain map at every stopped state."""

from dataclasses import replace
from hashlib import sha256
from itertools import product
from random import Random
from unittest.mock import patch

from check_compact_balance import append_head
from check_vindex_history import rejected
from copying_position_directory import Directory, Layout
from copying_position_table import Generation, Table, update, verify_point
from hash_replay_batch import ABSENT, Event


def digest(i):
    return sha256(i.to_bytes(8,"big")).digest()


def exercise(arity, slots):
    table, values = Table(arity), {}
    copies = rotations = maximum = 0
    for tick,slot in enumerate(slots,1):
        before = table.header
        value = digest(tick)
        last,witness = table.write(slot,value,proof=True)
        event = Event(slot,values.get(slot,ABSENT),value)
        assert last == event.old and update(arity,before,event,witness) == table.header
        rejected(update,arity,before,replace(event,old=digest(1_000_000+tick)),witness)
        values[slot] = value
        if witness.copying is not None:
            copies += 1
            rejected(update,arity,before,event,replace(witness,copied_value=digest(2_000_000+tick)))
        rotations += int(before.remaining == 1)
        assert table.old.belt.manager.maximum_joins <= 5 and table.active.belt.manager.maximum_joins <= 5
        assert len(table.old.values)+len(table.active.values) <= 2*len(values)
        for i in range(arity):
            v,p = table.get(i,proof=True)
            assert v == values.get(i,ABSENT)
            verify_point(arity,table.header,i,v,p)
            rejected(verify_point,arity,table.header,i,digest(3_000_000+tick),p)
            if p is not None:
                maximum = max(maximum,len(p.path))
    return copies,rotations,maximum


def spatial(width,bits,steps):
    layout = Layout(width,bits)
    checked, ordinary = Directory(layout), Directory(layout)
    rng = Random(width*653+bits)
    keys = [0,1,(1 << width)-1,*(1 << i for i in range(0,width,max(1,width//12)))]
    keys.extend(rng.getrandbits(width) for _ in range(steps//5))
    heads,pins = {},[]
    reads = 0
    for i in range(1,steps+1):
        key = rng.choice(keys) if i % 5 else 1
        head = append_head(heads.get(key),key,i)
        old = checked.root
        path,prev = checked.put(key,head,proof=True)
        with patch.object(Generation,"open",side_effect=AssertionError("stateful write read a Merkle path")):
            no_paths,other_prev = ordinary.put(key,head)
        assert prev == other_prev == heads.get(key) and not no_paths
        assert layout.rewrite(old,key,path,head)[0] == checked.root == ordinary.root
        heads[key] = head
        for query in {key,rng.getrandbits(width),rng.choice(keys)}:
            evidence = ordinary.open(query)
            assert layout.open(checked.root,query,evidence) == heads.get(query)
            reads += 1
            if i % 23 == 0:
                pins.append((checked.root,query,evidence,heads.get(query)))
    for root,key,evidence,answer in pins:
        assert layout.open(root,key,evidence) == answer
    return dict(bits=bits,width=width,updates=steps,reads=reads,old_openings=len(pins))


if __name__ == "__main__":
    streams = 0
    for arity,length in ((1,9),(2,8),(4,5)):
        for seq in product(range(arity),repeat=length):
            exercise(arity,seq)
            streams += 1
    print("exhaustive update streams",streams)
    print("copies, rotations, maximum path",exercise(32,(*range(32),*([3]*384))))
    for w,b in ((11,3),(32,4),(256,8)):
        print(spatial(w,b,347))
