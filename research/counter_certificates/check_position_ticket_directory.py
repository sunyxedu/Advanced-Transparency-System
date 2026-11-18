"""Exercise every stopped snapshot phase, checked first values and exact predecessors."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_compact_balance import append_head
from check_vindex_history import rejected
from compact_balance_radix import Leaf
from hash_replay_batch import Event
from local_position_tape import Archive
from position_ticket_directory import Directory, Layout, Row, next_cut
from position_ticket_table import Audit, sweep, update, verify_point


def digest(i):
    return sha256(i.to_bytes(8, "big")).digest()


def check_routes(width, bits, count):
    rng = Random(width * 617 + bits)
    layout = Layout(width, bits)
    directory, heads = Directory(layout), {}
    keys = [0, 1, (1 << width)-1] + [1 << j for j in range(0,width,max(1,width//12))]
    keys.extend(rng.getrandbits(width) for _ in range(count//6))
    reads = audits = previous = 0
    pinned = []
    for n in range(1,count+1):
        key = rng.choice(keys) if n % 5 else 1
        before = directory.root
        head = append_head(heads.get(key),key,n)
        hints, old = directory.put(key,head)
        assert old == heads.get(key) and layout.rewrite(before,key,hints,head)[0] == directory.root
        heads[key] = head
        audits += sum(h.closing.audit is not None for h in hints)
        previous += sum(h.closing.previous is not None for h in hints)
        for q in {key, rng.choice(keys), rng.getrandbits(width)}:
            proof = directory.open(q)
            assert layout.open(directory.root,q,proof) == heads.get(q)
            reads += 1
            if n % 37 == 0:
                pinned.append((directory.root,q,proof,heads.get(q)))
        if n % 23 == 0:
            proof = directory.open(key)
            rejected(layout.open,directory.root,key,proof[:-1] + (replace(proof[-1],child=None),))
            rejected(layout.open,directory.root,key,proof[:-1])
    for root, key, proof, answer in pinned:
        assert layout.open(root,key,proof) == answer
    return dict(width=width,bits=bits,updates=count,reads=reads,earlier_openings=len(pinned),
                audited_slots=audits,previous_positions=previous)


def hot_slot():
    layout = Layout(8,8)
    entries = [(i,Leaf(i,append_head(None,i,i+1))) for i in range(48)]
    row = Row(layout,entries)
    counts = []
    for n in range(1,201):
        slot = 3
        old = row.children.get(slot)
        child = Leaf(slot,append_head(old.head,slot,48+n))
        event = Event(slot,layout.child_hash(old),layout.child_hash(child))
        witness = row.closing(slot)
        if witness.previous is not None:
            wrong = replace(witness.previous,first=digest(1000+n))
            rejected(update,256,row.header,event,replace(witness,previous=wrong))
            rejected(update,256,row.header,replace(event,old=digest(2000+n)),witness)
        if witness.audit is not None:
            audit = witness.audit
            rejected(update,256,row.header,event,replace(witness,audit=replace(audit,slot=(audit.slot+1)%48)))
            if audit.changed_proof is not None:
                wrong = replace(audit,changed_value=digest(3000+n))
                rejected(update,256,row.header,event,replace(witness,audit=wrong))
        header = update(256,row.header,event,witness)
        row.install(event,child,header)
        point = row.read(slot,child).proof
        verify_point(256,header,slot,event.new,point)
        rejected(verify_point,256,header,slot,event.old,point)
        counts.append(sum(p is not None for p in (point.base,point.frozen,point.active)))
        if n > 48:
            assert witness.audit.slot == (n-1) % 48
    assert max(counts) == 3


def checked_first_and_snapshot():
    layout = Layout(4,4)
    entries = [(i,Leaf(i,append_head(None,i,i+1))) for i in range(4)]
    row = Row(layout,entries)
    slot = 0
    for n in range(4):
        old = row.children.get(slot)
        child = Leaf(slot,append_head(old.head,slot,n+5))
        event = Event(slot,layout.child_hash(old),layout.child_hash(child))
        rejected(update,16,row.header,replace(event,old=digest(700)),row.closing(slot))
        header = update(16,row.header,event,row.closing(slot))
        row.install(event,child,header)
        point = row.read(slot,child).proof
        verify_point(16,header,slot,event.new,point)
        rejected(verify_point,16,header,slot,event.old,point)
        untouched = entries[1][1]
        verify_point(16,header,1,layout.child_hash(untouched),row.read(1,untouched).proof)
    assert row.header.frozen is not None
    honest = row.closing(1).audit
    rejected(sweep,16,row.header,replace(honest,old_value=digest(700)),None)
    # A false copy of an untouched slot does not enter a frozen position proof.
    # Closing both builders must still detect it.
    before, after, header = Archive(), Archive(), row.header
    for j in range(4):
        changed = honest.changed_value if j == 0 else None
        old = digest(700) if j == 1 else layout.child_hash(entries[j][1])
        audit = Audit(j,before.state,after.state,old,changed,honest.changed_proof if j==0 else None,
                      next_cut(before),next_cut(after))
        if j == 3:
            rejected(sweep,16,header,audit,None)
            return
        bitmap, base, frozen = sweep(16,header,audit,None)
        before.append(old)
        after.append(old if changed is None else changed)
        header = replace(header,bitmap=bitmap,base=base,frozen=frozen)


if __name__ == "__main__":
    checked_first_and_snapshot()
    hot_slot()
    for w,b in ((5,1),(11,3),(32,4),(256,8)):
        print(check_routes(w,b,613))
