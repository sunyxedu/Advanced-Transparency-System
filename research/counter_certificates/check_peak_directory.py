"""Cross-check indexed peak tables after stops, carries, compressed splits and closures."""

from dataclasses import replace
from hashlib import sha256
from random import Random

from check_compact_balance import append_head
from check_vindex_history import rejected
from compact_balance_radix import Leaf
from hash_replay_batch import ABSENT, Event
from peak_directory import Directory, Layout, Row
from peak_endpoints import leaf
from peak_table import merge_one, point, verify_point


def history(width,bits,count):
    rng = Random(width*801+bits)
    layout = Layout(width,bits)
    directory,heads = Directory(layout),{}
    keys = [0,1,(1<<width)-1]+[1<<i for i in range(0,width,max(1,width//16))]
    keys += [rng.getrandbits(width) for _ in range(count//4)]
    queries = carries = closures = 0
    for n in range(1,count+1):
        k = rng.choice(keys)
        h = append_head(heads.get(k),k,n)
        before = directory.root
        path,old = directory.put(k,h)
        assert old == heads.get(k) and layout.rewrite(before,k,path,h)[0] == directory.root
        heads[k] = h
        for f in path:
            if hasattr(f.closing,"proofs"):
                carries += len(f.closing.proofs)
            else:
                closures += 1
        if n < 12 or n%11 == 0 or n == count:
            for q in set([0,1,k,rng.choice(keys),rng.getrandbits(width)]):
                evidence = directory.open(q)
                assert layout.open(directory.root,q,evidence)==heads.get(q)
                queries += 1
            evidence = directory.open(k)
            rejected(layout.open,directory.root,k,evidence[:-1])
            rejected(layout.open,directory.root,k,evidence[:-1]+(replace(evidence[-1],child=None),))
    return width,bits,count,queries,carries,closures


def selective_reads():
    layout = Layout(8,8)
    h = append_head(None,0,1)
    entries = [(i,Leaf(i,h)) for i in range(8)]
    row = Row(layout,entries)
    a,b = 0,1
    base_a = layout.child_hash(entries[a][1])
    e = Event(a,ABSENT,sha256(b"different").digest())
    proof = row.forest.carry(a)
    after = merge_one(256,row.header,e,proof)
    row.forest.append(leaf(e,256))
    # An unrelated query remains checkable before the defective slot closes.
    value = layout.child_hash(entries[b][1])
    verify_point(256,after,b,value,point(after,row.tree,row.forest,b,value))
    rejected(verify_point,256,after,a,e.new,point(after,row.tree,row.forest,a,e.new))
    rejected(verify_point,256,after,a,base_a,point(after,row.tree,row.forest,a,base_a))


if __name__ == "__main__":
    selective_reads()
    for w,b in ((5,1),(11,3),(32,4),(256,8)):
        print("width, digit, updates, reads, temporal joins, closes",history(w,b,1001))
