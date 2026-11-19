"""Compare every small spliced window to individual inserts and to a complete routed history."""

from dataclasses import replace
from hashlib import sha256
from random import Random

import compact_packet_directory as comp
import packet_directory as pd
import packet_runs as runs
import packet_splice as splice
from check_vindex_history import rejected


def row(i):
    return runs.Row((17*i+3)%19,i,sha256(i.to_bytes(4,"big")).digest())


def check(shape):
    # Rebuild independent start archives so the literal one-row carry is an independent control.
    pairs = largest = 0
    for size in range(shape.limit-1):
        for count in range(1,shape.limit-size):
            a,b = runs.Archive(shape),runs.Archive(shape)
            for i in range(size):
                a.add(row(i))
                b.add(row(i))
            initial = a.state
            fragment = sorted((row(i) for i in range(size,size+count)),key=lambda v:v.order)
            witness = splice.add(a,fragment)
            for v in fragment:
                b.add(v)
            assert splice.verify(shape,initial,fragment,witness)==a.state==b.state
            assert [u.rows for u in a.runs]==[u.rows for u in b.runs]
            if witness is not None:
                opened = sum(map(len,witness.consumed))
                assert opened < shape.limit//shape.bases[-1]
                largest = max(largest,opened)
                rejected(splice.verify,shape,initial,fragment,replace(witness,rest=bytes(32)))
            pairs += 1
    return pairs,largest


def directory():
    p = pd.Profile(64,2,runs.Geometry.make((2,2,4)),True,True,True)
    fast,reference = comp.Archive(p),comp.Archive(replace(p,splice=False))
    index,old_words,new_words = 0,0,0
    rng = Random(4227)
    def disclosures(call):
        if type(call.body) is pd.Terminal:
            return 0
        here = sum(sum(len(rows) for rows in w.consumed) for w in call.body.carries if w is not None)
        return here+(disclosures(call.body.child) if call.body.child else 0)
    for n in (1,5,16,9,8,2,15)*10:
        data=[]
        for _ in range(n):
            k = rng.choice((0,1,2,3,4,5,7,1<<50, rng.getrandbits(64)))
            data.append(runs.Row(k,index,sha256(index.to_bytes(4,"big")).digest()))
            index+=1
        before = fast.state
        order,call = fast.add_block(data)
        assert comp.update_block(p,before,data,order,call)==fast.state
        other_order,other = reference.add_block(data)
        assert order==other_order and reference.state==fast.state
        new_words += disclosures(call)
        old_words += disclosures(other)
        for q in (0,1,2,5,data[0].key,12345):
            witness = fast.open(q,0,index,False)
            assert witness==reference.open(q,0,index,False)
            assert comp.read(p,fast.state,index,q,0,index,False,witness)==comp.read(
                reference.profile,reference.state,index,q,0,index,False,witness)
    assert new_words < old_words
    return dict(rows=index,old_carry_row_disclosures=old_words,spliced_carry_row_disclosures=new_words)


if __name__=="__main__":
    for bases in ((4,4),(2,2,2,2),(2,3,4),(3,2,3)):
        print("radices, checked fragments, maximum old rows",bases,check(runs.Geometry.make(bases)))
    print(directory())
