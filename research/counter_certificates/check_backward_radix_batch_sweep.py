"""Check every individual historical row, retained live owner and root-only sorted sweep against the original writer."""

from random import Random

from backward_radix_batch_sweep import SweepWriter,verify_sweep
from backward_radix_batch_transition import prove_frontier
from backward_radix_rows import ZERO,Writer
from backward_radix_transition import LiveWriter
from check_backward_radix_frame import refuses
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode


def run():
    rng=Random(15184)
    batches=rows=rejects=0
    for k in (1,2,4,64):
        genesis=TreeHash.leaf(b'base')
        writer=SweepWriter(k,genesis)
        original=LiveWriter(k)
        original.append(0,genesis)
        bodies={0:genesis}
        for e in range(65):
            old=original.last
            n=old.slots
            fresh=(0 if e%5==1 else (max(1,n//2) if n<500 and e in (1,4,8,16,25,31,38) else rng.randint(0,5)))
            live=sorted(rng.sample(range(n),rng.randrange(min(40,n)+1))) if e%7 else list(range(n))
            slots=live+list(range(n,n+fresh))
            if e%13==9:slots=[]
            changes={s:(bodies.get(s),TreeHash.leaf(str((s,e)).encode())) for s in slots}
            same=writer.proof(changes)
            assert same==prove_frontier(original,changes)
            cold,inter,work=verify_sweep(old.seq,old.slots,old.root,changes,k,decode(encode(same)),return_rows=True)
            actual,_=writer.publish([(s,changes[s][1]) for s in reversed(slots)])
            for s in slots:
                bodies[s]=changes[s][1]
                original.append(s,bodies[s])
            assert actual==original.last and cold==(actual.seq,actual.slots,actual.root)
            assert inter==original.bank[old.seq:]==writer.bank[old.seq:]
            assert original.owners==writer.owners and original.active.keys()==writer.active.keys()
            assert all(a.tree==writer.tables[key].tree and a.ids==writer.tables[key].ids
                       for key,a in original.tables.items())
            if changes:
                refuses(verify_sweep,old.seq,old.slots,ZERO,changes,k,same)
                rejects+=1
            batches+=1;rows+=len(inter)
    print(batches,"original release sweeps,",rows,"exact intermediate rows and complete live tables,",rejects,"wrong old roots rejected")


if __name__=='__main__':run()
