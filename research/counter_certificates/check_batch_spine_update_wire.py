"""Recreate the exact uncompressed verifier inputs, including initial virtual levels and simultaneous sibling hits."""

from copy import deepcopy
from random import Random

import batch_spine_transition as bridge
import batch_spine_update_wire as wire
from batch_spine_hashes import NIL
from batch_spine_history import History
from check_backward_radix_frame import refuses
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode,encode


def main():
    rng=Random(92471)
    checks=bad=0
    for profile in (1,2,9):
        for genesis in (None,TreeHash.leaf(b'initial')):
            history=History(profile,genesis)
            values={} if genesis is None else {0:genesis}
            for i in range(105):
                head=history.heads[-1]
                slots=sorted([*rng.sample(range(head.slots),rng.randrange(min(16,head.slots)+1)),
                              *range(head.slots,head.slots+rng.randrange(7 if i%7 else 24))])
                if i%11==0:slots=[]
                changes={s:(values.get(s),TreeHash.leaf(str((i,s)).encode())) for s in slots}
                new={s:v for s,(_,v) in changes.items()}
                packet=bridge.make(history,head.epoch,new)
                encoded=decode(encode(wire.pack(head,changes,packet)))
                decoded=wire.unpack(head,changes,encoded)
                assert decoded==packet
                for j in range(3):
                    corrupt=deepcopy(encoded);corrupt[j]+=b"!"
                    refuses(wire.unpack,head,changes,corrupt);bad+=1
                actual,old,_=bridge.verify(head,new,decoded)
                assert all(old[s]==v[0] for s,v in changes.items())
                direct=decode(encode(wire.compact_transition(head,changes,packet)))
                assert actual==wire.apply_transition(head,changes,direct)==history.publish(new)
                for j in range(3):
                    corrupt=deepcopy(direct);corrupt[j]+=b"!"
                    refuses(wire.apply_transition,head,changes,corrupt);bad+=1
                values.update(new);checks+=1
    print(checks,"exact root-only expansions and public transitions,",bad,"alterations rejected")


if __name__=='__main__':main()
