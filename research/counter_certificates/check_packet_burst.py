"""Realize the simultaneous compressed-tree dispatch bound with a single new original row."""

from hashlib import sha256

import compact_packet_directory as comp
import packet_directory as pd
import packet_runs as runs


def tree_size(call):
    if call is None:
        return 0
    if type(call.body) is pd.Terminal:
        return 1
    return 1+sum(tree_size(child) for _,child in call.body.dispatches)


def check(height,bases):
    profile = pd.Profile(height,1,runs.Geometry.make(bases))
    store = comp.Archive(profile)
    keys = 1 << height
    packet = profile.geometry.limit
    last,previous = 0,0
    for i in range(keys*packet):
        key = int(format(i%keys,f"0{height}b")[::-1],2)
        row = runs.Row(key,i,sha256(i.to_bytes(8,"big")).digest())
        before = store.state
        call = store.add(row)
        assert comp.update(profile,before,row,call) == store.state
        previous,last = last,tree_size(call.batch)
        occupied = len(store.pages)+len(store.postings)
        assert last <= occupied <= max(0,2*((i+1)//packet)-1)
        assert all(sum(q.state.size for q in node.queues.values())%packet==0
                   for node in store.pages.values())
    assert previous==0 and last==2*keys-1
    assert len(store.postings)==keys and all(len(p.positions)==packet for p in store.postings.values())
    return dict(radices=bases,keys=keys,records=keys*packet,last_calls=last,
                preceding_calls=previous,leaves=len(store.postings))


if __name__ == "__main__":
    for h,b in ((4,(2,)),(6,(2,2)),(7,(4,2)),(8,(2,))):
        print(check(h,b))
