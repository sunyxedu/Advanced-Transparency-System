"""Compare complete shared branch cuts, arbitrary subsets and insertions to direct Patricia updates."""

from itertools import combinations
from random import Random

from check_compact_balance import append_head
from joint_binary_map import JointDirectory,merge
from single_posting_merkle import Directory,EMPTY,leaf


def exercise(batches):
    whole,single = JointDirectory(),Directory()
    heads = {}
    tick = calls = 0
    for batch in batches:
        changes = {}
        for k in batch:
            tick+=1
            head = append_head(heads.get(k),k,tick)
            changes[k] = heads[k] = head
            single.put(k,head)
        old = whole.root
        cut = whole.put_batch(changes)
        assert (cut.digest if cut else EMPTY)==old
        keys = sorted(changes)
        checked = merge(cut,keys,[leaf(k,changes[k]) for k in keys],0,len(keys))
        assert (checked.digest if checked else EMPTY)==single.root==whole.root
        for q in (*changes,0,17):
            assert whole.open(q).open(whole.root,q)==heads.get(q)
        calls += 1
    return calls


if __name__=="__main__":
    rng = Random(1217)
    keys = [0,1,2,3,1<<255,(1<<255)+1,1<<74,1<<150]
    small = exercise(sub for r in range(len(keys)+1) for sub in combinations(keys,r))
    workload = keys+[rng.getrandbits(256) for _ in range(250)]
    large = exercise([[rng.choice(workload) for _ in range(rng.randrange(23))] for _ in range(300)])
    print("joint batches matched to independently updated single roots",small+large)
