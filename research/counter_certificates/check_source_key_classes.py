"""Verify coarsest posting classes and exact manifest equivalence for every small incidence matrix."""

from hashlib import sha256
from itertools import product

import checkpoint_manifest as cm
from check_vindex_history import rejected
from source_key_classes import Dictionary,checked,partition


def main():
    policy=sha256(b"reference incidence matrix").digest()
    keys=(b"a",b"a.a",b"a.z")
    choices=[tuple(k for j,k in enumerate(keys) if mask & (1 << j)) for mask in range(8)]
    matrices=partitions=0
    for n in range(1,5):
        raw=[b"record"+bytes([i]) for i in range(n)]
        for rows in product(choices,repeat=n):
            base=(1 << 32)+n
            original,_=cm.make(policy,base,raw,rows)
            dic=partition(rows)
            expected,stats=checked(policy,base,raw,rows,dic)
            assert expected.statement()==original.statement()
            schedules=[tuple(i for i,row in enumerate(rows) if k in row) for k in dic.keys]
            assert all((schedules[i]==schedules[j])==(c==e) for i,c in enumerate(dic.classes)
                       for j,e in enumerate(dic.classes))
            distinct=set(schedules)
            assert stats["join_hashes"]==sum(len(p)-1 for p in distinct)
            duplicate=[tuple(reversed(row))+row for row in rows]
            assert partition(duplicate)==dic and checked(policy,base,raw,duplicate,dic)[0]==original
            for slots in product(range(len(dic.keys)),repeat=len(dic.keys)):
                labels={}
                cls=tuple(labels.setdefault(c,len(labels)) for c in slots)
                other=Dictionary(dic.keys,cls)
                ok=all(schedules[i]==schedules[j] or c!=e for i,c in enumerate(cls) for j,e in enumerate(cls))
                if ok:
                    m,s=checked(policy,base,raw,rows,other)
                    assert m==original and stats["join_hashes"]<=s["join_hashes"]
                else:
                    rejected(checked,policy,base,raw,rows,other)
                partitions+=1
            matrices+=1
    bad=([b"x"],[(b"a",)])
    for dic in (Dictionary((),()),Dictionary((b"a",b"b"),(0,1)),Dictionary((b"a",b"a"),(0,0))):
        rejected(checked,policy,0,*bad,dic)
    print(dict(matrices=matrices,partition_assignments=partitions))


if __name__=="__main__":
    main()
