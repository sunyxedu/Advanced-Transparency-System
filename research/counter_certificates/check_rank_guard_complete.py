"""Finite independent checks of co-rank completeness and one-sided merge refutation."""

from itertools import combinations, product
import json

from authenticated_merge_ranks import Merge, Sequence, split_token, token, verify_refutation, verify_window
from packed_digit_runs import require
from rfc_catalog_query import inclusion_path, verify_inclusion
from ct_cold_disclosure import TreeHash
from universal_posting_append import make, open_old


def main():
    # This genuine four-leaf root has a leftmost membership proof that also
    # verifies when an untrusted transport calls the opaque right half one leaf.
    ps=[3,6,9,12]
    old=Sequence(p.to_bytes(8,'big') for p in ps)
    leaf=TreeHash.leaf(old.rows[0])
    path=inclusion_path(old.cut,0)
    for guessed in (3,4):
        verify_inclusion(guessed,0,leaf,old.pin[1],path)
    certificate=make(old.cut,ps,1,counted=True)
    require(open_old(old.pin[1],0,16,certificate).known_count==4,'wrong registered source count')
    alternate=lambda row: TreeHash.leaf(b'custom'+row)
    tagged=Sequence((b'a',b'b'),alternate)
    typed=Merge((tagged,))
    require(verify_window([tagged.pin],('latest',b'a',b'z'),typed.latest(b'a',b'z'),source_leaf=alternate)
            ==[(0,1,b'b')],'failed to preserve the licensed input leaf domain')
    options=((),(b'a',),(b'b',),(b'a',b'a'),(b'a',b'b'),(b'b',b'b'))
    two=0
    for parts in product(options,repeat=2):
        engine=Merge(Sequence(p) for p in parts)
        rows=engine.materialize().rows
        for end in range(len(rows)+1):
            owners=[split_token(v)[0] for v in rows[:end]]
            require(engine.coranks(end)==[owners.count(0),owners.count(1)],'binary stable corank failed')
            two+=1
    views=cuts=correct=wrong=honest_refutations=wrong_partition=0
    for raw in product(options,repeat=3):
        arrays=[Sequence(x) for x in raw]
        merged=Merge(arrays)
        parent=merged.materialize()
        pins=[a.pin for a in arrays]
        oracle=sorted((value,s,i) for s,data in enumerate(raw) for i,value in enumerate(data))
        require([split_token(b) for b in parent.rows]==[(s,i,v) for v,s,i in oracle],'wrong actual full merge')
        for lo,hi in ((b'a',b'c'),(b'a',b'b'),(b'b',b'c'),(b'z',b'zz'),(b'b',b'b')):
            latest=verify_window(pins,('latest',lo,hi),merged.latest(lo,hi,parent=parent),parent=parent.pin)
            require(latest==[(s,i,v) for v,s,i in oracle if lo<=v<hi][-1:],'wrong authenticated latest')
        views+=1
        splits=list(product(*(range(len(x)+1) for x in raw)))
        for at in range(len(oracle)+1):
            true=tuple(sum(s==j for _,s,_ in oracle[:at]) for j in range(3))
            require(tuple(merged.coranks(at))==true,'search returned incorrect coranks')
            require(verify_window(pins,('rank',at,at),merged.rank_window(at,at,parent=parent),
                                  parent=parent.pin)==[], 'invalid empty rank window')
            require(verify_window(pins,('key',b'x',b'x'),merged.key_window(b'x',b'x'))==[],
                    'invalid equal-endpoint key window')
            cuts+=1
            if at==len(oracle):
                continue
            right=merged.coranks(at+1)
            for other in splits:
                if sum(other)!=at or any(a>b for a,b in zip(other,right,strict=True)):
                    continue
                proof=merged._make(other,right,parent)
                try:
                    got=verify_window(pins,('rank',at,at+1),proof,parent=parent.pin)
                except ValueError:
                    require(other!=true,'rejected the unique true partition')
                    wrong_partition+=1
                else:
                    require(other==true and got==[split_token(parent.rows[at])],'accepted untrue boundaries')
                    correct+=1
            # An independently chosen false parent can propose another original
            # row, a new value at an existing origin, or a malformed occurrence.
            for candidate in set(parent.rows)|{token(0,0,b'c'),b'bad',token(90,4,b'c')}:
                try:
                    claimed=split_token(candidate)
                    valid=claimed[0]<3 and claimed[1]<len(raw[claimed[0]])
                except ValueError:
                    valid=False
                if candidate==parent.rows[at]:
                    # Trust no challenger. Enumerate both strict-side facts
                    # from all original sources; even their union is insufficient.
                    value,s,i=oracle[at]
                    smaller=sum(q<(value,s,i) for q in oracle)
                    greater=sum(q>(value,s,i) for q in oracle)
                    require(smaller<at+1 and greater<len(oracle)-at,'genuine row can be falsely refuted')
                    honest_refutations+=1
                    continue
                altered=Sequence([*parent.rows[:at],candidate,*parent.rows[at+1:]])
                proof=merged.refute(altered,at)
                require(verify_refutation(pins,altered.pin,at,proof),'wrong alternative rank passed')
                if valid:
                    s,i,v=claimed
                    key=v,s,i
                    smaller=[sum((r,j,l)<key for l,r in enumerate(a)) for j,a in enumerate(raw)]
                    greater=[sum((r,j,l)>key for l,r in enumerate(a)) for j,a in enumerate(raw)]
                    caps,goal=(smaller,at+1) if proof[1]==0 else (greater,len(oracle)-at)
                    min_guards=next(count for count in range(4)
                                    if any(sum(caps[j] for j in ss)>=goal for ss in combinations(range(3),count)))
                    require(len(proof[2])==min_guards,'one-sided certificate did not minimize source count')
                else:
                    require(proof[1]==2 and not proof[2],'invalid identifier needed source guards')
                wrong+=1
    print(json.dumps(dict(views=views,cuts=cuts,two_input_binary_partitions=two,
                          correct_boundaries=correct,wrong_partitions_rejected=wrong_partition,
                          identical_genuine_membership_accepted_counts=[3,4],certified_native_count=4,
                          correct_rows_unrefutable=honest_refutations,malformed_rows_refuted=wrong)))


if __name__=='__main__':
    main()
