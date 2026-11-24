"""Check the maximum opaque-subtree saving and exact native verification over arbitrary old requests."""

from itertools import combinations
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from live_vindex_release import LiveVIndex
from native_cluster_masks import GroupHistory
from native_mpt_projection import Original,path_only,verify
from native_split_history import SplitHistory,from_versions
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive,write_common,write_map
from vindex_external_audit import ExternalAudit,VALUE,verify_lookup


def check():
    rng=Random(2107)
    calls=corrections=proper=damage=grouped_calls=0
    with TemporaryDirectory() as temp:
        home=Path(temp)
        for case in range(7):
            path=home/str(case)
            native=path/'orig'
            backend=ExternalAudit(native)
            names=[b'com',b'com.exam',b'com.exams',b'd',b'ddddd',b'bb',b'Aaaaa',b'Aaaz',b'Aaaff']
            if case==0:
                # The omitted 00.. tree is larger than 1..; 1.. contains a bit-15 fork with a proper child.
                names=[b'0000',b'0001',b'0010',b'0011',b'00zz',b'0100',b'1000',b'1001',b'1100']
            dates=7
            events=[]
            for i,k in enumerate(names):
                choices=([1,4,7] if case==0 else sorted(rng.sample(range(1,dates+1),rng.randrange(1,5))))
                for e in choices:
                    events.append((k,e,e*30+i))
            backend.build(sorted(events),dates)
            plan=NativePlan(native)
            bank=SplitHistory.read(from_versions(plan).save())
            write_common(plan,path/'common')
            write_map(plan,path/'rank-local-derived','rank-local',leaf_hashes=False,proper_hashes=False)
            db=Archive(path,native,'rank-local',leaf_hashes=False,mapped=True,meter=False)
            banks={}
            for width in (1,4,8,32,8192):
                writer=LiveVIndex(group_bits=width)
                groups=GroupHistory(width)
                for t in range(1,dates+1):
                    keys={k for k,when,_ in events if when==t}
                    current=writer.publish((k,VALUE.pack(*backend.lookup(t,k)[2])) for k in keys)
                    assert current==plan.roots[t]
                    groups.append(writer.group_delta)
                banks[width]=GroupHistory.read(groups.save())
            for e in range(dates+1):
                tree=Original(db,e)
                opts=[k for k in names if backend.lookup(e,k)[0] is not None]+[b'!missing']
                for count in range(1,len(opts)+1):
                    candidates=list(combinations(opts,count))
                    picked=rng.sample(candidates,min(7,len(candidates)))
                    if case==0 and e and count==1:
                        picked.append((b'0100',))
                    for ks in picked:
                        current=tree.coverage(ks)
                        costs=[]
                        pos=0
                        while pos<len(tree.ids):
                            if pos in current:
                                pos+=1
                            else:
                                costs.append(tree.tree.mass[pos]-1)
                                pos=tree.tree.end[pos]
                        base,before=path_only(db,e,ks)
                        packet,after=path_only(db,e,ks,parent_xor=bank.get,largest=True)
                        assert before['regenerated_forks']==sum(costs)
                        assert after['regenerated_forks']==sum(costs)-max(costs,default=0)
                        assert len(packet)==len(base)+after['selector_bytes']
                        obj,counts=verify(plan.roots[e],ks,packet)
                        assert counts['native_forks']==verify(plan.roots[e],ks,base)[1]['native_forks']
                        for k in ks:
                            found,wire=obj.lookup(k,wire=True)
                            assert (found,wire)==backend.lookup(e,k)[:2]
                            verify_lookup(plan.roots[e],k,found,wire)
                        for width,groups in banks.items():
                            coded,meter=path_only(db,e,ks,grouped=groups)
                            alternate,checks=verify(plan.roots[e],ks,coded)
                            assert len(coded)==len(base)+meter['selector_bytes'] and checks['native_forks']==counts['native_forks']
                            assert all(alternate.lookup(k,wire=True)==obj.lookup(k,wire=True) for k in ks)
                            if width==1:
                                assert not meter['regenerated_forks'] and meter['split_mask_words']==len(costs)
                            grouped_calls+=1
                        calls+=1
                        corrections+=after['corrected_hidden_forks']
                        proper+=int(max(costs,default=0)>0)
                        if costs and calls%47==0:
                            corrupt=packet[:-1]+bytes([packet[-1]^8])
                            try:
                                verify(plan.roots[e],ks,corrupt)
                            except ValueError:
                                damage+=1
                            else:
                                raise AssertionError('corrupted side operand was accepted')
            db.close()
            backend.close()
    assert corrections and proper and damage
    return dict(queries=calls,connected_band_queries=grouped_calls,proper_subtrees_saved=proper,hidden_same_bit_forks_cancelled=corrections,
                changed_old_values_rejected=damage)


if __name__=='__main__':
    print(check())
