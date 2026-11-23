"""Open old occurrence roots through the real source receipt and verify original windows in a stock-only reader."""

import argparse
from collections import Counter
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
from check_shared_window_service import wanted
from check_successor_service import isolated
import external_prefix_caps as caps
import flat_sorted_source as flat
from historical_successor_peaks import HistoricalPaths
from native_crossover_reader import carriage
import old_successor_windows as history
from shared_window_service import pack_questions,release
import shared_window_codec as codec
import single_successor_source as source
from snapshot_hash_archive import Archive


def workload(s,role):
    asks = []
    for e,v in enumerate(s.views[role]):
        size,root,aux = release(role,v)
        names = sorted({k for labels in s.labels[:size] for k in labels})
        counts = Counter(k for labels in s.labels[:size] for k in labels)
        candidates = list(dict.fromkeys([b'absent-window.invalid',
                            *(names[:2]+names[-2:]),*(k for k,_ in counts.most_common(2)),
                            *(k for labels in s.labels[size:size+4] for k in labels)]))
        for bound in sorted({size,max(0,size-1)}):
            for hi in sorted({bound,bound//2,min(1,bound),max(0,bound-2)}):
                for key in candidates:
                    for last in (False,True):
                        asks.append([e,bound,s.tree.at(bound).root,key,max(0,hi-5),hi,last,aux])
    return asks


def run(case,n,dest):
    s,index,folder,_,_,parent = source.stage(case,n,'per-key')
    parent_index = Archive()
    material = flat.Material(s,parent_index)
    cert = (folder/'receipt').read_bytes()
    independently = json.loads((folder.parent/'old-cuts/verified.json').read_bytes())
    base = dest/(case+str(n))
    base.mkdir(parents=True,exist_ok=True)
    results = {}
    cut = index.occ.at(index.occ.count)
    def perfect(a,w):
        assert w and w&(w-1)==0 and a%w==0
        return cut.subroot(a,w)
    for role in ('ordinary','grouped'):
        questions = workload(s,role)
        gold = caps.encode(wanted(s,questions))
        known = [[row['epoch'],bytes.fromhex(row['per_key_root'])] for row in independently if row['role']==role]
        oldclaim = compact_claim(role,s.sources[role],questions)
        records = {}
        for b,t in ((0,0),(1,0),(3,1),(11,3)):
            suffixes = HistoricalPaths([d.count for d in material.cuts],b,t,perfect)
            proof = history.build(s,index,material,role,questions,b,t,suffixes)
            value = [b'QXsucc01',cert,s.signature,[1,parent,oldclaim,proof]]
            sw,br,_ = carriage(value)
            packet = min((sw,br),key=len)
            file = base/(role+f'-b{b}-t{t}.wire')
            file.write_bytes(packet)
            request = base/(role+f'-b{b}.request')
            public = [b'SColdQ01',pack_questions(questions),known,b]
            request.write_bytes(codec.encode(public)[0])
            response = isolated(case,role,request,file)
            assert response.returncode==0,response.stderr[-850:]
            assert response.stdout==gold
            modes = Counter(str(p[0]) if p else 'empty' for p in proof[-1])
            records[f'b{b}-t{t}'] = dict(cold=len(packet),suffix_words=len(suffixes.saved),
                                        old_projection_bytes=len(caps.encode(proof[-2])),modes=modes)
            if b==3 and role=='ordinary':
                changes = []
                mutated = deepcopy(public)
                mutated[2][1][1] = bytes(32)
                changes.append(('held old occurrence root',mutated,value))
                mutated = deepcopy(public)
                mutated[1][2][1] = (mutated[1][2][1][0],bytes(32))
                changes.append(('held native auxiliary root',mutated,value))
                altered = deepcopy(value)
                altered[-1][-1][-2][2][0] = bytes(32)
                changes.append(('claimed old prefix value',public,altered))
                altered = deepcopy(value)
                statement = next(p for p in altered[-1][-1][-1] if p and p[0]==1)
                statement[0] = 0
                changes.append(('successor on wrong side of historical head',public,altered))
                for name,query,envelope in changes:
                    badq = base/'changed.request'
                    badq.write_bytes(codec.encode(query)[0])
                    badp = base/'changed.wire'
                    badp.write_bytes(carriage(envelope)[0])
                    checked = isolated(case,role,badq,badp)
                    assert checked.returncode!=0,name
                records['rejected'] = [x[0] for x in changes]
        proof = history.build(s,index,material,role,questions,0,0,parent_archive=parent_index)
        value = [b'QXsucc01',cert,s.signature,[1,parent,oldclaim,proof]]
        sw,br,_ = carriage(value)
        target = base/(role+'-parent.wire')
        target.write_bytes(min((sw,br),key=len))
        checked = isolated(case,role,base/(role+'-b0.request'),target)
        assert checked.returncode==0,checked.stderr[-800:]
        assert checked.stdout==gold
        records['existing-parent'] = dict(cold=target.stat().st_size,cover=proof[-1][1],
                                          old_projection_bytes=len(caps.encode(proof[-2])))
        # A reader may hold an occurrence root at a date on which this request asks no key question.
        one = [next(q for q in questions if q[0]==len(material.cuts)-1 and q[4]<q[5])]
        only = history.build(s,index,material,role,one,1,0,extra_epochs=[e for e,_ in known])
        public = [b'SColdQ01',pack_questions(one),known,1]
        request = base/(role+'-other-held.request')
        request.write_bytes(codec.encode(public)[0])
        sw,br,_ = carriage([b'QXsucc01',cert,s.signature,[1,parent,compact_claim(role,s.sources[role],one),only]])
        target = base/(role+'-other-held.wire')
        target.write_bytes(min((sw,br),key=len))
        checked = isolated(case,role,request,target)
        assert checked.returncode==0,checked.stderr[-800:]
        assert checked.stdout==caps.encode(wanted(s,one))
        records['one-question-all-pins'] = dict(cold=target.stat().st_size,held=len(known))
        results[role] = dict(requests=len(questions),answer_sha256=sha256(gold).hexdigest(),results=records)
    (base/'verified.json').write_text(json.dumps(results,indent=2)+'\n')
    print(case,n,{r:(v['requests'],v['results']['b3-t1']) for r,v in results.items()},flush=True)


if __name__ == '__main__':
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('size',type=int);p.add_argument('dest',type=Path)
    args = p.parse_args()
    run(args.case,args.size,args.dest)
