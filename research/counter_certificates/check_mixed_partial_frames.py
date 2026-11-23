"""Price partial replay, authenticate the chosen opaque hashes, and verify all historical raw and native pins."""

from hashlib import sha256
import json
from random import Random

from check_lifetime_fused_source import current,queries
from check_mixed_ranked_frames import AREA,mixed_questions,select
from check_shared_window_service import wanted
import external_prefix_caps as caps
import mixed_frame_hashes as local
import mixed_ranked_frames as mixed
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import shared_manifest_source as carry
import shared_window_genesis as genesis


def enumerate_words():
    rng=Random(799)
    for _ in range(300):
        n=rng.randrange(3,10)
        names=[bytes([65+k]) for k in range(rng.randrange(1,6))]
        labels={p:{k for k in names if rng.randrange(3)==0} for p in range(n)}
        records={p:b'a' for p in range(n) if rng.randrange(3)==0}
        lo=rng.randrange(n)
        hi=rng.randrange(lo,n+1)
        qs=[[0,n,b'',names[0],lo,hi,False,b'']]
        _,hidden,opaque,_=local.layout([0,n],{0},labels,records,qs,{})
        lists={k:tuple(p for p in range(n) if k in labels[p]) for k in names}
        groups=sorted({v for v in lists.values() if v})
        q=lists[names[0]]
        must=bool(q and len(q)>2 and len(q)<q[-1]-q[0]+1 and max(lo,q[0]+1)<min(hi,q[-1]))
        best=len(groups)+n
        for mask in range(1<<len(groups)):
            chosen=[g for j,g in enumerate(groups) if mask>>j&1]
            if must and q not in chosen:
                continue
            need={p for g in chosen for p in g if p not in records}
            best=min(best,len(need)+len(groups)-len(chosen))
        require(best==len(hidden)+len(opaque),'joint opaque-hash tariff differs from exhaustive subsets')


def checked_initial_body(s,source):
    require(not s.labels[0],'expected a nonemitting original guard')
    view=s.views['ordinary'][-1]
    q=[[len(s.views['ordinary'])-1,1,s.tree.at(1).root,b'absent-mixed-health-probe',0,1,False,view.mapping]]
    pub=mixed.Publisher(s,q)
    mapper=(s.reader,s.wasm)
    # This unreturned original body provides predictor context. Its held raw digest must still bind it.
    for option in (False,True):
        body,_=pub.body({0},kept={0},trade_hashes=option)
        require(mixed.read_projection(source,s.signature,s.notes,q,body,mapper)[0]==((),),'original zero-emission probe')
        bad=caps.decode(caps.encode(body))
        bad[4][1]=genesis.record_tape([s.raw[0]+b'x'],bad[3])
        try:
            mixed.read_projection(source,s.signature,s.notes,q,bad,mapper)
        except ValueError:
            continue
        raise AssertionError('changed unreturned original body survived size-one pin')


def check(case,n,cohort):
    enumerate_words()
    s,parent,signed=current(case,n)
    E=len(s.views['ordinary'])-1
    qs=queries(s) if cohort=='original' else mixed_questions(s,{E} if cohort=='late' else {i for i in range(1,E+1) if i%2==0})
    gold=tuple(wanted(s,qs))
    needed={p for row in gold for p,_ in row}
    folder=AREA/(case+str(n))/cohort
    reference=json.loads((folder/'verified.json').read_bytes())
    require(sha256(caps.encode(gold)).hexdigest()==reference['gold'],'previous strong controls had different query answers')
    choices={}
    pub=mixed.Publisher(s,qs)
    receipt=parent.read_bytes()
    for mask in range(1<<E):
        selected={i for i in range(E) if mask>>i&1}
        direct=set(mixed._coordinates(pub.ends,selected))
        if direct<=needed:
            continue
        seen=set()
        for trade in (False,True):
            frame,stats=pub.body(selected,kept=needed&direct,trade_hashes=trade)
            tag=f'{mask}-'+('root-cut' if trade else 'emitter-hashes')
            if (stats['hash_words'],stats['root_words']) in seen:
                continue
            seen.add((stats['hash_words'],stats['root_words']))
            select(choices,[b'LFfirst1',receipt,signed,frame],stats,tag)
    winners={}
    original=carry.authenticate(s.trust,parent,s.host)
    if case=='sabre':
        checked_initial_body(s,original)
    mapper=(s.reader,s.wasm)
    held=[(role,i,v.mapping if role=='ordinary' else v.root) for role in ('ordinary','grouped') for i,v in enumerate(s.views[role])]
    gp=[[*q[:-1],s.views['grouped'][q[0]].root] for q in qs]
    for _,tag,v,stats in choices['best']:
        msg,codec=best_transport(v)
        (folder/(tag+'.cold')).write_bytes(msg)
        value=transport(msg)
        from lifetime_transpose_source import read_first
        require(read_first(s.trust,s.host,s.notes,qs,msg,mapper=mapper)[0]==gold,'different detached partial source')
        for kind,req in [('ordinary',qs),('grouped',gp)]:
            answers,projection=mixed.read_projection(original,signed,s.notes,req,value[3],mapper,kind=kind,held=held)
            require(answers==gold and projection.binary_views==tuple(s.views['ordinary']) and projection.grouped_views==tuple(s.views['grouped']),
                    'partial original-source proof changes old views or answers')
        if value[3][4][2]:
            bad=caps.decode(caps.encode(value[3]))
            hashes=bad[4][2]
            bad[4][2]=hashes[:-1]+bytes([hashes[-1]^1])
            try:
                mixed.read_projection(original,signed,s.notes,qs,bad,mapper)
            except ValueError:
                pass
            else:
                raise AssertionError('accepted an incorrect covered source digest')
        winners[tag]=dict(stats,rank_proof_bytes=stats['bytes'],bytes=len(msg),codec=codec)
    name=min(winners,key=lambda k:winners[k]['bytes'])
    result=dict(case=case,n=n,cohort=cohort,gold=reference['gold'],requests=len(qs),
                source_receipt_sha256=sha256(receipt).hexdigest(),candidates=winners,all=choices['all'],
                previous={k:v['bytes'] for k,v in reference['candidates'].items()})
    (folder/'partial.json').write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,cohort,name,winners[name],min(result['previous'].items(),key=lambda v:v[1]),flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case');p.add_argument('n',type=int);p.add_argument('cohort')
    a=p.parse_args()
    check(a.case,a.n,a.cohort)
