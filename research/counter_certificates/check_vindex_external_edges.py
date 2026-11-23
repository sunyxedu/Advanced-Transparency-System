"""Compare each released native root against direct reconstruction and test negative and highly skewed histories."""

from collections import defaultdict
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_external_audit import EMPTY,ExternalAudit,bit,mpt_join,mpt_leaf,split,verify_lookup
from vindex_history import verify_positions


def recent(values):
    if not values:return EMPTY
    if len(values)==1:return values[0]
    n=1<<((len(values)-1).bit_length()-1)
    return TreeHash.join(recent(values[:n]),recent(values[n:]))


def build_map(items):
    if not items:return EMPTY
    if len(items)==1:return mpt_leaf(*items[0])
    b=split(items[0][0],items[-1][0]);j=next(t for t,(k,_) in enumerate(items) if bit(k,b))
    return mpt_join(b,build_map(items[:j]),build_map(items[j:]))


def rejected(fn):
    try:fn()
    except ValueError:return
    raise AssertionError('accepted invalid source or native proof')


def trial(rows,epochs,queries,root):
    tape=ExternalAudit(root,block_rows=3);tape.build(iter(sorted(rows)),epochs);tape.close()
    tape=ExternalAudit(root,existing=True,block_rows=3);tested=0
    for e in range(epochs+1):
        groups=defaultdict(list)
        for k,t,pos in rows:
            if t<=e:groups[k].append(pos)
        for k in groups:groups[k].sort()
        expected=sorted((k,recent([TreeHash.leaf(p.to_bytes(8,'big')) for p in values])) for k,values in groups.items())
        _,digest=tape.root(e);assert digest==build_map(expected)
        for q in queries:
            v,proof,found=tape.lookup(e,q);verify_lookup(digest,q,v,proof)
            assert (v is not None)==(q in groups)
            high=12;lo=4
            for last in (True,False):
                answer=verify_positions(v,0,max(13,len(rows)+50),lo,high,last,tape.window(found,lo,high,last))
                wanted=[p for p in groups.get(q,()) if lo<=p<high];assert answer==tuple(wanted[-1:] if last else wanted)
            rejected(lambda:verify_lookup(bytes(32),q,v,proof));tested+=1
    tape.close();return tested


def main():
    rng=Random(342);keys=[b'!',b'a',b'a!',b'a!!',b'abc',b'abc!',b'abd',b'z',b'~'*1024]
    with TemporaryDirectory() as tmp:
        area=Path(tmp);tests=trial([],3,keys,area/'empty')
        tests+=trial([(b'first',e,2*e) for e in range(1,23)],25,[b'first',b'absent'],area/'one')
        for j in range(20):
            events=[]
            for p in range(18):
                t=p//2+1
                for k in rng.sample(keys,rng.randrange(0,5)):events.append((k,t,p))
            tests+=trial(events,12,[*keys,b'ab'],area/str(j))
        # Increasing births leave a long unary old prefix at several LCAs.
        cases=[(b'z',i,i) for i in range(1,100)]+[(b'z'+b'a'*i,100+i,100+i) for i in range(1,21)]
        tests+=trial(cases,121,[b'z',b'zzz'],area/'late')
        for idx,data in enumerate(([(b'x',2,0)],[(b'x',1,0),(b'x',1,0)],[(b'x',1,2),(b'x',1,1)])):
            bad=ExternalAudit(area/('bad'+str(idx)),block_rows=2);rejected(lambda:bad.build(data,1));bad.close()
    print(tests,'independent old-key outcomes, window checks and root-disagreement rejections')


if __name__=='__main__':main()
