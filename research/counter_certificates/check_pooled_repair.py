"""Check tight heterogeneous-client payload bounds, optimized bands, and a native signed application."""

from fractions import Fraction
from itertools import combinations
from math import lcm
from random import Random
import json
from check_public_repair_service import family,wire
from check_shared_native_histories import obtain
from check_extended_source_queries import questions
from check_shared_window_service import wanted
import licensed_record_projection as original
from prefix_moment_archive import ROOT
from public_repair_service import original_replay,sheet_wire
from repair_payload_partition import profiles,flat_words,stripe_words,ranges,greedy,make_bands,restore_bands
from universal_row_repair import BlobSheets,symbols


def structural():
    cases=0;rng=Random(600)
    for n in range(1,10):
        for j in range(12):
            shapes=[sorted((rng.randint(1,n) for _ in range(1+j%4)),reverse=True) for _ in range(4)]
            h=max(map(max,shapes));cap=rng.randint(len(shapes[0]),flat_words(shapes))
            best=[]
            for m in range(h):
                for cut in combinations(range(1,h),m):
                    endpoints=(0,*cut,h)
                    costs=[max(sum(max(0,min(x,b)-a) for x in row) for row in shapes) for a,b in zip(endpoints,endpoints[1:])]
                    if max(costs)<=cap:best.append(sum(costs))
            exact=sum(x[2] for x in ranges(shapes,cap))
            assert min(best)==exact and sum(x[2] for x in greedy(shapes,cap))<=2*exact
            cases+=1
    examples=[]
    for e in (2,3,4,8,12):
        T=lcm(*range(1,e+1));shapes=[[T//k]*k for k in range(1,e+1)]
        assert flat_words(shapes)==T and Fraction(stripe_words(shapes),T)==sum(Fraction(1,k) for k in range(1,e+1))
        examples.append((e,T,stripe_words(shapes)))
    return dict(partition_oracles=cases,harmonic_examples=examples)


def real(case,n):
    s=obtain(case,n);q=questions(s,'ordinary',False);w=original.Workload(s,q);sets=family(n,w.output)
    lengths=list(map(len,s.raw));shapes=profiles([(x+6)//7 for x in lengths],sets)
    cap=flat_words(shapes);table=BlobSheets(8);table.add(s.raw)
    tags=table.sheet(n,location=2,lanes=1,payload=0)['tags']
    report={}
    for limit in sorted({2,8,32,128,cap}):
        parts=ranges(shapes,limit);bands=make_bands(s.raw,parts)
        sheet=sheet_wire(n,dict(tags=tags,bands=bands))
        for idx,e in enumerate(sets):
            guesses=[b'' if i in e else v for i,v in enumerate(s.raw)]
            result,stats=restore_bands(guesses,e,0,tags,bands);assert result==list(s.raw)
            if idx==0:
                ans,_=original_replay('ordinary',s.trust,w.evidence,w.ends,q,guesses,e,0,sheet,s.reader,s.wasm,s.notes)
                assert list(ans)==wanted(s,q)
        report[limit]=dict(bands=len(parts),payload_words=sum(t for a,b,t in parts),public_sheet=len(sheet),
             raw_signed_packet=len(wire([b'HRpull01','raw','ordinary',b'',w.evidence,w.ends,sheet])))
    return dict(flat=cap,stripe=stripe_words(shapes),plans=report)


if __name__=='__main__':
    r=dict(math=structural(),go=real('go',144),sabre=real('sabre',464))
    (ROOT/'pooled.json').write_text(json.dumps(r,indent=2,sort_keys=True)+'\n');print(r['math'])
