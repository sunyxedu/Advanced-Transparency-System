"""Check native persistent B+ pages, sampled historical proof regeneration and original chronological windows."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter

from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import external_prefix_caps as caps
from rank_page_cover import split_size
import shared_window_codec as codec
from snapshot_hash_archive import Archive,EMPTY,occurrence,read
from weighted_group_dictionary import branch


def source_frames(raw,labels,ends):
    records={}
    entries=[]
    start=0
    for end in ends:
        batch=[]
        for i in range(start,end):
            h=TreeHash.leaf(raw[i])
            for name in set(labels[i]):
                k=records.setdefault(name,route(name))
                batch.append((k,i,h))
        entries.append(batch)
        start=end
    return entries


def solve(page_id,history,epoch,raw):
    page=history[page_id].at(epoch)
    vals=([solve(i,history,epoch,raw) for i in page.slots] if page.level else
          [(1,occurrence(k,p,TreeHash.leaf(raw[p]))) for k,p in page.slots])
    def visit(a,n):
        if not n:
            return EMPTY
        if n==1:
            return vals[a]
        m=split_size(n)
        x,l=visit(a,m)
        y,r=visit(a+m,n-m)
        return (x+y,branch(x,l,y,r))
    return visit(0,len(vals))


def tiny():
    rng=Random(377)
    checks=changes=0
    for _ in range(20):
        count=rng.randrange(12,65)
        raw=[i.to_bytes(3,"big") for i in range(count)]
        labels=[set(rng.sample(range(1,11),rng.randrange(5))) for i in range(count)]
        ends=sorted({count,1,*(rng.randrange(1,count+1) for j in range(8))})
        archives=[Archive(s,4) for s in (1,2,3,8)]
        for a in archives:
            start=0
            for end in ends:
                entries=[(k,p,TreeHash.leaf(raw[p])) for p in range(start,end) for k in labels[p]]
                a.publish(end,entries)
                start=end
            assert [h.digest for h in a.heads]==[h.digest for h in archives[0].heads]
            for t,h in enumerate(a.heads):
                snap=a.snapshot(t)
                assert solve(h.page,a.history,t,raw)==(h.count,h.digest)
                for j in range(8):
                    n=h.size
                    k=rng.randrange(0,13)
                    x,y=sorted((rng.randrange(n+1),rng.randrange(n+1)))
                    last=bool(j%2)
                    q=[(k,x,y,last)]
                    result=[(i,raw[i]) for i in range(x,y) if k in labels[i]]
                    truth=(tuple(result[-1:] if last else result),)
                    packet=snap.prove(q,raw)
                    assert packet==a.snapshot(t).prove_by_rank(q,raw)
                    assert read(h,q,packet)==truth
                    if truth[0]:
                        altered=[packet[0],packet[1],list(packet[2])]
                        altered[2][0]+=bytes([0])
                        try:
                            read(h,q,altered)
                        except ValueError:
                            changes+=1
                        else:
                            raise AssertionError("altered sorted occurrence body")
                    checks+=1
            if a.stride==1:
                assert snap.hashes==0
    return dict(historical_windows=checks,rejected_bodies=changes)


def measure(raw,labels,ends,sets,views,*,strides=(1,2,3,5,10)):
    frames=source_frames(raw,labels,ends)
    output={}
    heads=None
    for stride in strides:
        a=Archive(stride,max(1,len(ends).bit_length()))
        start=perf_counter()
        for n,records in zip(ends,frames,strict=True):
            a.publish(n,records)
        build=perf_counter()-start
        observed=[(v.size,v.count,v.digest.hex()) for v in a.heads]
        if heads is not None:
            assert observed==heads
        heads=observed
        counts={}
        for label,requests in sets.items():
            per_version=defaultdict(list)
            for j,(i,n,h,k,lo,hi,last,aux) in enumerate(requests):
                require_original(views,i,n,h,aux,lo,hi)
                per_version[i].append((j,(route(k),lo,hi,last)))
            ans=[None]*len(requests)
            used=size=page_reads=0
            for epoch,group in per_version.items():
                ss=a.snapshot(epoch)
                qs=[q for _,q in group]
                packet=ss.prove(qs,raw)
                physical,_=codec.encode(packet)
                got=read(ss.head,qs,codec.decode(physical))
                for (j,_),v in zip(group,got,strict=True):
                    ans[j]=v
                used+=ss.hashes
                size+=len(physical)
                page_reads+=len(ss.reads)
            counts[label]=dict(queries=len(requests),proof_bytes=size,prover_internal_hashes=used,old_pages_read=page_reads,
                               answers_sha256=sha256(caps.encode(ans)).hexdigest())
        if stride==1:
            assert all(v['prover_internal_hashes']==0 for v in counts.values())
        else:
            for name,v in counts.items():
                base=output['1']['queries'][name]
                assert (v['answers_sha256'],v['proof_bytes'])==(base['answers_sha256'],base['proof_bytes'])
        output[str(stride)]=dict(storage=a.storage(),build_seconds=build,
                                 publication_internal_hashes=sum(v['internal_hashes'] for v in a.work),
                                 page_edits=sum(v['edited_pages'] for v in a.work),queries=counts)
    return dict(heads=heads,profiles=output)


def require_original(views,i,n,h,aux,lo,hi):
    assert views[i].mapping==aux and hi<=n<=views[i].size and 0<=lo<=hi
    if n==views[i].size:
        assert views[i].raw==h


def original_case(case,out):
    import check_shared_window_service as small
    out.mkdir(parents=True,exist_ok=True)
    if case=='large':
        import check_scaled_go_trace as scaled
        from check_ct_certified_service import policy
        from scaled_go_direct_source import original
        from shared_window_service import read_questions
        src=Path('tmp/go-scaled-direct-2026-11-22')
        raw,tree,labels,_,views,_,metadata=scaled.build(src,save=False)
        trust,wasm,reader,_,signed,_,_=original()
        checked=[]
        with policy(reader,wasm,trust.policy) as run:
            for j in range(0,len(signed),256):
                checked.extend(run(signed[j:j+256]))
        assert raw==signed and checked==list(map(tuple,labels))
        sets={name:read_questions(codec.decode((src/name/'request').read_bytes()))
              for name in ('certified-128-dense','previous-210','mixed-256','tip-single')}
        expected={}
        for name,q in sets.items():
            found={}
            for i,n,h,key,lo,hi,last,_ in q:
                ident=(key,lo,hi,last)
                if ident not in found:
                    vals=[(p,raw[p]) for p in range(lo,hi) if key in labels[p]]
                    found[ident]=tuple(vals[-1:] if last else vals)
            answers=[found[k,lo,hi,last] for _,_,_,k,lo,hi,last,_ in q]
            assert [sha256(caps.encode(a)).digest() for a in answers]==caps.decode((src/name/'golden').read_bytes())
            expected[name]=sha256(caps.encode(answers)).hexdigest()
        ends=[views[i].size for i in range(1,len(views))]
        signer=71661705
    else:
        s=small.open128(case)
        raw,tree,labels=s.raw,s.tree,s.labels
        views=dict(enumerate(s.views['ordinary']))
        ends=[v.size for v in s.views['ordinary'][1:]]
        sets={name:([s.requests['ordinary'][j] for j in ids] if ids is not None else
               [[*r[:-1],views[r[0]].mapping] for r in extra]) for name,(ids,extra) in small.workloads(s,case).items()}
        expected={name:sha256(caps.encode(small.wanted(s,q))).hexdigest() for name,q in sets.items()}
        signer=s.sources['ordinary'][2]
    for q in sets.values():
        pins={r[1]:r[2] for r in q}
        assert all(tree.at(i).root==h for i,h in pins.items())
    result=measure(raw,labels,ends,sets,views)
    assert all(expected[n]==r['answers_sha256'] for n,r in result['profiles']['1']['queries'].items())
    result.update(signed_size=signer,source_records=len(raw),application_calendars=ends)
    (out/(case+'.json')).write_text(json.dumps(result,indent=2)+'\n')
    return {k:v['storage']['sampled_words'] for k,v in result['profiles'].items()}


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('test','sabre','go','large'))
    p.add_argument('--out',type=Path,default=Path('tmp/sampled-native-archive-2026-11-22'))
    a=p.parse_args()
    print(json.dumps(tiny() if a.case=='test' else original_case(a.case,a.out),sort_keys=True))
