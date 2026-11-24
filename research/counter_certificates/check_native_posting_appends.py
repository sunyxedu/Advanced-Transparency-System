"""Compare old-count-free updates for every changed key of eight real native VIndex releases."""

from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
import json
from tempfile import TemporaryDirectory

import zstandard

from check_ct_certified_service import policy
from check_extended_vindex_pages import detached
from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from length_hidden_append import make,read
from packed_digit_runs import require
from posting_append_controls import count_proof,known_count_proof,position_proofs,read_control,read_known
from rank_page_cover import Directory
from vindex_external_audit import ExternalAudit
from vindex_history import leaf
from vindex_signed_extension import AREA,CUTS,signed_corpus


def replay(rows):
    _,trust,_,wasm,vm,_=config('go')
    result=defaultdict(list)
    with policy(vm,wasm,trust.policy) as mapper:
        for i in range(0,len(rows),128):
            source=rows[i:i+128]
            mapped=mapper(source)
            require(len(source)==len(mapped),'approved mapper skipped input')
            for p,keys in enumerate(mapped,i):
                for k in set(keys):
                    result[k].append(p)
    return result


def case(cut,posts,s,t,suffix,expected):
    old=cut.root if cut.n else None
    p=make(cut,posts,len(suffix))
    require(read(old,0,s,t,suffix,p)==expected,'count-free output differs from native root')
    known=known_count_proof(cut)
    require(read_known(old,0,s,t,suffix,known,cut.n)==expected,'externally counted control differs')
    if old is None:
        return {k:b'' for k in ('shape','count','full_gap','full_ef','best_control','best','known')}
    exact=count_proof(cut,posts)
    gap,ef=position_proofs(cut,posts,0,s)
    for proof in (exact,gap,ef):
        require(read_control(old,0,s,t,suffix,proof)==expected,'cold count or full-history control differs')
    base=min((exact,gap,ef),key=len)
    return dict(shape=p,count=exact,full_gap=gap,full_ef=ef,best_control=base,best=min((p,base),key=len),known=known)


def assay():
    rows,raw,_,_,source=signed_corpus()
    prefix='all-multi-'
    signed_outputs=detached(prefix,raw)
    refs=json.loads((AREA/(prefix+'independent.json')).read_bytes())
    posts=replay(rows)
    epochs=[defaultdict(list) for _ in CUTS]
    totals=Counter()
    one=Counter()
    best_example=None
    explicit=None
    for key,history in sorted(posts.items()):
        tree=Directory(TreeHash,True)
        for p in history:
            tree.append_leaf(leaf(p))
        for j,(s,t) in enumerate(zip((0,*CUTS[:-1]),CUTS,strict=True)):
            a=bisect_left(history,s)
            b=bisect_left(history,t)
            root=tree.at(b).root if b else None
            native=refs[j]['lookups'].get(key.decode())
            if native is not None:
                require(native[0]==(root.hex() if root else None),'old or new original per-name value digest mismatch')
                totals['directly_checked_key_roots']+=1
            if b==a:
                continue
            options=case(tree.at(a),history,s,t,history[a:b],root)
            for label,packet in options.items():
                epochs[j][label].append(packet)
            totals['changed']+=1
            totals['already_present' if a else 'births']+=1
            if a and b==a+1:
                lengths={k:len(v) for k,v in options.items()}
                one['updates']+=1
                for k,v in lengths.items():
                    one[k]+=v
                gain=lengths['best_control']-lengths['best']
                if best_example is None or gain>best_example['saved']:
                    best_example=dict(key=key.decode(),raw=[s,t],old_count=a,saved=gain,bytes=lengths)
        if key==b'github.com/kubernetes/kubernetes':
            s,t=65_536,CUTS[-1]
            a,b=bisect_left(history,s),bisect_left(history,t)
            options=case(tree.at(a),history,s,t,history[a:b],tree.at(b).root)
            explicit=dict(key=key.decode(),old_count=a,new_count=b,first_new=history[a],bytes={k:len(v) for k,v in options.items()})
    # Independently rebuild the full native maps, including names outside the stock point panel.
    with TemporaryDirectory(dir=AREA) as path:
        db=ExternalAudit(path)
        try:
            db.build(((k,bisect_right(CUTS,p)+1,p) for k in sorted(posts) for p in posts[k]),len(CUTS))
            for j,ref in enumerate(refs,1):
                require(db.root(j)[1].hex()==ref['map'],'complete key set and original native map root differ')
        finally:
            db.close()
    codec=zstandard.ZstdCompressor(level=3)
    batches=[]
    for t,options in zip(CUTS,epochs,strict=True):
        wire={}
        for name,v in options.items():
            body=encode(v)
            wire[name]=[sum(map(len,v)),len(body),len(codec.compress(body))]
        batches.append(dict(cut=t,updates=len(options['shape']),wire=wire))
    report=dict(original_sumdb_tree=source['signed_size'],indexed=source['extended'],original_bytes=source['whole_raw_bytes'],
                signed_native_output=signed_outputs,distinct=len(posts),events=sum(map(len,posts.values())),
                census=totals,single_new_occurrence=one,best_single_example=best_example,kubernetes=explicit,epochs=batches,
                units=['sum of auxiliary bytes per changed key','one CBOR list in known changed-key order','Zstd-3 whole list'],
                scope='Auxiliary posting proofs only. Raw suffix, mapper execution and earlier state, old key bindings, map change, and signed release transport are separate costs. Known control assumes an authenticated old count for every updated key.')
    (AREA/'uncounted-posting-appends.json').write_text(json.dumps(report,indent=2)+'\n')
    print(json.dumps({k:v for k,v in report.items() if k not in ('epochs','scope')},indent=2),flush=True)


if __name__=='__main__':
    assay()
