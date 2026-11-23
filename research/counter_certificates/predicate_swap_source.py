"""License a sparse in-place test exchange from an original BI root, including a prospectively retained four-cell inventory."""

from bisect import bisect_left
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from causal_cochange_origin import origin_extension
from checkpoint_service import State
import external_prefix_caps as caps
from feature_patricia_archive import Tests,verify as feature_verify
from monotone_graph import Reader
import named_patricia_source as names
from packed_digit_runs import require
from predicate_swap_certificate import verify
import shared_issuance_cover as catalog
import shared_manifest_source as carry


TAG=b'PSprior1'
B=256


def choose(route_keys):
    keys=sorted(route_keys); require(len(keys)==len(set(keys)),'duplicate original key route')
    if len(keys)<2:return None
    candidates=set()
    for a,b in zip(keys,keys[1:]):
        at=256-(a^b).bit_length()
        if at<255:candidates.add((at,a>>(256-at)))
    picks=[]
    for at,prefix in candidates:
        start=prefix<<(256-at); step=1<<(254-at)
        cuts=[bisect_left(keys,start+i*step) for i in range(5)]
        counts=[b-a for a,b in zip(cuts,cuts[1:])];mask=sum((c>0)<<i for i,c in enumerate(counts))
        sparse=[counts[2*x]+counts[2*x+1] for x in (0,1) if ((mask>>(2*x))&3) in (1,2)]
        # Prefer a nontrivial split with at least one previously occupied row requiring a skipped-bit guard.
        rank=0 if mask.bit_count()==3 else 1 if mask in (6,9) else 2 if mask==15 else 3
        picks.append(((rank,-max(sparse,default=0),at,prefix),[at,prefix,mask]))
    return min(picks)[1] if picks else None


def begin(trust,host,notes,epoch,size,wire):
    tag,raw,signed,normalized=caps.decode(wire);require(tag==TAG,'wrong original training document')
    with TemporaryDirectory() as tmp:
        rec=Path(tmp)/'original';rec.write_bytes(raw);original=carry.authenticate(trust,rec,host)
    require((original.epochs,original.size)==(epoch,size),'later semantic source at an earlier decision')
    source=carry.disclose(original,signed,normalized,notes);data=source.binary
    plan=choose(source.by_key)
    require(plan is not None,'earlier terms contain no distinct usable hash-prefix pair')
    return caps.encode([TAG,trust.policy,trust.rules().scope,trust.raw_image,data[1].wire(),data[2],data[3],plan])


def attach(trust,host,notes,native,pin,held,wire,*,mode='causal'):
    require(sha256(held).digest()==pin and mode in ('causal','retro'),'wrong retained earlier authority or swap method')
    tag,policy,scope,id_,record,signed_then,old_signed,chosen=caps.decode(held)
    require(tag==TAG and (policy,scope,id_)==(trust.policy,trust.rules().scope,trust.raw_image),'different authentic original source scope')
    f=Reader(record);old=binary.Endpoint.parse(f);f.done()
    tag,raw,signed,paths,views_wire,rewrites=caps.decode(wire)
    require(tag==b'PSgrow01','incorrect later original source')
    with TemporaryDirectory() as tmp:
        file=Path(tmp)/'BI';file.write_bytes(raw);source=binary.verify_source(trust,native,[file],host,signed,notes)
    last=source[1];epochs=range(last.index+1)
    views,clocks,work=origin_extension(source,(old,signed_then,old_signed,None,None),paths,[(e,) for e in epochs],views_wire)
    require(len(rewrites)==last.index-(old.index if mode=='causal' else 0),'different protected original calendar')
    roots=[views[e].mapping for e in epochs];tests=Tests(B);audits=[]
    for e,entry in enumerate(rewrites,old.index+1 if mode=='causal' else 1):
        if mode=='causal':
            at,prefix,first_mask=chosen;p,q=B+at,B+at+1
            auth={'region':(at,prefix<<(256-at)),'prior_mask':first_mask};packet=entry
        else:p,q,packet=entry;auth={}
        oldroot=views[e].mapping
        decision=verify(tests,oldroot,p,q,packet,exact=True,original_root=oldroot,**auth)
        roots[e]=decision.root
        audits.append(dict(epoch=e,mask=decision.distribution,wire=len(packet),**decision.work))
    license=caps.encode([b'PSheads1',B,roots,[views[e].encode() for e in epochs]])
    return license,dict(work,certificate_stages=audits,earlier_plan=chosen,mode=mode)


def query(license,pin,questions,packets):
    require(sha256(license).digest()==pin and len(packets)==len(questions),'different authenticated rebracketing session')
    tag,B,roots,views=caps.decode(license);require(tag==b'PSheads1' and len(roots)==len(views),'unbound certified window roots')
    tests=Tests(B);out=[]
    for (e,n,root,k,low,hi,latest,expected),p in zip(questions,packets,strict=True):
        require(type(e)is int and 0<=e<len(views),'incorrect old native release');state=State.decode(views[e])
        require(state.mapping==expected,'different original BI root in client request')
        out.append(names.read(tests,roots[e],state,(k,n,root,low,hi,latest),p,verify_point=feature_verify))
    return tuple(out)


def ordinary(trust,host,notes,native,pin,held,requests,wire):
    """Direct original implementation with the same time checks, sharing the ordinary query's source catalogue."""
    import rank_batch_service
    require(sha256(held).digest()==pin,'different retained earlier original')
    tag,policy,scope,image,record,n,h,_=caps.decode(held)
    require(tag==TAG and (policy,scope,image)==(trust.policy,trust.rules().scope,trust.raw_image),'different prior origin')
    r=Reader(record);old=binary.Endpoint.parse(r);r.done();tag,receipt,signed,paths,body=caps.decode(wire)
    require(tag==b'PSplain1','wrong ordinary temporal response')
    with TemporaryDirectory() as tmp:
        f=Path(tmp)/'source';f.write_bytes(receipt);src=binary.verify_source(trust,native,[f],host,signed,notes)
    obj=caps.decode(body);ids={q[0] for q in requests}
    require(len(obj)==4 and {old.index,src[1].index}<=ids,'this matched batch needs verified old and new query pins')
    origin_extension(src,(old,n,h,None,None),paths,requests,obj[1]);return rank_batch_service.read(src,requests,body)[0]
