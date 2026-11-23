"""Sublinear reads under original BI receipts with chronological Patricia proofs on chosen covering issuances."""

from bisect import bisect_right
from collections import defaultdict
from pathlib import Path
from tempfile import TemporaryDirectory

from ct_balance_log import route
from balance_radix import Head
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import nested_binary_control as typed
import nested_terminal as terminal
from packed_digit_runs import require
import rank_envelope_batch as rank
import rank_inferred_batch as inferred
import request_issuance_delta as compact
import shared_issuance_cover as catalogue
import shared_native_histories as history
from snapshot_window_service import parameters
from temporal_patricia_directory import Bank,encode,decode


def shards(q):
    return {k:v for k,v in history.tasks(q).items() if v}


def context(source,views,q,covers):
    end=source[1].state
    _,pins=parameters('ordinary',source,views,q,end.size,end.raw)
    actual={v.size:v.raw for v in views.values()};norm={};jobs=defaultdict(list)
    for i,n,h,k,lo,hi,last,_ in q:
        if lo==hi:continue
        require(hi<=views[covers[k]].size,'key horizon exceeds covering original release')
        cut=end.size if n in actual else n
        norm[k,n,lo,hi,last]=k,cut,lo,hi,last
        jobs[k].append((cut,lo,hi,last))
    return pins,jobs,norm


def _columns(keys,covers,seeds):
    by=defaultdict(list)
    for e,depth in seeds:by[e]
    for k in keys:by[covers[k]].append(k)
    return sorted(by.items())


def _meta(item):
    if item is None:return None
    return [] if item.inputs==1 else [item.inputs,item.height,item.root]


def excludes(h,asks):
    """Empty using only present-key fields actually sealed in an original Patricia leaf."""
    return all(h.last<=lo or (h.count==1 and (h.last<=lo or h.last>hi)) for _,lo,hi,_ in asks)


def assemble(value,r):
    if value is None:
        require(not r,'unexpected historic indexed root');return None
    require(type(value) is list and len(value) in (0,3) and len(r)==1,'missing native historical root')
    if not value:return terminal.one(r[0])
    inputs,height,ending=value
    require(type(inputs) is int and inputs>1,'incorrect native group count')
    result=terminal.Item(inputs,height,r[0],ending);result.encode();return result


def _order(by,reverse):
    require(type(reverse) is int and reverse in (0,1),'invalid historical proof order')
    return by[::-1] if reverse else by


def build(s,q,mode='common',*,seeds=(),temporal=True,prepared=None,reverse=0,head_only=False):
    source=s.sources['ordinary'];cutoff=source[1].index
    ends=[v.size for v in s.views['ordinary']];asks=shards(q);keys=sorted(asks);covers=history.choose(ends,asks,mode)
    seeds=list(seeds);depth=dict(seeds);by=_columns(keys,covers,seeds)
    require(len(depth)==len(seeds) and all(0<e<=cutoff and 0<z<=256 for e,z in seeds),'invalid optional historical seed')
    ids=sorted({cutoff,*(x[0] for x in q),*(e for e,_ in by)})
    held=s.catalogues['ordinary'].prove(ids);views={i:s.views['ordinary'][i] for i in ids}
    pins,jobs,_=context(source,views,q,covers)
    nodes={};items={}
    for k in keys:
        clock,versions=s.ordinary.versions.get(route(k),((),()))
        j=bisect_right(clock,ends[covers[k]])-1;head=versions[j] if j>=0 else None
        nodes[k]=[head.history] if head else [];items[k]=head.item if head else None
    short={k for k in keys if head_only and items[k] is not None and excludes(typed.head(items[k]),jobs[k])}
    paths=[];bank=Bank(route(k) for k in keys);work=[]
    for e,ns in _order(by,reverse):
        routes=[route(k) for k in ns];heads=[typed.head(items[k]) for k in ns]
        size=views[e].size
        b=encode(s.ordinary.native[e],routes,heads,bank,at=size,reuse=temporal,depth=depth.get(e,0))
        work.append(decode(b,views[e].mapping,routes,heads,bank,at=size,reuse=temporal,
                           items=[None if k in short else items[k] for k in ns]));paths.append(b)
    lookup=(source[1].state.raw,tuple((k,covers[k],tuple(jobs[k])) for k in keys),tuple(sorted(pins)),tuple(sorted(short)))
    if prepared is not None and lookup in prepared:body=prepared[lookup]
    else:
        forest={k:nodes[k] for k in keys if k not in short};needed={k:jobs[k] for k in forest}
        loc={k:rank.batch_positions(forest[k],needed[k]) for k in forest}
        body,_=inferred.encode(s.tree.at(ends[-1]),forest,needed,loc,pins,s.raw,derive_roots=True,bulk=True)
        if prepared is not None:prepared[lookup]=body
    return [b'TPread01',history.encode_covers(covers,keys,cutoff),[reverse,[list(v) for v in seeds]],
            compact.transform(held,ids,cutoff,q,encode=True),paths,
            [[b'H',items[k].ref.last+1,items[k].ref.count,typed.head(items[k]).posting] if k in short else
             _meta(items[k]) for k in keys],body],work


def read(source,q,obj,*,temporal=True):
    require(type(obj) is list and len(obj)==7 and obj[0]==b'TPread01','wrong historical Patricia service')
    _,code,(reverse,seeds),held,paths,metadata,payload=obj
    cutoff=source[1].index;keys=sorted(shards(q));covers=history.decode_covers(code,keys,cutoff)
    require(type(seeds) is list and all(type(pair) is list and len(pair)==2 and
            type(pair[0]) is int and type(pair[1]) is int and 0<pair[0]<=cutoff and 0<pair[1]<=256 for pair in seeds)
            and seeds==sorted(seeds) and len(dict(seeds))==len(seeds),'invalid temporal opening plan')
    by=_columns(keys,covers,seeds);ids=sorted({cutoff,*(x[0] for x in q),*(e for e,_ in by)})
    views=catalogue.verify(source,ids,compact.transform(held,ids,cutoff,q,encode=False))
    pins,jobs,norm=context(source,views,q,covers)
    require(type(metadata) is list and len(metadata)==len(keys) and type(paths) is list and len(paths)==len(by),
            'missing native key or issuance evidence')
    meta=dict(zip(keys,metadata,strict=True));short={}
    for k,x in meta.items():
        if type(x) is list and len(x)==4:
            require(x[0]==b'H','invalid original head-only reference')
            h=Head(*x[1:]);h.encode();require(excludes(h,jobs[k]),'native head alone does not exclude the request')
            short[k]=h
    declared={k:() if x is None else (None,) for k,x in meta.items() if k not in short}
    work=[]
    def bind(refs):
        items={k:assemble(meta[k],refs[k]) for k in declared};bank=Bank(route(k) for k in keys)
        for (e,ns),path in zip(_order(by,reverse),paths,strict=True):
            work.append(decode(path,views[e].mapping,[route(k) for k in ns],
                               [short[k] if k in short else typed.head(items[k]) for k in ns],
                               bank,at=views[e].size,reuse=temporal,items=[items.get(k) for k in ns]))
    answers,stats=inferred.read(source[1].state.size,declared,{k:jobs[k] for k in declared},pins,payload,bind_roots=bind)
    return tuple(() if lo==hi or k in short else answers[norm[k,n,lo,hi,last]] for _,n,_,k,lo,hi,last,_ in q),dict(
        directory=work,directory_bytes=sum(map(len,paths)),catalogue_bytes=len(held),posting=stats)


def cold(trust,image,host,notes,q,packet,*,temporal=True,request_wire=None):
    from check_source_cut_transport import restore as seal_bytes
    from licensed_record_projection import issued_endpoint
    from multihead_repair_receiver import transport
    import request_dictionary_transport as dictionary
    import shared_window_genesis_head as signed
    if packet.startswith(dictionary.TAG):
        require(request_wire is not None,'missing original request compression dictionary')
        obj=caps.decode(dictionary.decode(packet,request_wire,q,False)[3:])
    else:obj=transport(packet)
    require(type(obj) is list and len(obj)==4 and obj[0]==b'TPcold01','wrong original source envelope')
    _,seal,signature,body=obj
    with TemporaryDirectory() as area:
        file=Path(area)/'original.receipt';file.write_bytes(seal_bytes(seal))
        end,state=issued_endpoint('ordinary',trust,verified_journal(host,image,file))
        high,root=signed.read_digest(trust.origin,state.size,state.raw,signature,notes)
        source=(trust.rules(),end,high,root)
    return read(source,q,body,temporal=temporal)
