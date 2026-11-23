"""Correct a public posting prediction with finite lists, then bind every history to its genuine native root."""

from bisect import bisect_left,bisect_right
from collections import defaultdict
from math import comb,prod

from certified_posting_incidence import allocation,hints,ranges,subset_at,subset_rank
from check_ct_certified_service import policy
from compact_manifest_projection import natural
from compact_snapshot_hash import get_points,put_points
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
import external_prefix_caps as cbor
from group_native_bi import requested_leaves
from monotone_graph import Reader
import native_incidence_windows as native
import nested_postings as hist
from packed_digit_runs import require
import registered_window as registered
import scaled_go_rank_control as directory
import shared_chronology_evidence as bridge
import shared_group_boundaries as boundaries
import shared_issuance_cover as issued
import shared_native_histories as full
from shared_window_service import release
import snapshot_window_service as windows
from vindex_history import uint


def _basis(kind,keys,covers,paths,sizes):
    by=defaultdict(list)
    for k in keys:
        by[covers[k]].append(k)
    require(len(paths)==len(by),'missing original key cover')
    present={}
    for e,path in zip(sorted(by),paths):
        ks=by[e]
        if kind=='ordinary':
            ids=requested_leaves(path,len(ks))
        else:
            require(kind=='grouped' and type(path) is list and len(path)==len(ks)
                    and all(type(x) is list and len(x)>=2 and uint(x[1]) for x in path),'invalid registered key set')
            ids=[i for i,x in enumerate(path) if x[1]%4!=registered.ABSENT]
        for j in ids:present[ks[j]]=sizes[e]
    return by,present


def _predict(present,points,bodies,method,reader,wasm,trusted_policy):
    require(type(method) is int and method in (0,1),'unknown public predictor')
    pred={k:[] for k in present};calls=0
    horizons=sorted((n,k) for k,n in present.items())
    if not horizons:
        require(not points,'advertised candidates for an empty set of keys')
        return pred,calls
    require(not points or points[-1]<horizons[-1][0],'candidate beyond every original coverage root')
    boundary=horizons[-2][0] if len(horizons)>1 else 0
    # Every pooled position belongs to at least one requested key. Above the
    # penultimate key horizon only one positive leaf can own it.
    if method and boundary and any(p<boundary for p in bodies):
        positions=sorted(bodies)
        with policy(reader,wasm,trusted_policy) as mapper:
            for i in range(0,len(positions),256):
                ps=positions[i:i+256]
                predicted=mapper([bodies[p] for p in ps])
                require(len(predicted)==len(ps),'incomplete candidate mapper execution')
                calls+=len(ps)
                for p,names in zip(ps,predicted):
                    if p<boundary:
                        for k in set(names):
                            if k in present and p<present[k]:pred[k].append(bisect_left(points,p))
    unique=horizons[-1][1]
    pred[unique].extend(range(bisect_left(points,boundary),len(points)))
    return pred,calls


def _negative(pred,ordinal,limit):
    l,r=ordinal,limit-1
    while l<r:
        m=(l+r)//2
        if m+1-bisect_right(pred,m)>ordinal:r=m
        else:l=m+1
    return l


class Correction:
    def __init__(self,keys,limits,pred,metadata):
        self.rows={};self.radices={}
        r=Reader(metadata);prior=-1
        while r.at<len(metadata):
            j=prior+1+natural(r);prior=j
            require(j<len(keys) and keys[j] in limits,'correction to an absent original key')
            k=keys[j];remove,add=natural(r),natural(r)
            n=limits[k];p=len(pred[k])
            require(remove+add>0 and remove<=p and add<=n-p,'impossible correction multiplicity')
            self.rows[k]=(remove,add)
            self.radices[k]=comb(p,remove)*comb(n-p,add)

    @staticmethod
    def make(keys,limits,pred,truth):
        meta=bytearray();ordinal={};prior=-1
        for j,k in enumerate(keys):
            if k not in limits:continue
            z=pred[k];actual=set(truth[k]);base=set(z)
            deleted=sorted(base-actual);added=sorted(actual-base)
            if not deleted and not added:continue
            meta.extend(varint(j-prior-1)+varint(len(deleted))+varint(len(added)));prior=j
            d=subset_rank(len(z),[bisect_left(z,x) for x in deleted])
            a=subset_rank(limits[k]-len(z),[x-bisect_left(z,x) for x in added])
            ordinal[k]=d*comb(limits[k]-len(z),len(added))+a
        return bytes(meta),ordinal

    def patched(self,key,number,pred,limit):
        if key not in self.rows:return tuple(pred)
        remove,add=self.rows[key];others=limit-len(pred)
        dr,ar=divmod(number,comb(others,add))
        deleted=set(subset_at(len(pred),remove,dr))
        added=[_negative(pred,i,limit) for i in subset_at(others,add,ar)]
        return tuple(sorted([p for j,p in enumerate(pred) if j not in deleted]+added))


def _mask(points,output):
    if len(output)==len(points):return b''
    bits=bytearray((len(points)+7)//8)
    for i,p in enumerate(points):
        if p in output:bits[i//8]|=1<<(i%8)
    return bytes(bits)


def _unmask(points,bits):
    if not bits:return points
    require(type(bits) is bytes and len(bits)==(len(points)+7)//8 and
            (not len(points)%8 or bits[-1]<1<<(len(points)%8)),'invalid original output mask')
    result=[p for i,p in enumerate(points) if bits[i//8]>>(i%8)&1]
    require(len(result)<len(points),'redundant full mask')
    return result


def _pool_groups(positions,marks,hashes):
    result={}
    cache={}
    for k,ps in positions.items():
        parts=defaultdict(list)
        for p in ps:parts[bisect_right(marks,p)].append(p)
        refs=[]
        for subset in parts.values():
            key=tuple(subset)
            if key not in cache:
                peaks=[]
                for j,p in enumerate(subset):hist.carry(j,peaks,hist.atom(p,hashes[p]),hist.join)
                cache[key]=hist.fold(peaks,hist.join)
            refs.append(cache[key])
        result[route(k)]=refs
    return result


def build(s,kind,q,*,mode='per-key',method=1,extra=0):
    asks=full.tasks(q);keys=sorted(asks)
    ends=[release(kind,v)[0] for v in s.views[kind]]
    covers=full.choose(ends,asks,mode)
    by=defaultdict(list)
    for k in keys:by[covers[k]].append(k)
    ids=sorted({len(ends)-1,*(v[0] for v in q),*by});views={i:s.views[kind][i] for i in ids}
    src=s.sources[kind]
    _,pins=windows.parameters(kind,src,views,q,ends[-1],release(kind,s.views[kind][-1])[1])
    paths=[native._anchors(s,kind,by[i],[route(k) for k in by[i]],[i],ends)[0] for i in sorted(by)]
    _,present=_basis(kind,keys,covers,paths,ends)
    truth={k:tuple(p for group in native._groups(s,kind,route(k),ends[covers[k]])
                   for p in native.frames._present(group)) for k in keys}
    _,required=full.values_for(q,truth)
    points=sorted({p for seq in truth.values() for p in seq})
    bodies={p:s.raw[p] for p in required}
    links,known=bridge.produce(s.tree,pins,{release(kind,v)[0]:release(kind,v)[1] for v in views.values()},bodies)
    pred,calls=_predict(present,points,bodies,method,s.reader,s.wasm,s.trust.policy)
    limits={k:bisect_left(points,n) for k,n in present.items()};ordinal={p:i for i,p in enumerate(points)}
    data,digits=Correction.make(keys,limits,pred,{k:[ordinal[p] for p in ps] for k,ps in truth.items()})
    corr=Correction(keys,limits,pred,data);radices=[];ranks=[]
    for e in sorted(by):
        n=1;j=0
        for k in by[e]:
            t=corr.radices.get(k,1);n*=t;j=j*t+digits.get(k,0)
        radices.append(n);ranks.append(j)
    caps,space=allocation(radices,extra)
    hint=hints(ranks,radices,caps)
    hints_calendar=boundaries.solve(truth,lambda k,p:bisect_right(ends,p),[release(kind,v)[0] for v in views.values()])
    additional=b''.join(TreeHash.leaf(s.raw[p]) for p in points if p not in required and p not in known)
    packet=[b'NPprior1',method,extra,full.encode_covers(covers,keys,len(ends)-1),s.catalogues[kind].prove(ids),
            links,paths,put_points(points) if points else b'',_mask(points,required),[bodies[p] for p in sorted(required)],
            additional,hints_calendar.wire(),data,hint]
    return packet,dict(predictor_original_calls=calls,corrected_keys=len(corr.rows),hint_bits=(space-1).bit_length(),
                       correction_header_bytes=len(data),trial_hint_bytes=len(hint),union_positions=len(points))


def read(source,kind,q,body,*,reader,wasm,maximum_extra=0):
    require(type(body) is list and len(body)==14 and body[0]==b'NPprior1','invalid native prediction packet')
    _,method,extra,coverwire,issuance,links,paths,locs,mask,records,extra_hashes,group_marks,metadata,hint=body
    require(uint(extra) and extra<=maximum_extra,'unknown native trial budget')
    asks=full.tasks(q);keys=sorted(asks);tip=source[1].index
    covers=full.decode_covers(coverwire,keys,tip)
    ids=sorted({tip,*(v[0] for v in q),*covers.values()});views=issued.verify(source,ids,issuance)
    ends={i:release(kind,v)[0] for i,v in views.items()};n,h,_=release(kind,views[tip])
    _,pins=windows.parameters(kind,source,views,q,n,h)
    require(all(all(hi<=ends[covers[k]] for _,hi,_ in asks[k]) for k in keys),'per-key cover precedes requested window')
    by,present=_basis(kind,keys,covers,paths,ends)
    require(type(records) is list and type(extra_hashes) is bytes,'invalid original body/hash pools')
    # Every listed member gets its hash from an actual body, an explicit digest,
    # a supplied raw frontier singleton, or the already authenticated first leaf.
    maximum=min(n,len(records)+len(extra_hashes)//32+len(cbor.encode(links))//32+2)
    r=Reader(locs);points=tuple(get_points(r,maximum,n)) if locs else ();r.done()
    wanted=_unmask(points,mask)
    require(type(records) is list and len(records)==len(wanted) and all(type(x) is bytes for x in records),
            'missing original bodies')
    bodies=dict(zip(wanted,records));known=bridge.verify(pins,{ends[i]:release(kind,v)[1] for i,v in views.items()},bodies,links)
    leaves=dict(known)
    for p,v in bodies.items():
        leaf=TreeHash.leaf(v);require(leaves.setdefault(p,leaf)==leaf,'returned body contradicts raw proof')
    missing=[p for p in points if p not in leaves]
    require(type(extra_hashes) is bytes and len(extra_hashes)==32*len(missing),'incorrect extra leaf hash count')
    leaves.update((p,extra_hashes[32*i:32*i+32]) for i,p in enumerate(missing))
    cuts=boundaries.read(points,ends.values(),group_marks)
    pred,calls=_predict(present,points,bodies,method,reader,wasm,source[0].policy)
    limits={k:bisect_left(points,n) for k,n in present.items()};corr=Correction(keys,limits,pred,metadata)
    radices=[prod(corr.radices.get(k,1) for k in by[e]) for e in sorted(by)]
    caps,_=allocation(radices,extra)
    actual={};tried=0
    for j,(e,band) in enumerate(zip(sorted(by),ranges(hint,radices,caps))):
        ks=by[e]
        for number in band:
            tried+=1;ps={}
            for k in reversed(ks):
                number,digit=divmod(number,corr.radices.get(k,1))
                ps[k]=tuple(points[i] for i in corr.patched(k,digit,pred[k],limits[k])) if k in present else ()
            try:
                if kind=='ordinary':
                    items=full.typed_items(ps,cuts,leaves)
                    directory.restore(paths[j],[route(k) for k in ks],[items[k] for k in ks],views[e].mapping)
                else:
                    grouprefs=_pool_groups(ps,cuts,leaves)
                    native._group_check(source,views,tip,e,ks,paths[j],{},grouprefs)
            except ValueError:
                continue
            actual.update(ps);break
        else:raise ValueError('uncorrected proposal does not reproduce the original directory')
    require(set(points)=={p for ps in actual.values() for p in ps},'candidate union not authorized by postings')
    answers,needed=full.values_for(q,actual)
    require(needed==bodies.keys(),'incorrect original output mask')
    return tuple(tuple((p,bodies[p]) for p in ps) for ps in answers),dict(predictor_calls=calls,
                                          native_root_trials=tried,verified_corrected_keys=len(corr.rows))
