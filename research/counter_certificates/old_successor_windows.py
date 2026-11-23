"""Authenticate actual old immutable occurrence roots and cover missing historical terminals from one stock source."""

from bisect import bisect_left

from ct_cold_disclosure import TreeHash
import flat_sorted_source as flat
import compact_snapshot_hash as compact
import snapshot_hash_archive as flat_index
from historical_successor_peaks import HistoricalPaths
from monotone_graph import Reader
from packed_digit_runs import require
import rank_envelope_batch as rank
from rfc_catalog_query import inclusion_path, verify_inclusion
import shared_issuance_cover as issued
from shared_window_service import release
from single_successor_index import K0, check_multi, key_step, ke, key_field, multiproof, successor, terminal
from snapshot_window_service import parameters
from vindex_history import digest, uint


TAG = b'SColdwin'


def contour(cut,pins):
    data = bytearray()
    rank._raw_packet(cut,rank._params(cut.n,pins),(),pins,data)
    return bytes(data)


def check_contour(n,pins,data):
    r = Reader(data)
    rank._read_raw(n,rank._params(n,pins),(),pins,{},r)
    r.done()


def historical_bundle(material,index,ids):
    mid = [i for i in ids if i not in (0,len(material.cuts)-1)]
    projected = {material.cuts[i].count:index.occ.at(material.cuts[i].count).root for i in ids}
    counts = sorted(projected)
    wire = contour(index.occ.at(index.occ.count),projected)
    return [[material.cuts[i].wire() for i in mid],multiproof(material.catalogue,[i-1 for i in mid]),
            [projected[n] for n in counts if n not in (0,index.occ.count)],wire]


def open_bundle(approved,ids,views,clocks,bundle,held=None):
    cuts = {0:flat.GENESIS,approved.native.anchor.last.epoch:approved.native.anchor.last}
    mid = [i for i in ids if i not in cuts]
    fields,path,prior_roots,wire = bundle
    require(type(fields) is list and len(fields)==len(mid),'missing earlier original source count')
    points = {}
    for i,field in zip(mid,fields):
        r = Reader(field)
        cut = flat.Cut.parse(r)
        r.done()
        require(cut.epoch==i,'different original cutoff')
        cuts[i] = cut
        points[i-1] = cut.leaf()
    check_multi(approved.native.anchor.last.epoch,approved.native.anchor.catalogue,points,path)
    for i in ids:
        size,raw,_ = release(approved.native.kind,views[i])
        cut = cuts[i]
        require((size,raw,clocks[i])==(cut.size,cut.raw,cut.chain) and cut.count<=approved.n,
                'different signed issuance and projected occurrence cutoff')
    roots = {0:TreeHash.empty,approved.n:approved.vector}
    sizes = sorted({cuts[i].count for i in ids}-roots.keys())
    require(type(prior_roots) is list and len(prior_roots)==len(sizes),'wrong historical occurrence roots')
    roots.update(zip(sizes,prior_roots))
    check_contour(approved.n,roots,wire)
    if held is not None:
        require(all(i in ids and v==roots[cuts[i].count] for i,v in held.items()),'different held old occurrence root')
    return cuts,roots


def _window(index,raw,old,history,key,lo,hi,last):
    if lo==hi or old.count==0:
        return []
    ps = index.by_key.get(key,())
    if not ps:
        j = bisect_left(index.names,key)
        prior = index.names[j-1] if j else None
        after = index.next[prior]
        i = index.head_id.get(prior,0)
        state = index.chains[prior][-1] if prior is not None else K0
        pos = index.by_key[prior][-1]+1 if prior is not None else 0
        return [3,i,ke(prior) if prior is not None else b'',ke(after) if after is not None else b'',pos,state,
                list(inclusion_path(index.term.at(index.term.count),i))]
    a,b = bisect_left(ps,lo),bisect_left(ps,hi)
    a = max(a,b-1) if last else a
    seed = [ps[a-1]+1,index.chains[key][a]] if a else []
    hits = [[p,raw[p]] for p in ps[a:b]]
    f = bisect_left(ps,old.size)
    end = b
    eligible = history.plan(old.count)
    while end<f and not eligible.allows(index.occ_id[key,ps[end]]):
        end += 1
    ghosts = [[p,index.raw[p]] for p in ps[b:end]]
    if end < len(ps):
        p = ps[end]
        i = index.occ_id[key,p]
        if end < f:
            path,_ = history.at(old.count,i)
            return [0,seed,hits,ghosts,i,p,list(path)]
        path = inclusion_path(index.occ.at(index.occ.count),i)
        return [1,seed,hits,ghosts,i,p,list(path)]
    i = index.head_id[key]
    after = index.next[key]
    path = inclusion_path(index.term.at(index.term.count),i)
    return [2,seed,hits,ghosts,i,ke(after) if after is not None else b'',list(path)]


def verify_window(approved,cut,old_root,key,lo,hi,last,proof,extra):
    require(0<=lo<=hi<=cut.size,'window is outside original cutoff')
    if lo==hi or not cut.count:
        require(proof==[],'unused empty-cut information')
        return ()
    require(type(proof) is list and len(proof)==7 and type(proof[0]) is int,'wrong old-window proof')
    mode = proof[0]
    if mode==3:
        _,i,l,r,pos,state,path = proof
        left,right = key_field(l),key_field(r)
        require((left is None or left<key) and (right is None or right>key) and (i==0)==(left is None)
                and uint(pos) and pos<=approved.native.anchor.last.size and digest(state)
                and ((pos==0 and state==K0) if left is None else pos>0),'incorrect terminal absence interval')
        verify_inclusion(approved.keys+1,i,terminal(left,right,pos,state),approved.terminals,tuple(path))
        return ()
    _,seed,hits,ghosts,i,guard,path = proof
    require(mode in (0,1,2) and type(hits) is list and type(ghosts) is list and len(ghosts)<=extra
            and (not last or len(hits)<=1),'invalid old answer/continuation size')
    if seed:
        prev,state = seed
        require(uint(prev) and prev>0 and digest(state),'wrong initial occurrence state')
    else:
        prev,state = 0,K0
    require(prev<=(hits[0][0] if last and hits else lo),'unproved left window boundary')
    result = []
    for p,body in hits:
        require(uint(p) and lo<=p<hi and prev<=p and type(body) is bytes,'wrong historical original')
        state = key_step(prev,state,p,TreeHash.leaf(body))
        prev = p+1
        result.append((p,body))
    for p,h in ghosts:
        require(uint(p) and hi<=p<cut.size and prev<=p and digest(h),'wrong past continuation')
        state = key_step(prev,state,p,h)
        prev = p+1
    if mode in (0,1):
        require(uint(guard) and hi<=guard<approved.native.anchor.last.size and prev<=guard,'wrong right guard')
        require((guard<cut.size and i<cut.count) if mode==0 else (guard>=cut.size and i>=cut.count),
                'guard belongs to a different occurrence prefix')
        verify_inclusion(cut.count if mode==0 else approved.n,i,successor(key,guard,prev,state),
                         old_root if mode==0 else approved.vector,tuple(path))
    else:
        after = key_field(guard)
        require(i>0 and 0<prev<=cut.size and (after is None or key<after),'false virtual terminal')
        verify_inclusion(approved.keys+1,i,terminal(key,after,prev,state),approved.terminals,tuple(path))
    return tuple(result)


def build(data,index,material,kind,requests,extra,joins,history=None,*,parent_archive=None,extra_epochs=()):
    last = material.cuts[-1]
    ids = sorted({last.epoch,*extra_epochs,*(q[0] for q in requests)})
    views = {i:data.views[kind][i] for i in ids}
    norm,pins = parameters(kind,data.sources[kind],views,requests,last.size,last.raw)
    if parent_archive is None:
        if history is None:
            final = index.occ.at(index.occ.count)
            history = HistoricalPaths([material.cuts[i].count for i in ids],extra,joins,final.subroot)
        questions = [(q[0],*item) for q,item in zip(requests,norm)]
        table = [_window(index,data.raw,material.cuts[i],history,k,lo,hi,flag)
                 for i,k,lo,hi,flag in sorted(set(questions))]
    else:
        bound = max((hi for _,_,hi,_ in norm),default=0)
        i = next(i for i in ids if material.cuts[i].size >= bound)
        view = parent_archive.snapshot(i)
        require((view.head.count,view.head.digest)==(material.cuts[i].count,material.cuts[i].digest),
                'incorrect parent sorted source')
        table = [b'BHasked01',i,compact.compact(view.head,norm,view.prove(norm,data.raw))]
    return [TAG,extra,data.catalogues[kind].prove(ids),contour(data.tree.at(last.size),pins),
            historical_bundle(material,index,ids),table]


def read(approved,requests,packet,*,held=None,extra_limit=None):
    require(approved.name=='per-key' and type(packet) is list and len(packet)==6 and packet[0]==TAG,
            'incorrect original successor source')
    _,b,history,raw,bundle,table = packet
    require(uint(b) and (extra_limit is None or b<=extra_limit),'wrong original continuation budget')
    original = approved.native
    last = original.anchor.last
    ids = sorted({last.epoch,*(held or ()),*(q[0] for q in requests)})
    views,clocks = issued.verify_with_clocks(original.native,ids,history)
    norm,pins = parameters(original.kind,original.native,views,requests,last.size,last.raw)
    check_contour(last.size,pins,raw)
    cuts,roots = open_bundle(approved,ids,views,clocks,bundle,held)
    if type(table) is list and len(table)==3 and table[0]==b'BHasked01':
        i = table[1]
        require(uint(i) and i in ids and all(hi<=cuts[i].size for _,_,hi,_ in norm),
                'parent index does not cover all queried windows')
        return flat_index.read(cuts[i],norm,table[2]),dict(epochs=len(ids),parent_cover=i)
    questions = [(q[0],*v) for q,v in zip(requests,norm)]
    unique = sorted(set(questions))
    require(type(table) is list and len(table)==len(unique),'incomplete historical keyed session')
    answers = {}
    for q,proof in zip(unique,table):
        i,k,lo,hi,flag = q
        cut = cuts[i]
        answers[q] = verify_window(approved,cut,roots[cut.count],k,lo,hi,flag,proof,b)
    return tuple(answers[q] for q in questions),dict(epochs=len(ids),unique=len(unique))
