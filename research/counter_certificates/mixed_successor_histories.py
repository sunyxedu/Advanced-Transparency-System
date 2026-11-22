"""One native-BI/successor session with shared raw data, certified source clocks and augmented chronological subtrees."""

from bisect import bisect_left,bisect_right
from struct import pack

from compact_snapshot_hash import get_points,put_points
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import extended_successor as chain
import joint_binary_map as joint
from monotone_graph import Reader
from packed_digit_runs import require
from scaled_go_rank_control import directory,restore
import shared_chronology_evidence as raw
import shared_group_boundaries as fact
import shared_issuance_cover as issued
import shared_native_histories as native
from shared_window_service import release
from single_successor_index import K0,key_step
from snapshot_window_service import parameters


def mask(total,indices):
    enc=bytearray((total+7)//8)
    for k in indices:enc[k//8]|=1<<(k%8)
    ids=set(indices)
    options=[b'\0'+enc]
    for tag,ks in [(1,sorted(ids)),(2,[k for k in range(total) if k not in ids])]:
        options.append(bytes([tag])+(put_points(ks) if ks else b''))
    return min(options,key=lambda b:(len(b),b))


def unmask(n,encoded):
    require(type(encoded) is bytes and encoded,'invalid key assignment')
    if encoded[0]==0:
        require(len(encoded)==1+(n+7)//8 and (not n%8 or not encoded[-1]>>(n%8)),'wrong key selector length')
        return {i for i in range(n) if encoded[1+i//8]>>(i%8)&1}
    require(encoded[0] in (1,2),'unknown key selector')
    r=Reader(encoded[1:]);s=set(get_points(r,n,n)) if r.data else set();r.done()
    return s if encoded[0]==1 else set(range(n))-s


class PreviousStates:
    """Compute only externally certified BI key prefixes actually requested by the immutable sibling decoder."""
    def __init__(self,positions,hashes):
        self.pos={route(k):v for k,v in positions.items()}
        self.rank={(p,k):j for k,qs in self.pos.items() for j,p in enumerate(qs)}
        self.hashes=hashes
        self.prefix={}
        self.joins=0

    def keys(self):return self.rank.keys()

    def __getitem__(self,pair):
        p,k=pair;j=self.rank[pair];ps=self.pos[k]
        chain=self.prefix.setdefault(k,[K0])
        while len(chain)<=j:
            i=len(chain)-1;b=ps[i];prev=ps[i-1]+1 if i else 0
            chain.append(key_step(prev,chain[-1],b,self.hashes[b]));self.joins+=1
        return (ps[j-1]+1 if j else 0),chain[j]


def partition(q,selected):
    active=sorted(native.tasks(q));idx=unmask(len(active),selected)
    left={active[j] for j in idx}
    a=[v for v in q if v[3] in left]
    b=[v for v in q if v[3] not in left and v[4]<v[5]]
    require(a and b,'use a direct proof for a single source')
    return active,left,a,b


def validate_views(original,role,q,native_index,ids,role_open,bi_open):
    role_views,clocks=issued.verify_with_clocks(original,ids,role_open)
    if role=='ordinary':
        require(bi_open==b'','redundant original BI proof')
        return role_views,role_views
    bi,bc=issued.verify_with_clocks(native_index,ids,bi_open)
    require(all((bi[i].size,bi[i].raw,bc[i])==(*release(role,role_views[i])[:2],clocks[i]) for i in ids),
            'different original native cutoff')
    return role_views,bi


def build(s,ix,role,q,selected,mode,all_positions,plan=None,*,compact=False,hash_price=0,use_helpers=True,optimize=False):
    asks=native.tasks(q);keys=sorted(asks)
    choice=mask(len(keys),[j for j,k in enumerate(keys) if k in selected])
    _,left,qa,qb=partition(q,choice)
    bkeys=sorted(left);sa=set(native.tasks(qb))
    ends=[v.size for v in s.views['ordinary']]
    cover=native.choose(ends,native.tasks(qa),mode)
    ids=sorted({len(ends)-1,*(r[0] for r in q),*cover.values()})
    rv={i:s.views[role][i] for i in ids};bv={i:s.views['ordinary'][i] for i in ids}
    end_size,end_raw,_=release(role,rv[ids[-1]])
    normalized,pins=parameters(role,s.sources[role],rv,q,end_size,end_raw)
    qr={route(k):asks[k] for k in sa}
    positions={k:tuple(all_positions.get(k,())[:bisect_left(all_positions.get(k,()),ends[cover[k]])]) for k in bkeys}
    _,bp=native.values_for(qa,positions)
    sps={p for key,qs in qr.items() for p in chain.selected(ix.by_key.get(key,()),qs)}
    result=set(bp)|sps
    disclosed_source={p:s.raw[p] for p in result}
    rawproof,known=raw.produce(s.tree,pins,{release(role,v)[0]:release(role,v)[1] for v in rv.values()},disclosed_source)
    bi_origin=set(p for seq in positions.values() for p in seq)
    paid=dict(known);paid.update((p,ix.raw[p]) for p in bi_origin|result)
    inst=chain.Instance(ix,qr,end_size,paid)
    helpers={(p,route(k)) for k,seq in positions.items() for p in seq} if use_helpers else ()
    solver_info=None
    if optimize:
        from successor_replay_optimum import cost,solve
        require(plan is None,'cannot both supply and optimize chronological spans')
        chains,solver_info=solve(inst,hash_price=hash_price,external=helpers)
    else:chains=inst.mandatory if plan is None else {k:v for k,v in plan.items() if k in inst.mandatory}
    inner,work=chain.make(inst,chains,s.raw,compact=compact,hash_price=hash_price,outside=helpers)
    if solver_info is not None and not compact:require(cost(work,inst,hash_price)==solver_info['score'],'different detached solver tariff')
    is_compact,fields=chain.unpack(inner)
    _,_,_,scpos,_,_=chain.geometry(len(ix.rows),len(ix.names),qr,end_size,inner)
    fields[3]=fields[4]=b''
    inner=chain.packed(fields,is_compact)
    hints=fact.solve(positions,lambda k,p:bisect_right(ends,p),[v.size for v in bv.values()])
    paths=[]
    for i in sorted(set(cover.values())):
        names=[k for k in bkeys if cover[k]==i];rs=[route(k) for k in names];ordered=sorted(rs)
        old=joint.old_cut(s.ordinary.native[i],ordered,0,len(ordered))
        paths.append(directory(old,{k:j for j,k in enumerate(rs)}))
    extra=sorted((bi_origin|{p for seq in scpos.values() for p in seq})-result-known.keys())
    body=[b'SCmix001',choice,native.encode_covers(cover,bkeys,ids[-1]),s.catalogues[role].prove(ids),
          s.catalogues['ordinary'].prove(ids) if role!='ordinary' else b'',rawproof,
          [put_points(positions[k]) if positions[k] else b'' for k in bkeys],hints.wire(),paths,inner,
          [s.raw[p] for p in sorted(result)],b''.join(ix.raw[p] for p in extra),use_helpers]
    return body,dict(native_keys=len(left),chain_keys=len(sa),raw_output_bodies=len(result),native_groups_hints=len(hints.selected),
                     ghost_hashes=len(extra),inner_solver=solver_info,chronological_subtree_refs=work['derived_frontiers'],
                     reconstructed_row_leaves=work['derived_points'],original_covers=sorted(set(cover.values())))


def read(sc,original_bi,q,body):
    require(type(body) is list and len(body)==13 and body[0]==b'SCmix001','wrong shared native/rolling session')
    _,choice,code,rvp,bvp,rawproof,locations,hints,paths,inner,records,unknown,use_helpers=body
    require(type(use_helpers) is bool,'wrong cross-index helper choice')
    active,left,qa,qb=partition(q,choice);bkeys=sorted(left)
    role=sc.native.kind;original=sc.native.native;end=sc.native.anchor.last
    covers=native.decode_covers(code,bkeys,original_bi[1].index)
    ids=sorted({end.epoch,*(r[0] for r in q),*covers.values()})
    rv,bv=validate_views(original,role,q,original_bi,ids,rvp,bvp)
    normalized,pins=parameters(role,original,rv,q,end.size,end.raw)
    qr={route(k):v for k,v in native.tasks(qb).items()}
    require(len(locations)==len(bkeys) and len(paths)==len(set(covers.values())),'incomplete shared BI sources')
    positions={};native_requests=native.tasks(qa)
    for k,bits in zip(bkeys,locations,strict=True):
        r=Reader(bits);limit=bv[covers[k]].size
        require(all(hi<=limit for lo,hi,last in native_requests[k]),'earlier cover does not contain request bounds')
        positions[k]=tuple(get_points(r,limit,limit)) if bits else ();r.done()
    bp_out,wants=native.values_for(qa,positions)
    fields,_,_,scpos,swants,_=chain.geometry(sc.n,sc.keys,qr,end.size,inner)
    require(fields[3]==b'' and fields[4]==b'','duplicated original payload table')
    selected=sorted(wants|swants);require(len(selected)==len(records) and all(type(v) is bytes for v in records),'different shared original bodies')
    raw_table=dict(zip(selected,records,strict=True))
    hs=raw.verify(pins,{release(role,v)[0]:release(role,v)[1] for v in rv.values()},raw_table,rawproof)
    for p,v in raw_table.items():
        h=TreeHash.leaf(v);require(hs.setdefault(p,h)==h,'wrong common original value')
    origs=sorted({p for seq in positions.values() for p in seq})
    ghost=sorted((set(origs)|{p for seq in scpos.values() for p in seq})-hs.keys())
    require(type(unknown) is bytes and len(unknown)==32*len(ghost),'different shared unreturned hash material')
    hs.update((p,unknown[j*32:j*32+32]) for j,p in enumerate(ghost))
    cuts=fact.read(origs,[v.size for v in bv.values()],hints);xs=native.typed_items(positions,cuts,hs)
    for i,path in zip(sorted(set(covers.values())),paths,strict=True):
        names=[k for k in bkeys if covers[k]==i]
        restore(path,[route(k) for k in names],[xs[k] for k in names],bv[i].mapping)
    ff=list(fields);ff[3]=b''.join(pack('>I',len(raw_table[p]))+raw_table[p] for p in sorted(swants))
    shared=PreviousStates(positions,hs) if use_helpers else None
    sc_answers=chain.read(sc.n,sc.keys,sc.vector,sc.terminals,qr,end.size,hs,
                          chain.packed(ff,inner[:8]==chain.COMPACT),outside=shared)
    found={tuple(x):tuple((p,raw_table[p]) for p in rr) for x,rr in zip(qa,bp_out,strict=True)}
    result=[]
    for req in q:
        _,_,_,k,lo,hi,last,_=req
        result.append(() if lo==hi else found[tuple(req)] if k in left else sc_answers[route(k),lo,hi,last])
    return tuple(result),dict(external_chain_steps=shared.joins if shared else 0)
