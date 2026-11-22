"""Authenticate arbitrary omitted source bodies by one original cumulative mapper or issuer receipt and its exact frame chain."""

from collections import defaultdict
from hashlib import sha256
from struct import pack

import binary_historical_control as binary
from check_ct_certified_service import policy
import checkpoint_manifest as manifest
from checkpoint_service import State
import compact_manifest_projection as compact
from compact_snapshot_hash import get_points,put_points
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from ct_semantic_index import key_bytes,varint
from manifest_window_control import _answers,_required,_routes
from monotone_graph import Reader
import nested_binary_control as ordinary
import nested_postings as hist
from packed_digit_runs import require
from rank_page_cover import Directory
import registered_rows as grouped
from rfc_source_batch import aligned_widths
import selective_genesis_raw as raw_cut
from shared_manifest_source import _histories,stored_frame
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import release


def encode_positions(n,values):
    vals=sorted(values);skip=sorted(set(range(n))-set(vals))
    return min((b'\x00'+(put_points(vals) if vals else b''),b'\x01'+(put_points(skip) if skip else b'')),key=len)


def read_positions(n,encoded):
    r=Reader(encoded);invert=r.number(1);require(invert<=1,'bad retained-body bitmap')
    vals=set(get_points(r,n,n)) if r.at<len(r.data) else set();r.done()
    return set(range(n))-vals if invert else vals


def predictions(reader,wasm,expected,positions,bodies,enabled):
    result={}
    if enabled and positions:
        with policy(reader,wasm,expected) as project:
            for base in range(0,len(positions),128):
                ids=positions[base:base+128];vals=project([bodies[i] for i in ids])
                require(len(vals)==len(ids),'incomplete predicted labels')
                for i,ks in zip(ids,vals,strict=True):
                    require(all(key_bytes(k) for k in ks),'unknown projected key encoding')
                    result[i]=set(ks)
    return result


def patch_labels(q,n,direct,predicted,truth=None,wire=None):
    known=sorted({r[3] for r in q}|{k for names in predicted.values() for k in names})
    if truth is not None:
        changed={p:sorted(set(truth[p])^predicted.get(p,set())) for p in direct}
        changed={p:ks for p,ks in changed.items() if ks}
        new=sorted({k for ks in changed.values() for k in ks}-set(known))
        names=known+new;idx={k:i for i,k in enumerate(names)}
        order=sorted(changed)
        return [new,put_points(order) if order else b'',[put_points(sorted(idx[k] for k in changed[p])) for p in order]]
    require(type(wire) is list and len(wire)==3,'bad source correction')
    new,bits,ops=wire;require(type(new) is list and all(key_bytes(k) for k in new) and sorted(set(new))==new
                             and not(set(known)&set(new)),'unknown residual key')
    names=known+new
    r=Reader(bits);hits=tuple(get_points(r,n,n)) if bits else ();r.done()
    require(len(hits)==len(ops) and set(hits)<=direct,'changed an out-of-scope predicted transition')
    out={p:set(predicted.get(p,())) for p in direct}
    for p,encoded in zip(hits,ops,strict=True):
        b=Reader(encoded);selected=get_points(b,len(names),len(names));b.done()
        out[p].symmetric_difference_update(names[i] for i in selected)
    return out


def full_rows(policies,lo,end,leaves):
    by=defaultdict(list)
    for p in range(lo,end):
        for key in policies[p]:by[key].append(p)
    rows=[];member={}
    for key in sorted(by):
        peaks=[];r=route(key);ps=by[key]
        for j,p in enumerate(ps):hist.carry(j,peaks,hist.atom(p,leaves[p]),hist.join)
        rows.append((r,hist.fold(peaks,hist.join)));member[r]=tuple(ps)
    require(len(member)==len(rows),'different routed names')
    return tuple(rows),member


def native_endpoints(kind,trust,frames,cut):
    if kind=='grouped':
        _,_,end,views=_histories(trust,frames)
        return list(views),end
    p=trust.rules();archive=ordinary.Archive(joint_only=True);history=Directory(TreeHash,True)
    original=binary.genesis(p);states=[original.state];clock=original.vm
    for index,m in enumerate(frames,1):
        clock=sha256(b'CPCHAIN1'+clock+m.statement()).digest()
        archive.add(tuple((k,hist.Node(ref)) for k,ref in m.rows),referenced_cut=True)
        stop=m.base+m.count;v=State(stop,cut.roots[stop],archive.joint.root)
        history.append_leaf(binary.record(p,index,v,clock));states.append(v)
    return states,binary.Endpoint(len(frames),states[-1],clock,history.root())


def issued_endpoint(kind,trust,journal):
    p=trust.rules();r=Reader(journal)
    require(kind in ('ordinary','grouped') and trust.parts[2]==2 and r.take(8)==(b'BIclaim1' if kind=='ordinary' else b'BGclaim2') and
            r.take(2)==bytes((2,p.bits)) and r.take(32)==p.scope and r.take(32)==trust.raw_image,'wrong original issuer domain')
    typ=binary.Endpoint if kind=='ordinary' else grouped.State
    first,end=typ.parse(r),typ.parse(r);r.done()
    require(first==(binary.genesis(p) if kind=='ordinary' else grouped.genesis(p)) and 0<end.index<p.stride,'wrong original history')
    return end,end.state if kind=='ordinary' else end.cut


def licensed_dates(kind,trust,source_type,journal,dates):
    if source_type=='carry':
        r=Reader(journal)
        require(r.take(8)==b'CPCARRY1' and r.take(32)==trust.policy,'wrong cumulative source policy')
        size,epochs=r.number(8),r.number(4);r.take(32);r.done()
    else:
        require(source_type==kind,'unknown certified issuer')
        end,v=issued_endpoint(kind,trust,journal);size,epochs=v.size,end.index
    require(type(dates) is list and dates and len(dates)==epochs and dates[-1]==size and
            all(type(b) is int and 0<b-a<=1<<20 for a,b in zip((0,*dates[:-1]),dates)),'different genuine original calendar dimensions')


def validate_origin(kind,trust,source_type,journal,native,clock):
    p=trust.rules();require(trust.parts[2]==2 and p.initial_vm==sha256(b'CPCHAIN0').digest(),'different original source policy')
    e=native.index;v=native.state if kind=='ordinary' else native.cut
    if source_type=='carry':expected=b'CPCARRY1'+trust.policy+pack('>QI',v.size,e)+clock
    else:
        require(source_type==kind,'unlicensed issuer program')
        first=binary.genesis(p) if kind=='ordinary' else grouped.genesis(p)
        tag=b'BIclaim1' if kind=='ordinary' else b'BGclaim2'
        expected=tag+bytes((2,p.bits))+p.scope+trust.raw_image+first.wire()+native.wire()
    require(expected==journal,'different source commitment, history or independent issuer')


class Workload:
    def __init__(self,s,q):
        self.s=s;self.q=q;self.ends=[v.size for v in s.views['ordinary'][1:]];self.size=self.ends[-1]
        self.frames=[];self.groups={};self.by_key=defaultdict(list);self.positions=defaultdict(list)
        starts=[0,*self.ends[:-1]]
        for i,(a,b) in enumerate(zip(starts,self.ends,strict=True),1):
            head,children=stored_frame(s,i-1,a,b,rows=True)
            rows=tuple((k,t.ref) for k,t in children)
            self.frames.append(manifest.Manifest(s.trust.policy,a,b-a,head.tiles,rows))
            for k,v in rows:self.by_key[k].append((i,v))
            for p in range(a,b):
                for name in set(s.labels[p]):
                    k=route(name);self.positions[k].append(p);self.groups.setdefault((i,k),[]).append(p)
        self.required=_required(self.by_key,q);self.output={p for hits in _answers(q,self.positions) for p in hits}
        self.pins=genesis.public_request(self.ends,q)[0]
        self.evidence=signed.prove(s.trust.origin,s.signature,s.tree,self.size,s.notes)
        self.pred={}
    def packet(self,chosen,body_indices,*,predict=True,layout=2):
        s=self.s;q=self.q;n=self.size;bounds=[0,*self.ends]
        keep=set(body_indices);require(self.output<=keep<=set(range(n)),'missing returned original record body')
        selected=set(chosen);ids=sorted(keep);bodies={p:s.raw[p] for p in ids}
        direct={p for i in selected for p in range(bounds[i-1],bounds[i])}
        must=direct|{p for i,k in self.required if i not in selected for p in self.groups[i,k]}
        independent={0:self.pins[1]} if 1 in self.pins else {}
        extras=sorted(must-keep-independent.keys());provided={**independent,**{p:TreeHash.leaf(v) for p,v in bodies.items()}}
        hidden={p:TreeHash.leaf(s.raw[p]) for p in extras};provided.update(hidden)
        raw,cut=raw_cut.make(s.tree,n,self.ends,self.pins,provided)
        subset=tuple(sorted(direct&keep));cache=(subset,predict)
        if cache not in self.pred:
            try:self.pred[cache]=predictions(s.reader,s.wasm,s.trust.policy,subset,bodies,predict)
            except (RuntimeError,ValueError,BrokenPipeError,AssertionError):
                if not predict:raise
                # An omitted input may make a stateful predictor trap. Explicit residuals still open every licensed output.
                predict=False;cache=(subset,predict);self.pred[cache]={}
        anticipated=self.pred[cache];delta=patch_labels(q,n,direct,anticipated,truth=s.labels)
        pool=compact.Pool(_routes(q),bodies,{p:h for p,h in provided.items() if p not in bodies})
        explicit=bytearray()
        for i,m in enumerate(self.frames,1):
            if i in selected:
                for k,_ in m.rows:
                    if k not in pool.ids:pool.add(k)
            else:
                explicit.extend(varint(len(m.rows))+compact.put_rows(pool,m.base,m.rows,i,self.groups,self.required))
        data=[b'LPbody01',self.ends,encode_positions(len(self.ends),{i-1 for i in selected}),encode_positions(n,keep),
              layout,genesis.record_tape([bodies[p] for p in ids],layout),encode_positions(n,set(extras)-direct),
              b''.join(hidden[p] for p in extras),raw,predict,delta,bytes(explicit)]
        return data,dict(direct_frames=sorted(selected),raw_bodies=len(ids),output_bodies=len(self.output),hidden_hashes=len(extras),
                         source_corrections=len(delta[2]),queried_groups=len(self.required),rfc_frontier_words=cut.frontier,
                         predicted_bodies=len(subset) if predict else 0)


def read(kind,trust,source_type,journal,signature,q,packet,reader,wasm,go,*,installed_raw=None):
    require(kind in ('ordinary','grouped') and type(packet) is list and len(packet)==12 and packet[0]==b'LPbody01',
            'unknown selective original-source disclosure')
    _,ends,chosen,body_positions,layout,tape,other,hidden,rfcp,predict,delta,explicit=packet
    require(type(ends) is list and ends and len(ends)<trust.rules().stride and type(predict) is bool,'unsupported original calendar')
    licensed_dates(kind,trust,source_type,journal,ends)
    pins,held,_=genesis.public_request(ends,q);n=ends[-1]
    selected={v+1 for v in read_positions(len(ends),chosen)};bounds=[0,*ends]
    direct={p for i in selected for p in range(bounds[i-1],bounds[i])}
    ids=sorted(read_positions(n,body_positions));blobs=genesis.records(tape,layout,len(ids));bodies=dict(zip(ids,blobs,strict=True))
    independent={0:pins[1]} if 1 in pins else {}
    extra=read_positions(n,other);require(not extra&direct,'duplicate original raw coordinates')
    extras=sorted((direct|extra)-bodies.keys()-independent.keys())
    require(type(hidden) is bytes and len(hidden)==32*len(extras),'missing omitted raw hash')
    provided=dict(independent)
    for p,v in bodies.items():
        h=TreeHash.leaf(v);require(provided.setdefault(p,h)==h,'different original raw body')
    provided.update((p,hidden[32*j:32*j+32]) for j,p in enumerate(extras))
    cut=raw_cut.read(n,ends,pins,provided,rfcp)
    if installed_raw is None:signed_size,_,_=signed.read(trust.origin,cut,signature,go)
    else:
        require(signature==b'' and installed_raw[:2]==(cut.n,cut.root),'different independently retained original raw authority')
        signed_size=installed_raw[2]
    local=predictions(reader,wasm,trust.policy,sorted(direct&bodies.keys()),bodies,predict)
    labels=patch_labels(q,n,direct,local,wire=delta)
    pool=compact.Pool(_routes(q),bodies,{p:h for p,h in provided.items() if p not in bodies})
    encoded=Reader(explicit);frames=[];expanded={}
    for i,(a,b) in enumerate(zip(bounds,ends),1):
        if i in selected:
            rows,found=full_rows(labels,a,b,provided)
            expanded.update(((i,k),ps) for k,ps in found.items())
            for k,_ in rows:
                if k not in pool.ids:pool.add(k)
        else:
            rows,found=compact.get_rows(pool,a,b-a,compact.natural(encoded),i,encoded);expanded.update(found)
        at=a;tiles=[]
        for w in aligned_widths(a,b):tiles.append(cut.subroot(at,w));at+=w
        m=manifest.Manifest(trust.policy,a,b-a,tuple(tiles),rows);frames.append(m)
    encoded.done()
    return finish(kind,trust,source_type,journal,cut,held,q,frames,expanded,bodies,signed_size)


def finish(kind,trust,source_type,journal,cut,held,q,frames,expanded,bodies,signed_size):
    views,end=native_endpoints(kind,trust,frames,cut);clock=end.vm if kind=='ordinary' else end.cut.continuation
    validate_origin(kind,trust,source_type,journal,end,clock)
    for i,h in held.items():require(release(kind,views[i])[2]==h,'incorrect independently asserted original map root')
    bykey=defaultdict(list)
    for i,m in enumerate(frames,1):
        for k,ref in m.rows:bykey[k].append((i,ref))
    needed=_required(bykey,q);require(needed<=expanded.keys(),'missing certified old key group')
    pos=defaultdict(list)
    for i,k in sorted(needed):pos[k].extend(expanded[i,k])
    out=[]
    for ps in _answers(q,pos):
        require(all(p in bodies for p in ps),'missing authenticated output body')
        out.append(tuple((p,bodies[p]) for p in ps))
    return tuple(out),dict(checked_raw_pins=len({r[1] for r in q}),checked_native_pins=len(held),all_original_frames=len(frames),
                           rfc_forks=cut.forks,signed_size=signed_size,returned=sum(map(len,out)))
