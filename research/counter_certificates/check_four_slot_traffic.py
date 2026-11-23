"""Price linked genuine-heaviest joint-traffic baselines and give them the same physical four-child option."""

import argparse
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from random import Random
from ct_balance_log import route
from four_slot_linked import branch as _branch,encode as point_wire,read as point_read,reload as reload_wide
from struct import pack

from check_four_slot_workloads import OUT,load
from measure_traffic_linked_directory import OUT as LINKED,prepare_frames,run
from packed_digit_runs import require
from traffic_linked_directory import HistoricalOrder,answer,decode,routes_with_order


def _path(routes,epoch,key):
    codes,start,births,ranks=routes.plans[bisect_right(routes.epochs,epoch)-1];cold=bisect_right(births,epoch);hot=key in codes
    bits=[int(not hot)] if start<=epoch and cold else []
    if hot:bits.extend(x for x,b in codes[key] if b<=epoch)
    else:
        p=ranks[key];n=cold
        while n>1:
            left=1<<((n-1).bit_length()-1);right=p>=left;bits.append(int(right))
            if right:p-=left;n-=left
            else:n=left
    return bits


def _proof(nodes,hashes,root,bits):
    j=0;path=[];v=root
    while nodes[v][0]>=0:
        form,group=nodes[v];side=bits[j];j+=1
        index=((1+int(bool(form&1))) if side else 0)
        if form>>side&1:index+=bits[j];j+=1
        path.append((form,index,[hashes[x] for i,x in enumerate(group) if i!=index]));v=group[index]
    require(j==len(bits),'incomplete physical code');_,(k,nxt,h)=nodes[v]
    return k,nxt,h,path


class LinkedReader:
    def __init__(self,folder,frames,wide):
        prior=json.loads((folder/'metrics.json').read_text());self.routes=routes_with_order((folder/'routes').read_bytes(),
            (folder/'birth-order').read_bytes() if (folder/'birth-order').is_file() else None)
        self.order=HistoricalOrder.load((folder/'order').read_bytes(),self.routes.born,frames);self.wide=wide
        keys=sorted(self.routes.born)
        if wide:
            file=min((folder/'quad-direct.archive',folder/'quad-pooled.archive'),key=lambda p:p.stat().st_size)
            self.nodes,self.hashes,self.roots=reload_wide(file.read_bytes(),keys)
        else:
            self.nodes,self.hashes,_,self.roots=decode((folder/prior['best_layout']).read_bytes(),keys)
        self.layout=None

    def root(self,e):return self.hashes[self.roots[e]]

    def proof(self,e,name):return self.routed(e,route(name))

    def routed(self,e,q):
        if not self.roots[e]:return point_wire(q,None)
        if self.wide:
            k=q if self.routes.born.get(q,1<<64)<=e else self.order.before(q,e)
            proof=_proof(self.nodes,self.hashes,self.roots[e],_path(self.routes,e,k))
        else:
            k,nxt,h,trail=answer(self.nodes,self.hashes,self.roots,self.routes,self.order,e,q)
            proof=k,nxt,h,[(0,side,[d]) for side,d in trail]
        return point_wire(q,proof)


def widen(folder,frames,births,batches):
    prior=json.loads((folder/'metrics.json').read_text());file=folder/prior.get('best_layout','key-id.archive')
    route_tape=(folder/'routes').read_bytes()
    names=sorted(births);old,original,_,old_roots=decode(file.read_bytes(),names)
    body=[None];hashes=[sha256(b'').digest()];memo={0:0};roots=[0];bands={m:[] for m in (1,2,3,4)}
    def compile(v):
        if v in memo:return memo[v]
        tag,a,b=old[v]
        if not tag:
            enc=(-1,(a,*b));h=original[v];m=1
        else:
            form=0;kids=[]
            for side,child in enumerate((a,b)):
                if old[child][0]:
                    form|=1<<side;kids.extend(old[child][1:])
                else:kids.append(child)
            cs=tuple(compile(i) for i in kids);enc=form,cs;m=len(cs);h=_branch(form,[hashes[i] for i in cs])
        idx=len(body);memo[v]=idx;body.append(enc);hashes.append(h);bands[m].append(idx);return idx
    for v in old_roots[1:]:roots.append(compile(v))
    key_id={k:i for i,k in enumerate(names)};kw=max(1,((len(names)-1).bit_length()+7)//8)
    unique=sorted({(body[v][1][0],body[v][1][2]) for v in bands[1]})
    vmap={x:i for i,x in enumerate(unique)};vw=max(1,((len(unique)-1).bit_length()+7)//8)
    order_ids=[0,*[v for which in (1,2,3,4) for v in bands[which]]];ids={v:i for i,v in enumerate(order_ids)}
    w=max(1,((len(body)-1).bit_length()+7)//8)
    sizes={}
    for pooled in (False,True):
        archive=bytearray(b'QFjointD'+pack('>QQQQQQBBBB',*[len(bands[m]) for m in (1,2,3,4)],len(roots),
                             len(unique) if pooled else 0,w,kw,vw,int(pooled)))
        if pooled:
            for k,h in unique:archive.extend(key_id[k].to_bytes(kw,'big')+h)
        for v in bands[1]:
            k,nxt,h=body[v][1];value=(vmap[k,h].to_bytes(vw,'big') if pooled else key_id[k].to_bytes(kw,'big')+h)
            archive.extend(value+key_id[nxt].to_bytes(kw,'big')+hashes[v])
        for m in (2,3,4):
            for v in bands[m]:
                form,cs=body[v]
                if m==3:archive.append(form)
                for x in cs:archive.extend(ids[x].to_bytes(w,'big'))
                archive.extend(hashes[v])
        for v in roots:archive.extend(ids[v].to_bytes(w,'big'))
        suffix='pooled' if pooled else 'direct';(folder/('quad-'+suffix+'.archive')).write_bytes(archive);sizes[suffix]=len(archive)
    expected=[hashes[v] for v in roots];existing={};lengths=Counter()
    physical=LinkedReader(folder,len(frames),True);binary=LinkedReader(folder,len(frames),False)
    require([physical.root(e) for e in range(len(expected))]==expected and
            [binary.root(e) for e in range(len(expected))]==[original[v] for v in old_roots],
            'widened persisted roots changed')
    frequency=Counter(k for batch in batches for _,k,_ in batch)
    named=sorted({(k,name) for batch in batches for name,k,_ in batch})
    popular=max(named,key=lambda pair:(frequency[pair[0]],pair[0]))[1];sampled=Random(937)
    for e,(changes,edits) in enumerate(zip(frames,batches,strict=True),1):
        for k,x,h in changes:
            wire=physical.routed(e,k)
            require(point_read(physical.root(e),k,wire)==h,'different original traffic leaf')
            lengths['changed_bytes']+=len(wire);lengths['changed_count']+=1;existing[k]=h
        victim=sampled.choice(edits)[0] if edits else popular
        near=victim+b'~miss' if len(victim)<1019 else b'not-in-four-slot-test'
        for name in (popular,victim,sampled.choice(named)[1],near):
            q=route(name)
            for kind,db in (('binary',binary),('wide',physical)):
                wire=db.routed(e,q);require(point_read(db.root(e),q,wire)==existing.get(q),'different original traffic answer')
                lengths[kind]+=len(wire)
            lengths['samples']+=1
    for at in (0,-1):
        wire=bytearray(physical.routed(len(frames),route(popular)));wire[at]^=1
        try:point_read(physical.root(len(frames)),route(popular),bytes(wire))
        except ValueError:pass
        else:raise AssertionError('accepted corrupted original traffic point')
    blocks=sum(len(bands[m])*(2+(m==4)) for m in bands)
    return dict(binary_requests=prior['attempted'],binary_blocks=prior['memoized_blocks'],binary_all_in=prior['all_in_key_ids'],
        physical_blocks=blocks,physical_arity_counts={str(m):len(bands[m]) for m in bands},quad_files=sizes,
        all_in=min(sizes.values())+len(route_tape)+prior.get('birth_order_bytes',0)+prior['optional_fast_predecessor_index'],
        point_samples=lengths['samples'],mean_point_bytes=lengths['wide']/lengths['samples'],
        binary_mean_point_bytes=lengths['binary']/lengths['samples'],mean_changed_bytes=lengths['changed_bytes']/lengths['changed_count'],
        training=prior['training'],training_cpu=prior['training_cpu'],predecessor_edits=prior['source']['additional_predecessor_edits'],
        roots_sha256=sha256(b''.join(hashes[v] for v in roots)).hexdigest())


def main(case,width,method,policy):
    dates,batches,_,origin=load(case,width);frames=[];seen={}
    for batch in batches:
        rows=[]
        for _,k,h in batch:rows.append((k,seen.get(k),h.posting));seen[k]=h.posting
        frames.append(rows)
    until=next((i+1 for i,n in enumerate(dates) if n>=128),len(dates));name='four-'+case+str(width)
    material=prepare_frames(frames,until,dict(**origin,training_early=until))
    area=LINKED/name/(method+'-'+policy+'-linked')
    if not (area/'metrics.json').is_file():run(name,material,method,policy,train_links=True)
    outcome=widen(area,frames,material[2],batches);outcome.update(method=method,policy=policy,new_operator_credential=False)
    where=OUT/(case+str(width));where.mkdir(exist_ok=True)
    (where/f'traffic-{method}-{policy}.json').write_text(json.dumps(outcome,indent=2)+'\n');print(name,method,policy,outcome,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('width',type=int)
    p.add_argument('--methods',nargs='+',default=['heaviest','best-first'])
    p.add_argument('--policies',nargs='+',default=['prefix-early','future'])
    a=p.parse_args()
    for m in a.methods:
        for pol in a.policies:main(a.case,a.width,m,pol)
