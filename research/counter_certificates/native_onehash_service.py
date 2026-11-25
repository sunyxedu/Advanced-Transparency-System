"""Construct the actual one-hash dependency graph above a held priced original cache."""

import argparse
from array import array
from collections import Counter
from hashlib import sha256
import fcntl
import json
import os
from pathlib import Path
from struct import pack
from tempfile import TemporaryDirectory
from time import process_time

from check_version_page_service import load
from check_vindex_lifetime_cache import AREA,NAMES
import external_prefix_caps as cbor
from ct_cold_disclosure import TreeHash
from lifetime_cache_frontier import missing_counts
from native_onehash_cover import cover_graph,verify_cover
from packed_digit_runs import require
from posting_lifetime_plan import PostingPlan
from raw_rfc_lifetimes import RawPlan
from vindex_dated_plan import NativePlan
from vindex_external_audit import mpt_join,mpt_leaf
from vindex_joint_lifetime import WORDS,write_posting_cache
from vindex_lifetime_cache import MAGIC,_Words,native_lifetimes,write_cache


class Instance:
    def __init__(self,case):
        self.case=case
        self.folder=AREA/case/'joint'
        self.dest=AREA/case/'whole'
        src,self.dates,records,tree,_,self.signed,roots=load(case)
        self.plan=plan=NativePlan(src)
        self.map_pins,self.map_rows,mperiods=native_lifetimes(plan)
        self.post=post=PostingPlan(plan)
        self.raw=raw=RawPlan(records,self.dates)
        require(plan.roots==roots and raw.roots==[tree.at(n).root for n in self.dates],
                'actual old pins changed')
        prior=json.loads((self.dest/'frontier.json').read_bytes())
        require(not prior['cross_aliases'] and all(i==c for i,c in enumerate(raw.canon)),
                'the existing priced-mask numbering requires unaliased original roles and raw coordinates')
        self.raw_rows=[]
        rperiods=[]
        for i,_,a,b,_ in raw.native_terms():
            if i not in raw.pin_ids:
                require(a is not None,'nonconvex candidate not in protected priced input')
                self.raw_rows.append(i)
                rperiods.append((a,b))
        self.cut_m=len(self.map_rows)
        self.cut_p=self.cut_m+len(post.hashes)
        self.periods=mperiods+post.periods+rperiods
        require(len(self.periods)==prior['eligible_words'],'different priced candidate order')
        self.prices=json.loads((self.dest/'priced-queries.json').read_bytes())['profiles']
        self.mi=array('i',[-1])*len(plan.hashes)
        self.ri=array('i',[-1])*len(raw.canon)
        for v,i in enumerate(self.map_rows):self.mi[i]=v
        for v,i in enumerate(self.raw_rows,self.cut_p):self.ri[i]=v
        self._validate_preimages()

    def _validate_preimages(self):
        plan,post,raw=self.plan,self.post,self.raw
        names=(Path(plan.source)/'keys').read_bytes()
        for i,(l,r) in enumerate(plan.pairs):
            require(mpt_join(plan.splits[plan.site_of[i]],plan.hashes[l],plan.hashes[r])==plan.hashes[i],
                    'map fork differs from its claimed true native children')
        for v,j in enumerate(post.roots):
            i=v+plan.branch_rows
            offset=plan.key_offsets[plan.site_of[i]-len(plan.branch_starts)]
            length=int.from_bytes(names[offset:offset+2],'big')
            key=names[offset+2:offset+2+length]
            require(mpt_leaf(key,post.hashes[j])==plan.hashes[i],'map leaf does not consume the named posting root')
        for i,kids in enumerate(post.children):
            if kids:
                l,r=kids
                require(TreeHash.join(post.hashes[l],post.hashes[r])==post.hashes[i],'posting pair differs')
        for i in range(len(raw.canon)):
            kids=raw.operands(i)
            if kids:
                l,r=kids
                require(TreeHash.join(raw.values[l],raw.values[r])==raw.values[i],'raw pair differs')

    def parts(self,mask):
        m,s=self.cut_m,self.cut_p
        require(len(mask)==len(self.periods),'different optional-word ordering')
        maps=self.map_pins|{i for i,k in zip(self.map_rows,mask[:m],strict=True) if k}
        posts={i for i,k in enumerate(mask[m:s]) if k}
        raw=self.raw.pin_ids|{i for i,k in zip(self.raw_rows,mask[s:],strict=True) if k}
        return maps,posts,raw

    def physical_mask(self,mode,mask):
        maps,posts,raw=self.parts(mask)
        ids=cbor.decode((self.dest/(mode+'-raw-ids')).read_bytes())
        require(ids==sorted(raw),'raw bank differs from claimed starting cache')
        for file,magic,values,chosen in [(mode,MAGIC,self.plan.hashes,maps),(mode+'-posts',WORDS,self.post.hashes,posts)]:
            db=_Words(self.folder/file,(magic,),mapped=True,meter=False)
            try:
                require(db.config==[self.plan.identity,len(values)],'bank for a different issued directory')
                for i,h in enumerate(values):
                    require(db.get(i)==(h if i in chosen else None),'physical retained word differs from selected mask')
            finally:db.close()

    def priced(self,tag):
        data=(self.dest/(f'whole-{tag}-priced-linear-certificate.cbor')).read_bytes()
        ident,scope,mask,_=cbor.decode(data)
        require(ident==self.plan.identity and scope==tag and isinstance(mask,bytes) and
                len(mask)==len(self.periods) and all(k in (0,1) for k in mask),'unrelated priced certificate')
        target=self.prices[tag]
        require(sum(mask)==target['paid'] and missing_counts(self.periods,mask,len(self.dates))==target['proved_work'],
                'base cache no longer matches registered prices')
        self.physical_mask(f'whole-{tag}-priced',mask)
        return mask,sha256(data).hexdigest()

    def dependencies(self,mask):
        """Directed actual operand uses with both ends optional and outside the supplied cache."""
        for v,i in enumerate(self.map_rows):
            if not mask[v]:
                if i<self.plan.branch_rows:
                    for c in self.plan.pairs[i]:
                        child=self.mi[c]
                        if child>=0 and not mask[child]:yield v,child,'mpt-mpt'
                else:
                    child=self.cut_m+self.post.roots[i-self.plan.branch_rows]
                    if not mask[child]:yield v,child,'mpt-post'
        for i,kids in enumerate(self.post.children):
            v=self.cut_m+i
            if not mask[v]:
                for c in kids:
                    child=self.cut_m+c
                    if not mask[child]:yield v,child,'post-post'
        for v,i in enumerate(self.raw_rows,self.cut_p):
            if not mask[v]:
                for c in self.raw.operands(i):
                    child=self.ri[c]
                    if child>=0 and not mask[child]:yield v,child,'raw-raw'

    def graph(self,mask):
        adj={}
        categories=Counter()
        for parent,child,role in self.dependencies(mask):
            if child not in adj.setdefault(parent,set()):
                adj[parent].add(child)
                adj.setdefault(child,set()).add(parent)
                categories[role]+=1
        return adj,dict(categories)


def inspect(case,tag):
    t=process_time();d=Instance(case);mask,_=d.priced(tag);g,c=d.graph(mask)
    seen={};classes=Counter();largest=0;odd_sizes=[]
    for v in g:
        if v in seen:continue
        todo=[v];seen[v]=0;odd=False;size=0
        while todo:
            u=todo.pop();size+=1
            for w in g[u]:
                if w not in seen:seen[w]=1-seen[u];todo.append(w)
                elif seen[w]==seen[u]:odd=True
        classes['odd' if odd else 'bipartite']+=1
        if odd:odd_sizes.append(size)
        largest=max(largest,size)
    print(case,tag,len(g),c,classes,largest,sorted(odd_sizes,reverse=True)[:15],round(process_time()-t,3),flush=True)


def graph_id(adj):
    h=sha256(b'NativeOneHashGraph1')
    for u in sorted(adj):
        for v in sorted(adj[u]):
            if u<=v:h.update(pack('>QQ',u,v))
    return h.digest()


def scope(instance,tag,mask,existing,graph):
    old_raw=sha256(cbor.encode([instance.dates,instance.raw.roots])).digest()
    return [b'NativeOneHash1',instance.case,tag,instance.plan.identity,old_raw,bytes.fromhex(existing),
            sha256(mask).digest(),len(mask),graph_id(graph)]


def result_mask(base,purchase):
    mask=bytearray(base)
    for v in purchase:
        require(type(v) is int and 0<=v<len(mask) and not mask[v],'duplicate or prepaid candidate')
        mask[v]=1
    return mask


def certify(d,tag):
    t0=process_time()
    base,existing=d.priced(tag)
    g,kinds=d.graph(base)
    t1=process_time()
    extra,proof,counts=cover_graph(g)
    t2=process_time()
    prefix='whole-'+tag+'-onehash'
    certificate=cbor.encode([scope(d,tag,base,existing,g),sorted(extra),proof])
    context,listed,claim=cbor.decode(certificate)
    require(context==scope(d,tag,base,existing,g),'wrong original graph binding')
    independently=verify_cover(g,listed,claim)
    mask=result_mask(base,listed)
    require(independently['upper']==len(extra) and not d.graph(mask)[0],'remaining operand needs a fresh native evaluation')
    maps,posts,raw=d.parts(mask)
    m,s=d.cut_m,d.cut_p
    with TemporaryDirectory(dir=d.folder) as joint,TemporaryDirectory(dir=d.dest) as whole:
        joint,whole=Path(joint),Path(whole)
        md=write_cache(d.plan,joint/prefix,d.map_pins,d.map_rows,mask[:m])
        pd=write_posting_cache(d.plan,d.post,joint/(prefix+'-posts'),mask[m:s])
        (whole/(prefix+'-raw-ids')).write_bytes(cbor.encode(sorted(raw)))
        (whole/(prefix+'-proof.cbor')).write_bytes(certificate)
        for a,dest in [(joint,d.folder),(whole,d.dest)]:
            for f in a.iterdir():os.replace(f,dest/f.name)
    total_bank=sum(md.values())+sum(pd.values())
    d.physical_mask(prefix,mask)
    require(total_bank==(d.folder/prefix).stat().st_size+(d.folder/(prefix+'-posts')).stat().st_size,
            'incomplete original physical bank accounting')
    final=missing_counts(d.periods,mask,len(d.dates))
    require(all(n<=b for n,b in zip(final,d.prices[tag]['proved_work'],strict=True)) and sum(mask)==sum(base)+len(extra),
            'one-hash upgrade violated the original full-recovery bound')
    now=process_time()
    result=dict(base='whole-'+tag+'-priced',base_paid=sum(base),paid=sum(mask),sigma=len(extra),
                sigma_lower=counts['lower'],sigma_upper=counts['upper'],exact=counts['exact'],
                proved_work=final,map_words=len(maps),post_words=len(posts),raw_words=len(raw),
                map_and_post_bank=total_bank,residual_nonisolated=len(g),residual_edges=sum(kinds.values()),
                residual_edge_roles=kinds,additional_by_role=[sum(mask[:m])-sum(base[:m]),sum(mask[m:s])-sum(base[m:s]),
                                                        sum(mask[s:])-sum(base[s:])],
                base_mask_sha256=sha256(base).hexdigest(),physical_plan=d.plan.identity.hex(),
                graph_sha256=context[-1].hex(),certificate=prefix+'-proof.cbor',
                certificate_sha256=sha256(certificate).hexdigest(),certificate_bytes=len(certificate),
                graph_cpu_s=t1-t0,solver_cpu_s=t2-t1,checking_and_storage_cpu_s=now-t2,counts=counts)
    return result


def replay(d,tag,result):
    base,existing=d.priced(tag)
    g,kinds=d.graph(base)
    file=d.dest/result['certificate']
    packet=file.read_bytes()
    require(sha256(packet).hexdigest()==result['certificate_sha256'],'changed one-hash proof')
    identity,buy,proof=cbor.decode(packet)
    require(identity==scope(d,tag,base,existing,g) and buy==sorted(set(buy)),'certificate has an unrelated source or base cache')
    verified=verify_cover(g,buy,proof)
    mask=result_mask(base,buy)
    require(not d.graph(mask)[0] and verified['upper']==result['sigma']==result['sigma_upper'] and
            verified['lower']==result['sigma_lower'] and verified['exact']==result['exact'] and
            sum(mask)==result['paid'] and sum(base)==result['base_paid'] and kinds==result['residual_edge_roles'] and
            missing_counts(d.periods,mask,len(d.dates))==result['proved_work'],'incorrect one-hash pricing')
    d.physical_mask('whole-'+tag+'-onehash',mask)
    return verified


def run(case,tags,verify_only):
    start=process_time();instance=Instance(case);prepared=process_time()-start
    path=instance.dest/'onehash.json'
    with (instance.dest/'onehash.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        doc=json.loads(path.read_bytes()) if path.exists() else {'case':case,'profiles':{}}
        for tag in tags:
            if verify_only:
                result=doc['profiles'][tag]
                replay(instance,tag,result)
            else:
                result=certify(instance,tag)
                result['native_preparation_cpu_s']=prepared
                result['construction_cpu_s']=prepared+result['graph_cpu_s']+result['solver_cpu_s']+result['checking_and_storage_cpu_s']
                old=doc['profiles'].get(tag,{})
                if all(old.get(k)==result[k] for k in ('physical_plan','base_mask_sha256','graph_sha256')):
                    result.update({k:v for k,v in old.items() if k.startswith('global_')})
                doc['profiles'][tag]=result
                tmp=path.with_suffix('.pending')
                tmp.write_text(json.dumps(doc,indent=2)+'\n')
                os.replace(tmp,path)
            print(case,tag,result['base_paid'],result['sigma_lower'],result['sigma'],result['paid'],
                  result['map_and_post_bank'],round(result['construction_cpu_s'],3),flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=[*NAMES,'all'])
    parser.add_argument('--tag',choices=('quarter','64','both'),default='quarter')
    parser.add_argument('--inspect',action='store_true')
    parser.add_argument('--verify',action='store_true')
    opt=parser.parse_args()
    tags=('quarter','64') if opt.tag=='both' else (opt.tag,)
    for case in (NAMES if opt.case=='all' else [opt.case]):
        if opt.inspect:
            for tag in tags:inspect(case,tag)
        else:run(case,tags,opt.verify)
