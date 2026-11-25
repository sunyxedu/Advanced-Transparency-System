"""Construct the actual one-hash dependency graph above a held priced original cache."""

import argparse
from array import array
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from time import process_time

from check_version_page_service import load
from check_vindex_lifetime_cache import AREA,NAMES
import external_prefix_caps as cbor
from ct_cold_disclosure import TreeHash
from lifetime_cache_frontier import missing_counts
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

    def graph(self,mask):
        adj={}
        categories=Counter()
        def add(parent,child,role):
            if child<0 or mask[child]:return
            if child not in adj.setdefault(parent,set()):
                adj[parent].add(child)
                adj.setdefault(child,set()).add(parent)
                categories[role]+=1
        for v,i in enumerate(self.map_rows):
            if not mask[v]:
                if i<self.plan.branch_rows:
                    for c in self.plan.pairs[i]:add(v,self.mi[c],'mpt-mpt')
                else:add(v,self.cut_m+self.post.roots[i-self.plan.branch_rows],'mpt-post')
        for i,kids in enumerate(self.post.children):
            v=self.cut_m+i
            if not mask[v]:
                for c in kids:add(v,self.cut_m+c,'post-post')
        for v,i in enumerate(self.raw_rows,self.cut_p):
            if not mask[v]:
                for c in self.raw.operands(i):add(v,self.ri[c],'raw-raw')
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


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case',choices=[*NAMES,'all'])
    parser.add_argument('--tag',choices=('quarter','64'),default='quarter')
    opt=parser.parse_args()
    for case in (NAMES if opt.case=='all' else [opt.case]):inspect(case,opt.tag)
