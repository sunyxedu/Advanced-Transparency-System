"""Run the real sparse guest conditionally on valid synthetic NP histories, without issuing a synthetic source credential."""

from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from types import SimpleNamespace
import subprocess

import binary_historical_control as native
from check_flat_sorted_source import env
from check_geometry_margin_source import inputs
from checkpoint_manifest import Manifest
from checkpoint_service import State
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
import direct_geometry_source as gd
import dual_issuer_views as dual
import geometry_margin_source as gk
import margin_issued as mi
import margin_source as mf
import nested_postings as np
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import inclusion_path
from rfc_source_batch import aligned_widths,fold,push_aligned


def test_frames():
    from random import Random
    rng=Random(378);records=[];raw=Directory(TreeHash,True);base=0
    for e in range(1,22):
        n=24;groups={};fan=[0]*n
        for j in range(3+e%11):
            key=route(f'conditional-{j}'.encode());positions=sorted(rng.sample(range(n),rng.randrange(2,n)))
            groups[key]=positions
            for p in positions:fan[p]+=1
        leaves=[]
        for p in range(n):
            h=TreeHash.leaf(pack('>Q',base+p));leaves.append(h);raw.append_leaf(h)
        material=[]
        for k,ps in sorted(groups.items()):
            group=np.Group()
            for p in ps:group.append(np.Node.single(base+p,leaves[p]))
            material.append((k,group.root()))
        tiles=[];start=base
        for w in aligned_widths(base,base+n):tiles.append(raw.at(raw.count).subroot(start,w));start+=w
        records.append((n,tuple(tiles),material,fan));base+=n
    return records


def dense_frames(max_power):
    """A genuine local n-position NP root, produced in streaming space, with one real equal-raw perfect RFC cell."""
    raw=TreeHash.leaf(b'local synthetic dense record');h=raw;peaks=[];ends={1<<i:i for i in (4,10,16,max_power)}
    for p in range(1<<max_power):
        np.carry(p,peaks,np.atom(p,raw),np.join);n=p+1
        if n in ends:
            h=raw
            for _ in range(ends[n]):h=TreeHash.join(h,h)
            yield n,[(n,(h,),[(route(b'dense'),np.Node(np.fold(peaks,np.join)))],None)]


def conditional(trust,images,frames,t,area,check_gk=False,negative=False):
    hist=Directory(TreeHash,True);geometry=[];views=[];headers=[];states={};peaks=[];old=sha256(b'CPCHAIN0').digest();base=0
    for e,(n,tiles,groups,fan) in enumerate(frames,1):
        source=Manifest(trust.policy,base,n,tiles,tuple((k,node.ref) for k,node in groups));statement=source.statement()
        old=sha256(b'CPCHAIN1'+old+statement).digest()
        for w,h in zip(aligned_widths(base,base+n),tiles,strict=True):push_aligned(peaks,w,h)
        known=fold(tuple(h for _,h in peaks));trees=[(k.to_bytes(32,'big'),v.ref.first,v.ref.last,v.ref.count) for k,v in groups]
        headers.append(SimpleNamespace(count=n,tiles=tiles,statement=statement));states[e]=groups
        # This is an arithmetic control, never submitted as a real source or signature.
        view=State(base+n,known,sha256(b'conditional-BI-map'+pack('>I',e)).digest())
        views.append(SimpleNamespace(state=view,vm=old));hist.append_leaf(native.record(trust.rules(),e,view,old))
        if fan is not None or check_gk:geometry.append((base,trees,fan if fan is not None else [1]*n,known))
        base+=n
    end=len(frames);bg=sha256(b'conditional-BG-history').digest()
    cy=b'DYpair01'+bytes.fromhex(dual.APPROVED)+dual.trust_digest(trust,images)+pack('>QQ',end,base)+views[-1].state.raw+bytes(32)+dual.pair_root(hist.root(),bg)
    job,expected,archive,rs,offsets,stats=gd.construct(trust,images,cy,t,headers[:t],lambda e,a,b:states[e],hist.root(),bg,views[t-1] if t else None,
        inclusion_path(hist.at(end),t-1) if t else ())
    def execute(name,binary,data,assumption,claim,expected,ok=True):
        area.mkdir(parents=True,exist_ok=True);(area/'input').write_bytes(data);(area/'journal').write_bytes(claim)
        run=subprocess.run([Path('tmp/large-original-source-2026-11-22/target/release/run_source_cost'),binary,area/'input',area/'result',
            assumption,area/'journal'],env=env(Path('tmp'),1),stdout=subprocess.PIPE,stderr=subprocess.STDOUT)
        (area/(name+'.log')).write_bytes(run.stdout)
        if not ok:require(run.returncode!=0,'unopened incorrect conditional NP subtree accepted');return
        require(run.returncode==0 and (area/'result').read_bytes()==expected,'conditional native relation failed')
        return next(int(v.split('=')[1]) for v in run.stdout.decode().split() if v.startswith('user_cycles='))
    gd_cycles=execute('GD',gd.AREA/'guest.bin',job,dual.APPROVED,cy,expected.journal())
    result=dict(gd_input=len(job),gd_cycles=gd_cycles,**stats)
    if negative:
        position=offsets['refinement'];w=bytearray(job);digest_start=position+(9 if w[position]==0 else 25);w[digest_start]^=1
        execute('bad-refinement',gd.AREA/'guest.bin',w,dual.APPROVED,cy,expected.journal(),False)
    if geometry:
        check=gk.Archive(geometry[:t]);require(check.catalogue.root()==expected.frames,'sparse and enumerated residual frame differ')
    if check_gk:
        mf_tree=Directory(TreeHash,True)
        for e,(a,groups,fan,raw) in enumerate(geometry,1):mf_tree.append_leaf(mf.leaf(e,a,len(fan),raw,mf.fields(groups,fan)))
        mfc=b'MFclaim1'+trust.raw_image+b'CPCARRY1'+trust.policy+pack('>QI',base,end)+old+views[-1].state.raw+mf_tree.root()
        with_paths=[(*rec,inclusion_path(mf_tree.at(end),i)) for i,rec in enumerate(geometry)]
        baseline,older,_,_=gk.job(trust,images,mfc,cy,with_paths[:t],t)
        require(older.frames==expected.frames,'different registered GK projection')
        prior=mi.statement(mfc,cy)
        result.update(gk_input=len(baseline),gk_cycles=execute('GK',gk.AREA/'guest.bin',baseline,mi.IMAGE,prior,older.journal()))
    return result


def main():
    trust,images,*_=inputs('go',144);home=gd.AREA/'conditional';summary={}
    for n,frames in dense_frames(20):
        summary[str(n)]=conditional(trust,images,frames,1,home/str(n),check_gk=n<=1<<16)
        print(n,summary[str(n)],flush=True)
    rows=test_frames()
    for t in (0,1,5,len(rows)):
        result=conditional(trust,images,rows,t,home/('ambiguous-'+str(t)),check_gk=True,negative=t>0)
        summary['ambiguous-'+str(t)]=result;print('sparse',t,result,flush=True)
    (home/'results.json').write_text(json.dumps(summary,indent=2)+'\n')


if __name__=='__main__':main()
