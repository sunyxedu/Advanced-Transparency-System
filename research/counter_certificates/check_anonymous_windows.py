"""Reopen arbitrary original BI/BG2 windows under an anonymous degree source with the same native rank fallback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import external_prefix_caps as caps
from check_dual_issuer_selective import fresh_names
from check_dual_issuer_selective import rank_args,receiver as read_dual
from check_online_slot_dictionary import infrastructure
from check_original_anchor_stock_batch import tasks,raw_replay
from ct_cold_disclosure import TreeHash
from dual_issuer_views import public_leaf
import geometry_margin_source as geometry
import direct_geometry_source as direct
import anonymous_margin_windows as service
from multihead_repair_receiver import best_transport,transport
from original_anchor_source import load_sample
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
from shared_window_genesis import record_tape
from margin_source import AREA as WORK


def root(views):
    tree=Directory(TreeHash,True)
    for e,(x,y) in enumerate(zip(views['ordinary'],views['grouped'],strict=True)):
        tree.append_leaf(public_leaf(e,x.size,x.raw,x.mapping,y.root))
    return tree.at(tree.count)


def fresh(case,req,wire):
    tag,seal,signed,packet=transport(wire)
    require(tag in (b'GMread01',b'DMread01'),'wrong anonymous service')
    _,trust,bi,host,notes=infrastructure(case,'ordinary',Path('tmp'))
    images={'ordinary':bi,'grouped':infrastructure(case,'grouped',Path('tmp'))[2]}
    with TemporaryDirectory() as directory:
        file=Path(directory)/'receipt';file.write_bytes(seal)
        issuer=direct if tag==b'DMread01' else geometry
        approval=issuer.authorise(trust,images,host,file,signed,notes)
    return service.read(approval,req,packet)


def read_saved(case,n,req,wire):
    tag=transport(wire)[0]
    if tag==b'OAreplay':return raw_replay(case,req,wire)
    if tag==b'DYread01':return read_dual(case,n,req,wire)
    return fresh(case,req,wire)


def extra_qs(s):
    base=s.views['ordinary'];last=base[-1].size
    key=b'google.golang.org/grpc'
    assert [i for i in range(base[-2].size,last) if key in s.labels[i]][:1]
    qs=[]
    for e,x in enumerate(base):
        for name in (key,b'genuine-absent-sumdb.margin.check'):
            for lo,hi,final in ((0,x.size,False),(max(0,x.size-32),x.size,True),
                              (max(0,x.size-32),max(0,x.size-1),False)):
                qs.append([e,name,x.size,x.raw,x.mapping,s.views['grouped'][e].root,hi,s.tree.at(hi).root,lo,hi,final])
    for p in range(base[-2].size,last):
        x=base[-1]
        qs.append([len(base)-1,key,last,x.raw,x.mapping,s.views['grouped'][-1].root,last,x.raw,p,p+1,False])
    return qs


def run(case,n,cohort,*,preview=False,direct_source=False):
    custom=n==189
    base=WORK/(case+str(n))/'anonymous-windows';base.mkdir(parents=True,exist_ok=True)
    if custom:
        s=build_case(case,n,folder=WORK/'extension',preview=preview,verified=not preview)
        from margin_source import prepare
        journal=(WORK/'extension'/case/str(n)/'expected').read_bytes()
        _,_,records,_=prepare(s,len(s.views['ordinary'])-1,journal)
        ar=geometry.Archive(records);sig=s.signature;seal=base.parent/'direct/receipt'
        direct_source=True
    else:
        s=build_case(case,n);sample=(direct if direct_source else geometry).cold_sample(case,n)
        ar=sample.archive;sig=sample.signed;seal=sample.receipt
    viewtree=root(s.views)
    if custom:qs=extra_qs(s)
    else:
        original=load_sample(case,n)
        qs=fresh_names(s,original) if cohort in ('unseen','interior') else tasks(original,s,cohort)
        if cohort=='interior':
            qs=[row for row in qs if row[0] in (1,(len(s.views['ordinary'])-1)//2)]
    golden=tuple(tuple((p,s.raw[p]) for p in (v[-1:] if q[-1] else v)) for q in qs for v in
                 ([i for i in range(q[8],q[9]) if q[1] in s.labels[i]],))
    out={}
    for use in (False,True):
        fields,stats=service.make(ar,s,qs,viewtree,use_quotient=use)
        warm,wcodec=best_transport(fields)
        if not preview:
            wire,codec=best_transport([b'DMread01' if direct_source else b'GMread01',seal.read_bytes(),sig,fields])
            name=cohort+('-margins' if use else '-only-shape')
            if direct_source:name+='-direct'
            (base/(name+'.cold')).write_bytes(wire);(base/(name+'.requests')).write_bytes(caps.encode(qs))
            received=fresh(case,qs,wire)
            out[name]=dict(**stats,queries=len(qs),cold=len(wire),codec=codec,warm=len(warm),
                           returned=sha256(caps.encode(received)).hexdigest(),warm_codec=wcodec)
        else:
            # Explicit locally validated terminal; no VM receipt is represented in this mode.
            auth=geometry.Source(bytes(32),len(ar.frames)-1,n,ar.frames[-1].raw,viewtree.root,bytes(32),
                                 len(ar.frames)-1,ar.catalogue.root())
            received=service.read(auth,qs,fields)
            name=cohort+('-margins' if use else '-only-shape')
            out[name]=dict(**stats,queries=len(qs),warm=len(warm),issued=False)
        require(received==golden,'incorrect original key/window response')
        print(case,n,name,out[name],flush=True)
    if custom and not preview:
        from types import SimpleNamespace
        from dual_issuer_selective import produce
        import scaled_go_rank_control as stock_rank
        samples,_=produce(s,qs,viewtree)
        states,original=rank_args(qs);indices=sorted({q[0] for q in qs})
        raw_archive=SimpleNamespace(native=[s.ordinary.native[i] for i in indices],versions=s.ordinary.versions)
        ranked,_=stock_rank.emit(raw_archive,states,s.tree,s.raw,original,'rank-final')
        for method,body in [('groups',samples[1:]),('rank',ranked)]:
            current=[b'DYread01','DY',method,(base.parent/'dual/receipt').read_bytes(),sig,samples[0],body]
            control,codec=best_transport(current);require(read_dual(case,n,qs,control)==golden,'native control differs')
            (base/('native-'+method+'.cold')).write_bytes(control)
            out['native-'+method]=dict(cold=len(control),codec=codec,warm=len(best_transport(body)[0]))
        replays=[best_transport([b'OAreplay',sig,i,record_tape(s.raw[:n],i)]) for i in range(3)]
        control,codec=min(replays,key=lambda result:len(result[0]));require(tuple(raw_replay(case,qs,control))==golden,'different raw replay')
        (base/'literal.cold').write_bytes(control);out['literal']=dict(cold=len(control),codec=codec)
        # Retain count, extrema, and the fanout mass, but move the only unresolved actual occurrence.
        packet=transport(wire);changed=False
        for rec in packet[3][0][-1]:
            if rec[-1] is not None:
                runs,types=rec[-1]
                for run in runs:
                    a,b,c=run
                    if b-a==1 and any(lo<=a+1<bnd for lo,bnd,quota,mult in types):
                        run[:]=[a+1,b+1,c];changed=True;break
            if changed:break
        require(changed,'the shifted incidence test was not exercised')
        altered,_=best_transport(packet)
        try:fresh(case,qs,altered)
        except ValueError:pass
        else:raise AssertionError('accepted a shifted actual original occurrence')
        bad=[list(row) for row in qs]
        for row in bad:
            if row[0]==len(s.views['ordinary'])-1:row[5]=bytes(32)
        try:fresh(case,bad,wire)
        except ValueError:pass
        else:raise AssertionError('accepted a changed held original BG2 root')
        print('independent controls',[(k,v['cold']) for k,v in out.items()],flush=True)
    dest=cohort+('-preview' if preview else '-direct' if direct_source else '')
    (base/(dest+'.json')).write_text(json.dumps(out,indent=2)+'\n')


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('case');parser.add_argument('n',type=int)
    parser.add_argument('--cohorts',nargs='+',default=['sparse','audit','unseen','interior'])
    parser.add_argument('--preview',action='store_true');parser.add_argument('--direct',action='store_true')
    parser.add_argument('--read',type=Path);parser.add_argument('--requests',type=Path);a=parser.parse_args()
    if a.read:
        ans=read_saved(a.case,a.n,caps.decode(a.requests.read_bytes()),a.read.read_bytes())
        print(sha256(caps.encode(ans)).hexdigest())
    else:
        for c in a.cohorts:run(a.case,a.n,c,preview=a.preview,direct_source=a.direct)
