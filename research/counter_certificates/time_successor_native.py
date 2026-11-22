"""Native interleaved SHA measurement on the same genuine rank and keyed workloads as Pascal/RFC/B+."""

import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from struct import pack
import subprocess
from tempfile import TemporaryDirectory

from check_pascal_latency import field,list_jobs,native_packet
from check_pascal_source_queries import read_range
from ct_balance_log import route
from ct_cold_disclosure import TreeHash
from pascal_range_index import Layout
from rank_page_cover import split_size
from rfc_catalog_query import inclusion_path
import single_successor_index as chain
from single_successor_source import ROOT,stage
import snapshot_hash_archive as bh
import flat_sorted_source as original


def directions(n,j):
    path=[]
    while n>1:
        m=split_size(n)
        if j<m:path.append(True);n=m
        else:path.append(False);j-=m;n-=m
    return list(reversed(path))


def native_chain(a,k,lo,hi,mode,raw,*,rank):
    ops=[]
    def g(key,pos,h): ops.append(b'\0'+key.to_bytes(32,'big')+pack('>Q',pos)+h)
    if mode=='global':
        root=a.global_tree
        if rank:
            p=a.rank_proof(lo,hi,raw)
            target=hi-1
            answer=chain.read_rank(len(a.rows),a.global_tree.root(),lo,hi,p,len(raw))
            seed=p[1] if lo else chain.G0
            positions={pos for _,pos,_ in answer}
            for key,pos,_ in answer:g(key,pos,a.raw[pos])
        else:
            p=a.global_window(k,lo,hi,False,raw)
            answer=chain.read_global(len(a.rows),a.global_tree.root(),k,lo,hi,False,p,len(raw))
            target=p[1];seed=chain.G0
            if p[2]:
                key,pos,h,old=p[2];seed=old or chain.G0;g(int.from_bytes(key,'big'),pos,h)
            positions={pos for pos,_ in answer}
            for pos,_ in answer:g(k,pos,a.raw[pos])
            if p[3]:
                key,pos,h=p[3];g(int.from_bytes(key,'big'),pos,h)
    else:
        require_queries={k:[(lo,hi,False)]}
        q=a.key_batch(require_queries,raw)
        values,cost=chain.read_key_batch(len(a.rows),len(a.names),a.occ.root(),a.term.root(),require_queries,q,len(raw))
        assert cost['terminal_points']+cost['successor_points']==1
        answer=values[k,lo,hi,False];positions={p for p,_ in answer}
        table=q[1][0][1]
        if table[0]==0:
            _,target,who,after,plus,h=table;seed=h if plus else chain.K0
            ops.append(b'\3'+bytes([int(bool(who))+2*bool(after)])+who+after+pack('>Q',plus))
            root=a.term
        else:
            _,start,tag,target,guard=table[1]
            prev,seed=start if start else (0,chain.K0)
            for pos,_ in answer:
                ops.append(b'\1'+pack('>QQ',prev,pos)+a.raw[pos]);prev=pos+1
            if tag==0:
                ops.append(b'\2'+chain.ke(k)+pack('>QQ',guard,prev));root=a.occ
            else:
                ops.append(b'\3'+bytes([1+2*bool(guard)])+chain.ke(k)+guard+pack('>Q',prev));root=a.term
    proof=inclusion_path(root.at(root.count),target)
    dirs=directions(root.count,target);assert len(proof)==len(dirs)
    wire=(seed+root.root()+pack('>I',len(ops))+b''.join(ops)+pack('>I',len(proof))
          +b''.join(bytes([left])+d for left,d in zip(dirs,proof,strict=True))+pack('>I',len(positions))
          +b''.join(a.raw[pos]+field(raw[pos]) for pos in sorted(positions)))
    return wire,len(ops),len(proof)


def prepare(case,n,folder):
    s,a,_,_,_,_=stage(case,n,'global')
    b=bh.Archive();m=original.Material(s,b)
    views={'pascal':Layout(a.rows,'pascal'),'rfc':Layout(a.rows,'rfc')}
    pp=Path('tmp/pascal-source-2026-11-22')/(case+str(n))
    for name,l in views.items():
        d=pp if name=='pascal' else pp.with_name(pp.name+'-rfc')
        assert (d/'expected').read_bytes()[-32:]==l.digest
    point_source=ROOT/(case+str(n))
    for mode,root in [('global',a.global_tree.root()),('per-key',a.occ.root())]:
        assert (point_source/mode/'expected').read_bytes()[-64:-32]==root
    jobs,total=list_jobs(s,case,views,96,True)
    data=bytearray(b'SCtime01'+pack('>I',len(jobs)))
    meta={}
    for name,(kind,groups) in jobs.items():
        rank=name.startswith('rank-')
        labels=['pascal','rfc','bplus','global']+([] if rank else ['per-key'])
        data.extend(field(name.encode())+pack('>I',len(labels)))
        counts={}
        for label in labels:
            root,nrows=(views[label].digest,len(a.rows)) if label in views else (b.heads[-1].digest,len(a.rows))
            rolling=label in ('global','per-key')
            data.extend(field(label.encode())+bytes([rolling])+pack('>Q',nrows)+root+pack('>I',len(groups)))
            leaves=joins=siblings=0
            for q in groups:
                if rank:
                    lo,hi=q
                    normal=[(k,p,p+1,False) for k,p,_ in a.rows[lo:hi]]
                    answer=[tuple((pos,s.raw[pos]) for _,pos,_ in a.rows[lo:hi])]
                    k=None
                else:
                    assert len(q)==1
                    _,_,_,key,lo,hi,last,_=q[0];assert not last
                    k=route(key);normal=[(k,lo,hi,False)]
                    answer=[tuple((p,s.raw[p]) for p in a.by_key.get(k,()) if lo<=p<hi)]
                if rolling:
                    piece,op,side=native_chain(a,k,lo,hi,label,s.raw,rank=rank)
                    data.extend(piece);joins+=op;siblings+=side
                else:
                    if rank:
                        selected=range(lo,hi)
                        if label in views:proof=[b'BHposit1',views[label].cut(selected),[s.raw[p] for p in sorted({x for _,x,_ in a.rows[lo:hi]})]]
                        else:
                            snap=b.snapshot(len(m.cuts)-1)
                            proof=[b'BHposit1',snap._cut(list(selected)),[s.raw[p] for p in sorted({x for _,x,_ in a.rows[lo:hi]})]]
                        assert tuple(read_range(bh.Head(len(s.raw),nrows,root,-1),lo,hi,proof))==tuple(((p,s.raw[p]),) for k,p,_ in a.rows[lo:hi])
                    else:
                        proof=views[label].prove(normal,s.raw) if label in views else b.snapshot(len(m.cuts)-1).prove(normal,s.raw)
                        assert list(bh.read(bh.Head(len(s.raw),nrows,root,-1),normal,proof))==answer
                    piece,c=native_packet(proof,answer)
                    data.extend(piece);leaves+=c['leaves'];joins+=c['joins'];siblings+=c['hidden']
            counts[label]=dict(independent_proofs=len(groups),hidden_point_or_plain_siblings=siblings,structural_ops=joins+leaves+(siblings if rolling else 0))
        meta[name]=counts
    path=folder/(case+'.input');path.write_bytes(data)
    return path,meta


def run(case,n,core,rounds):
    base=ROOT/'latency';base.mkdir(parents=True,exist_ok=True)
    path,counts=prepare(case,n,base)
    code=Path(__file__).parent
    original=(code/'pascal_latency/main.go').read_text()
    checked='func main() {'
    assert original.count(checked)==1
    # Directly reuse the original predecoded native verifier and its reader; only its old CLI entry point is renamed.
    native=code/'successor_latency_native/chain.go'
    with TemporaryDirectory() as tmp:
        old=Path(tmp)/'pascal.go';new=Path(tmp)/'successor.go'
        old.write_text(original.replace(checked,'func legacyMain() {'));new.write_bytes(native.read_bytes())
        exe=base/('native-'+case)
        subprocess.run(['/usr/local/go/bin/go','build','-trimpath','-o',exe,old,new],check=True)
    target=base/(case+'.jsonl')
    with target.open('w') as out:
        subprocess.run(['taskset','-c',str(core),exe,path,str(rounds),'785977'],check=True,stdout=out)
    tests=defaultdict(list)
    for line in target.read_text().splitlines():
        a=json.loads(line);tests[a['job'],a['method'],a['raw']].append(a['cpu_ns']/(a['reps']*a['count']*1000))
    out={}
    for (q,m,w),v in tests.items():
        out.setdefault(q,{}).setdefault(m,{})['full_us' if w else 'structural_us']=median(v)
    report=dict(case=case,size=n,cpu=core,rounds=rounds,unit='median CPU microseconds per single proof; uniform uses mean per query inside each round',
                compiled_sha256=sha256(exe.read_bytes()).hexdigest(),original_verifier_sha256=sha256(original.encode()).hexdigest(),
                capsule_sha256=sha256(path.read_bytes()).hexdigest(),results=out,counts=counts)
    (base/(case+'.json')).write_text(json.dumps(report,indent=2)+'\n')
    print(case,out,flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int);p.add_argument('--cpu',type=int,default=66);p.add_argument('--rounds',type=int,default=15)
    a=p.parse_args();run(a.case,a.n,a.cpu,a.rounds)
