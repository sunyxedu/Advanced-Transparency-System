"""Official namespace proofs for original logged occurrences, with a verifiable B+ root-to-NMT conversion."""

import argparse
from base64 import b64decode,b64encode
from bisect import bisect_left
from copy import deepcopy
from hashlib import sha256
import json
import os
from pathlib import Path
from struct import pack
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from check_derived_source_cut import pack as encode,unpack
from check_extended_source_queries import questions
from check_shared_window_service import wanted
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from monotone_graph import Reader
from packed_digit_runs import require
import pascal_source_native as old_source
import rank_envelope_batch as ranks
import shared_issuance_cover as issued
from shared_window_service import release
import snapshot_hash_archive as index
import snapshot_window_service as windows
from weighted_group_dictionary import branch


def build(out,fetch):
    import shutil
    import fcntl
    dest=out/'native';dest.mkdir(exist_ok=True,parents=True)
    go=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go'
    env=dict(os.environ,GOTOOLCHAIN='local');env['GOPROXY']='https://proxy.golang.org' if fetch else 'off'
    binary=(out/'official-nmt').resolve()
    with (out/'build.lock').open('a') as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        (dest/'go.mod').write_text('module deployednmtcontrol\n\ngo 1.26.0\n\nrequire github.com/celestiaorg/nmt v0.24.5\n')
        shutil.copyfile(Path(__file__).with_name('deployed_nmt_control')/'main.go',dest/'main.go')
        subprocess.run([go,'mod','tidy'],cwd=dest,env=env,check=True)
        require('github.com/celestiaorg/nmt v0.24.5 h1:B98yOeR5OZc/aNXYcSBZHurI1/7UX3pL/L5eBev+fTw=' in (dest/'go.sum').read_text().splitlines(), 'different pinned namespace module')
        subprocess.run([go,'build','-trimpath','-o',binary,'.'],cwd=dest,env=env,check=True)
    return binary


def run_tool(tool,data):
    value=subprocess.run([tool],input=json.dumps(data).encode(),capture_output=True)
    require(value.returncode==0,'official namespace verifier rejected evidence: '+value.stderr.decode(errors='replace'))
    return json.loads(value.stdout)


def box(v):return b64encode(v).decode()


def as_node(raw):
    require(type(raw) is bytes and len(raw)==96,'wrong original namespace node size')
    return raw[:32],raw[32:64],raw[64:]


def original_open(tape,rows,claimed):
    require(type(rows) is bytes and len(rows)==claimed.count*72 and type(tape) is bytes,'wrong original leaf disclosure')
    count=claimed.count;bits=max(2*count-1,0)
    require(len(tape)==(bits+7)//8 and (not bits%8 or not tape[-1] & ((1<<(8-bits%8))-1)),'incorrect native geometry encoding')
    opened=[];stack=[];prev=None
    for i in range(bits):
        if tape[i//8]>>(7-i%8)&1:
            require(len(stack)>=2,'bad old postfix');b,y=stack.pop();a,x=stack.pop();stack.append((a+b,branch(a,x,b,y)))
        else:
            p=len(opened)*72;v=rows[p:p+72];require(len(v)==72 and (prev is None or prev<v[:40]),'disordered original occurrences')
            k,at=int.from_bytes(v[:32],'big'),int.from_bytes(v[32:40],'big');require(at<claimed.size,'position outside actual original')
            stack.append((1,index.occurrence(k,at,v[40:])));prev=v[:40];opened.append(v)
    calculated=stack[0] if count and len(stack)==1 else index.EMPTY
    require(len(opened)==count and calculated==(count,claimed.digest),'different genuine original B+ root')
    return opened


def convert(kind,s,tool,bh_image,ctx,*,wide=False):
    require(type(ctx) is list and len(ctx)==6 and ctx[0]==b'NMfromBH','invalid native source conversion')
    _,receipt,prior,sig,tape,body=ctx
    with TemporaryDirectory() as tmp:
        file=Path(tmp)/'flat.receipt';file.write_bytes(receipt)
        auth=flat.cold(kind,s.trust,bh_image,file,s.images[kind],prior,caps.decode(sig),s.host,s.notes)
    rows=original_open(tape,body,auth.anchor.last)
    r=run_tool(tool,dict(Mode='build-wide' if wide else 'build',Rows=list(map(box,rows)),Keys=[]))
    return auth,b64decode(r['Root'],validate=True),rows


def prepare(s,m,kind,qs,bykey):
    ids=sorted({m.cuts[-1].epoch}|{q[0] for q in qs});end=m.cuts[-1]
    native=s.catalogues[kind].prove(ids);normal,pins=windows.parameters(kind,s.sources[kind],{i:s.views[kind][i] for i in ids},qs,end.size,end.raw)
    raw=bytearray();ranks._raw_packet(s.tree.at(end.size),ranks._params(end.size,pins),(),pins,raw)
    keys=sorted({k.to_bytes(32,'big') for k,_,_,_ in normal});targets={k for k in keys}
    all_rows={k:[b64decode(v,validate=True) for v in bykey[k]['Values'] or []] for k in keys}
    wanted_=set()
    for k,lo,hi,last in normal:
        vals=[int.from_bytes(v[32:40],'big') for v in all_rows[k.to_bytes(32,'big')]]
        a,b=bisect_left(vals,lo),bisect_left(vals,hi);wanted_.update(vals[max(a,b-1) if last else a:b])
    bounds=set();encoded=[];checks={};mod={}
    for k in keys:
        p=bykey[k];nodes=[as_node(b64decode(v,validate=True)) for v in p['Nodes'] or []]
        missing=as_node(b64decode(p['Absent'],validate=True)) if p['Absent'] else None
        for lo,hi,_ in nodes+([missing] if missing else []):bounds.add(lo);bounds.add(hi)
        seen=[]
        for row in all_rows[k]:
            at=int.from_bytes(row[32:40],'big');seen.append(at);require(checks.setdefault(at,row[40:])==row[40:],'conflicting original leaf')
        mod[k]=p['Start'],p['End'],nodes,missing,seen
    extra=sorted(bounds-targets);dictionary=keys+extra;loc={k:i for i,k in enumerate(dictionary)}
    def compact(v):
        if v is None:return None
        a,b,d=v;return [loc[a],d] if a==b else [loc[a],loc[b],d]
    for k in keys:
        a,b,ns,missing,positions=mod[k];encoded.append([a,b,[compact(v) for v in ns],compact(missing),positions])
    remaining=sorted(set(checks)-wanted_)
    return [b'NMquery1',native,bytes(raw),extra,encoded,b''.join(checks[v] for v in remaining),[s.raw[p] for p in sorted(wanted_)]]


def check(tool,auth,root,qs,packet):
    require(type(packet) is list and len(packet)==7 and packet[0]==b'NMquery1','bad keyed native namespace session')
    _,views,paths,extra,certs,digests,raw=packet;end=auth.anchor.last
    state,clocks=issued.verify_with_clocks(auth.native,sorted({end.epoch}|{q[0] for q in qs}),views)
    n,h,_=release(auth.kind,state[end.epoch]);require((n,h,clocks[end.epoch])==(end.size,end.raw,end.chain),'wrong original cutoff')
    norm,pins=windows.parameters(auth.kind,auth.native,state,qs,n,h)
    r=Reader(paths);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},r);r.done()
    keys=sorted({k.to_bytes(32,'big') for k,_,_,_ in norm});table=keys+extra
    require(type(extra) is list and extra==sorted(set(extra)) and not set(extra)&set(keys) and all(type(k) is bytes and len(k)==32 for k in extra)
            and len(keys)==len(certs),'wrong namespace dictionary')
    groups={};all_={};qnodes=[]
    def expand(v):
        require(type(v) is list and len(v) in (2,3) and all(type(x) is int and 0<=x<len(table) for x in v[:-1]) and type(v[-1]) is bytes and len(v[-1])==32,'invalid namespace descriptor')
        return table[v[0]]+table[v[-2]]+v[-1]
    for key,p in zip(keys,certs,strict=True):
        a,b,nodes,missing,positions=p
        require(type(positions) is list and positions==sorted(set(positions)) and all(type(i) is int and 0<=i<n for i in positions),'unordered original group positions')
        expanded=list(map(expand,nodes));leaf=expand(missing) if missing is not None else None
        qnodes.append(dict(Key=box(key),Start=a,End=b,Nodes=list(map(box,expanded)),Absent=box(leaf) if leaf else None));groups[key]=positions
        all_.update((i,None) for i in positions)
    result=[];positions=set()
    for k,lo,hi,last in norm:
        v=groups[k.to_bytes(32,'big')];a,b=bisect_left(v,lo),bisect_left(v,hi);answer=v[max(a,b-1) if last else a:b];positions.update(answer);result.append(answer)
    positions=sorted(positions);others=sorted(set(all_)-set(positions));require(type(digests) is bytes and len(digests)==32*len(others) and len(raw)==len(positions),'missing authenticated record or digest')
    bodies=dict(zip(positions,raw,strict=True));all_.update((i,TreeHash.leaf(v)) for i,v in bodies.items());all_.update((i,digests[j*32:j*32+32]) for j,i in enumerate(others))
    for k,row in zip(keys,qnodes,strict=True):row['Values']=[box(k+pack('>Q',i)+all_[i]) for i in groups[k]]
    require(run_tool(tool,dict(Mode='verify',Root=box(root),Proofs=qnodes))==len(keys),'incorrect number of official verifications')
    return tuple(tuple((p,bodies[p]) for p in group) for group in result)


def check_full(auth,rows,qs,fields):
    views,links,raw=fields;end=auth.anchor.last
    states,clocks=issued.verify_with_clocks(auth.native,sorted({v[0] for v in qs}|{end.epoch}),views)
    n,h,_=release(auth.kind,states[end.epoch]);require((n,h,clocks[end.epoch])==(end.size,end.raw,end.chain),'different original held head')
    normalized,pins=windows.parameters(auth.kind,auth.native,states,qs,n,h)
    path=Reader(links);ranks._read_raw(n,ranks._params(n,pins),(),pins,{},path);path.done()
    keys={};digests={}
    for row in rows:
        k=int.from_bytes(row[:32],'big');p=int.from_bytes(row[32:40],'big')
        keys.setdefault(k,[]).append(p);require(digests.setdefault(p,row[40:])==row[40:],'contradictory genuine raw leaf')
    hits=[];positions=set()
    for k,lo,hi,last in normalized:
        group=keys.get(k,());a,b=bisect_left(group,lo),bisect_left(group,hi);part=group[max(a,b-1) if last else a:b]
        hits.append(part);positions.update(part)
    order=sorted(positions);require(len(order)==len(raw),'missing ordered raw answers');values=dict(zip(order,raw,strict=True))
    require(all(TreeHash.leaf(v)==digests[p] for p,v in values.items()),'different authoritative original data')
    return tuple(tuple((p,values[p]) for p in match) for match in hits)


def named_cases(s,m,rows):
    keys=sorted({v[:32] for v in rows})
    candidates={'rare':questions(s,'ordinary',False),'popular':questions(s,'ordinary',True),'all':s.requests['ordinary']}
    from ct_balance_log import route
    for role,outside in (('absent-outside',True),('absent-inside',False)):
        for i in range(1<<20):
            name=f'unregistered-public-open-range-{i}'.encode();k=route(name).to_bytes(32,'big')
            if k not in keys and (k<keys[0] or k>keys[-1])==outside:break
        else:raise AssertionError('missing disjoint absence fixture')
        v=s.views['ordinary'][-1];candidates[role]=[[len(m.cuts)-1,v.size,v.raw,name,0,v.size,False,v.mapping]]
    return keys,candidates


def run(case,end,out,old,root,fetch):
    from ct_balance_log import route
    tool=build(out,fetch);s,m,layout,parent,image,_,_,_=old_source.material(case,end,root,old)
    old_pages=index.Archive()
    for cut,rows in zip(m.cuts[1:],m.records,strict=True):old_pages.publish(cut.size,rows)
    _,tape,_=old_source.old_shape(old_pages)
    rows=[k.to_bytes(32,'big')+pack('>Q',p)+v for k,p,v in layout.rows]
    keys,candidates=named_cases(s,m,rows)
    asks=sorted({route(q[3]).to_bytes(32,'big') for qs in candidates.values() for q in qs})
    result=run_tool(tool,dict(Mode='build',Rows=list(map(box,rows)),Keys=list(map(box,asks))))
    bykey={b64decode(p['Key'],validate=True):p for p in result['Proofs']};origin=b64decode(result['Root'],validate=True)
    dest=out/(case+str(end));dest.mkdir(exist_ok=True);negative={};profiles={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        ctx=[b'NMfromBH',parent.read_bytes(),prior,caps.encode(s.signature),tape,b''.join(rows)]
        warm=encode(ctx);auth,bound,all_rows=convert(kind,s,tool,image,unpack(warm));require(bound==origin and list(all_rows)==rows,'different real native sorted sequence')
        metrics={}
        for name,q in candidates.items():
            qs=(q if kind=='ordinary' else [[*item[:-1],s.views[kind][item[0]].root] for item in q])
            packet=prepare(s,m,kind,qs,bykey);proof=encode(packet)
            answers=check(tool,auth,bound,qs,unpack(proof));truth=tuple(wanted(s,qs));require(answers==truth,'different original answer')
            whole=encode([ctx,packet[1],packet[2],packet[-1]])
            require(check_full(auth,all_rows,qs,unpack(whole)[1:])==truth,'full source replay differs')
            original,_=windows.build(s,m,old_pages,kind,qs,mode='latest');old_wire=encode(original);assert tuple(windows.read(auth,qs,unpack(old_wire)))==truth
            metrics[name]=dict(questions=len(qs),occurrences=sum(map(len,answers)),unique_raw_bytes=sum(map(len,{p:v for a in answers for p,v in a}.values())),
                               held_key_queries=len(packet[4]),official_proof_nodes=sum(len(v[2]) for v in packet[4]),absence_leaf_digests=sum(v[3] is not None for v in packet[4]),
                               all_group_positions=sum(len(v[4]) for v in packet[4]),guard_leaf_openings=0,
                               namespace_proof_wire=len(proof),original_bplus_same_queries=len(old_wire),
                               root_conversion_bytes=len(warm),complete_with_proofs=len(encode([ctx,packet])),
                               full_disclosure_refilter_bytes=len(whole))
            if name=='rare':
                (dest/(kind+'.root')).write_bytes(warm);(dest/(kind+'.questions')).write_bytes(caps.encode(qs));(dest/(kind+'.query')).write_bytes(proof)
                from check_pascal_source_queries import reject
                bad=deepcopy(packet);bad[-1]=[b'other genuine-looking row'];reject(lambda:check(tool,auth,bound,qs,bad))
                bad=bytearray(ctx[-1]);bad[20]^=1;altered=ctx[:-1]+[bytes(bad)];reject(lambda:convert(kind,s,tool,image,altered))
                if packet[4][0][2]:
                    bad=deepcopy(packet);bad[4][0][2][0][-1]=bytes(32);reject(lambda:check(tool,auth,bound,qs,bad))
                negative[kind]=True
        profiles[kind]=metrics
    return dict(case=case,end=end,postings=len(rows),namespaces=len(keys),namespace_bytes=32,node_bytes=96,ignore_max_namespace=False,
                nmt_root=origin.hex(),original_flat_image=image,approved_bh_sha256=sha256(parent.read_bytes()).hexdigest(),
                actual_signed_size=s.sources['ordinary'][2],official_version='v0.24.5',profiles=profiles,rejections=negative)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__);parser.add_argument('case',choices=('go','sabre'));parser.add_argument('end',type=int)
    parser.add_argument('--root',type=Path,default=Path('tmp'));parser.add_argument('--out',type=Path,default=Path('tmp/deployed-nmt-2026-11-22'))
    parser.add_argument('--original',type=Path,default=Path('tmp/flat-sorted-source-2026-11-22'));parser.add_argument('--fetch',action='store_true')
    parser.add_argument('--read',choices=('ordinary','grouped'));a=parser.parse_args()
    if a.read:
        from check_source_extension import pinned
        trust,_,host,notes=pinned(a.case,a.root);kind=a.read
        image=(a.root/'horizon-projection-2026-11-21'/('final-binary_issuances.id' if kind=='ordinary' else 'final-registered_rows.id')).read_text().strip()
        old_image=(a.original/'approved/flat_sorted_source.id').read_text().strip();d=a.out/(a.case+str(a.end));tool=build(a.out,False)
        trust_data=SimpleNamespace(trust=trust,host=host,notes=notes,images={kind:image})
        auth,root,_=convert(kind,trust_data,tool,old_image,unpack((d/(kind+'.root')).read_bytes()));require(auth.anchor.last.size==a.end,'wrong original horizon')
        answers=check(tool,auth,root,caps.decode((d/(kind+'.questions')).read_bytes()),unpack((d/(kind+'.query')).read_bytes()))
        v=dict(original_issued_raw_size=a.end,original_signed_size=auth.native[2],nmt_root=root.hex(),questions=len(answers),returned=sum(map(len,answers)),digest=sha256(caps.encode(answers)).hexdigest())
    else:v=run(a.case,a.end,a.out,a.original,a.root,a.fetch)
    print(json.dumps(v,sort_keys=True))
