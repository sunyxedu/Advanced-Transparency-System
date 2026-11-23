"""Check the sparse-input guest against signed originals, native releases and the checksum transport control."""

import argparse
from copy import deepcopy
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from build_emitter_feed import ROOT,HOST,locations,run
from build_byte_row_projection import ROOT as PRIOR
from check_emitter_feed import inputs,prediction,profiles
from check_shared_window_genesis import config
from emitter_feed_service import Source,delivery,read
from emitter_sparse_inputs import SparseSource
import external_prefix_caps as caps
import go_checksum_transport as checksum
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import shared_window_codec as codec
import shared_window_genesis_head as signed
from shared_window_service import read_questions


def bridge(obj):
    tag,sig,dates,receipt,catalogue,meta,mask,rows,fields,missing,edges=obj
    return [b'BYlog001',sig,[tag,receipt,catalogue],[fields,missing,edges],dates,mask,meta,b'',rows]


def unbridge(obj):
    _,sig,(tag,receipt,catalogue),(fields,missing,edges),dates,mask,meta,empty,rows=obj
    require(empty==b'' and tag==b'SFread01','wrong conditional checksum message')
    return [tag,sig,dates,receipt,catalogue,meta,mask,rows,fields,missing,edges]


def unpack(packet):
    obj=transport(packet)
    if obj[0]==b'SFread01':return obj
    return unbridge(checksum.restore(obj))


def subset(case,n,budget):
    s,rows,shapes,labels,dates=inputs(case,n)
    if n==49152:
        path=PRIOR/(case+str(n))/'budget'/(str(budget)+'.indices')
        chosen=caps.decode(path.read_bytes())
    else:
        # A fixed reproducible selection spanning clear-only, mixed and projected-only subtrees.
        chosen=sorted(range(n),key=lambda p:sha256(p.to_bytes(4,'big')).digest())[:budget]
    ids=set(chosen)
    require(len(ids)==len(chosen)==budget and all(0<=p<n for p in ids),'invalid projection budget')
    return s,rows,[shape if p in ids else b'' for p,shape in enumerate(shapes)],labels,dates


def current(case,n,budget,mode):
    s,rows,shapes,labels,dates=subset(case,n,budget)
    src=SparseSource(rows,shapes,labels,dates,mode)
    d=ROOT/'sparse'/(case+str(n))/(str(budget)+'-'+mode);d.mkdir(exist_ok=True,parents=True)
    job=d/'native.job';job.write_bytes(src.job);job.with_suffix('.journal').write_bytes(src.journal)
    counters=dict(**src.sparse_stats,epochs=len(dates),job_bytes=len(src.job),
                  optional_leaves=sum(len(c.keep) for c in src.cuts),optional_groups=sum(len(c.groups) for c in src.cuts),
                  selected_emitters=sum(bool(shape and names) for shape,names in zip(shapes,labels,strict=True)))
    return s,src,job,counters


def run_cases(case,n,budget,mode,action,structured):
    s,src,job,stats=current(case,n,budget,mode)
    d=job.parent;digest=locations(True)[2].read_text().strip()
    if action=='execute':
        stats['guest']=run(job,'execute',True);(d/'execute.json').write_text(json.dumps(stats,indent=2)+'\n')
        print(json.dumps(stats));return
    seal=action=='cold'
    require(job.with_suffix('.executed').read_bytes()==src.journal,'expected independently executed native source')
    if seal:require(job.with_suffix('.verified').read_bytes()==src.journal,'incorrect independently stock-verified public output')
    receipt=job.with_suffix('.receipt').read_bytes() if seal else b''
    term=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    guard,predicate=prediction(case)
    offer_cache={}
    stats['cold_receipt']=seal;stats['profiles']={}
    for name,role,queries,expected in profiles(case,n):
        q=read_questions(codec.decode(queries.read_bytes()))
        dates=src.dates[:max(x[0] for x in q)]
        obj=delivery(src,dates,q,term,receipt);stamp=sha256(caps.encode(obj)).digest()
        if stamp not in offer_cache:
            if structured:
                require(case=='go','checksum modeling requires true Go records')
                packet,method=checksum.strongest(bridge(obj))
                restored=unbridge(checksum.restore(transport(packet)))
            else:
                packet,method=best_transport(obj);restored=transport(packet)
            require(restored==obj,'transport changed the exact source evidence')
            offer_cache[stamp]=packet,method,restored
        packet,method,restored=offer_cache[stamp]
        ans,work=read(s.trust,role,dates,q,restored,digest,HOST,guard,s.notes,predicate=predicate,
                      installed=None if seal else src.journal)
        require(caps.encode([sha256(caps.encode(a)).digest() for a in ans])==expected.read_bytes(),'different original history')
        stats['profiles'][name]=dict(**work,queries=len(q),wire_bytes=len(packet),codec=method)
        (d/(name+('.cold' if seal else '.local'))).write_bytes(packet)
        if seal:
            (d/(name+'.req')).write_bytes(queries.read_bytes());(d/(name+'.dates')).write_bytes(caps.encode(dates))
            result=subprocess.run([sys.executable,Path(__file__).resolve(),'child',case,str(n),str(budget),
                '--mode',mode,'--cohort',name,'--role',role],check=True,capture_output=True)
            require(result.stdout==expected.read_bytes(),'cold detached process changed original historical answers')
        print(name,stats['profiles'][name],flush=True)
    (d/('cold.json' if seal else 'local.json')).write_text(json.dumps(stats,indent=2)+'\n')


def negative():
    import os
    from build_emitter_feed import SDK
    from ct_cold_disclosure import TreeHash
    from emitter_sparse_inputs import sparse_witness
    import shared_window_genesis as genesis
    case='go';n=144
    s,rows,shapes,labels,dates=inputs(case,n)
    qname,_,req,expected=next(v for v in profiles(case,n) if v[0]=='ordinary-144-few')
    q=read_questions(codec.decode(req.read_bytes()))
    signal=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes,digest_only=True)
    guard,pred=prediction(case);area=ROOT/'negative';area.mkdir(exist_ok=True)
    def inspect(obj,journal,role='ordinary',query=q):
        ans,stats=read(s.trust,role,dates,query,obj,'',HOST,guard,s.notes,predicate=pred,installed=journal)
        require(caps.encode([sha256(caps.encode(a)).digest() for a in ans])==expected.read_bytes(),'answers changed')
        return stats
    result={}
    def reject(name,call):
        try:call()
        except ValueError as e:result[name]=str(e)
        else:raise AssertionError(name+' accepted')
    def flip(v):return bytes([v[0]^1])+v[1:]
    # Add a real key to a different position of the SAME original epoch.
    proposed=[list(v) for v in labels]
    for a,b in zip([0,*dates[:-1]],dates,strict=True):
        empty=next((i for i in range(a,b) if not proposed[i]),None)
        full=next((i for i in range(a,b) if proposed[i]),None)
        if empty is not None and full is not None:
            proposed[empty].append(proposed[full][0]);break
    require(proposed!=[list(v) for v in labels],'wrong negative fixture')
    lied=Source(rows,shapes,labels,dates,'groups',proposed=proposed)
    job=area/'false-placement.job';job.write_bytes(lied.job);job.with_suffix('.journal').write_bytes(lied.journal)
    run(job,'execute')
    reject('accepted false emitting position',lambda:inspect(delivery(lied,dates,q,signal,b''),lied.journal))
    fallback=delivery(lied,dates,q,signal,b'',ignore_groups=True)
    result['true original answers via opaque dishonest group advice']=inspect(fallback,lied.journal)
    wrong=deepcopy(fallback);wrong[-2]=flip(wrong[-2])
    reject('false RFC fallback hash',lambda:inspect(wrong,lied.journal))
    wrong=deepcopy(fallback);wrong[7]=flip(wrong[7])
    reject('false observable original value',lambda:inspect(wrong,lied.journal))
    badq=[list(r) for r in q]
    for r in badq:
        if r[0]==q[-1][0]:r[-1]=flip(r[-1])
    reject('false old original auxiliary root',lambda:inspect(fallback,lied.journal,query=badq))
    # Position zero is clear. The first private RFC subtree is therefore the
    # very first instruction following this frame's sorted selected offsets.
    shapes=[v if i%4==2 else b'' for i,v in enumerate(shapes)]
    partial=SparseSource(rows,shapes,labels,dates,'all')
    packet=delivery(partial,dates,q,signal,b'')
    inspect(packet,partial.journal)
    p=next(i for i,row in enumerate(rows) if not labels[i] and not shapes[i] and packet[7].count(row)==1)
    offset=rows[p].index(b'h1:')+3
    changed=rows[p][:offset]+(b'A' if rows[p][offset:offset+1]!=b'A' else b'B')+rows[p][offset+1:]
    wrong=deepcopy(packet);wrong[7]=wrong[7].replace(rows[p],changed,1)
    reject('false clear complement body',lambda:inspect(wrong,partial.journal))
    require(result['false clear complement body']=='different projection or selected native hash fields','wrong complement rejection')
    from row_projection_transport import members
    output=members(packet[6],n)
    p=next(i for i in range(n) if not labels[i] and shapes[i])
    wrong=deepcopy(packet)
    e=next(i for i,t in enumerate(dates) if p<t);c=partial.cuts[e]
    offset=32*sorted(c.keep-output).index(p);field=wrong[8][e]
    field[2]=field[2][:offset]+flip(field[2][offset:])
    reject('false optional selected leaf',lambda:inspect(wrong,partial.journal))
    require(result['false optional selected leaf']=='different projection or selected native hash fields','wrong unused digest rejection')
    hits=[]
    def sparse_row(i):
        require(shapes[i],'witness producer accessed an unselected original');hits.append(i);return rows[i]
    repeated,counts=sparse_witness(dates,{i:d for i,d in enumerate(shapes) if d},sparse_row,
        {p for c in partial.cuts for p in c.keep},[{} for _ in dates],s.tree.at(n).subroot)
    require(repeated==partial.job and len(hits)==len(set(hits))==sum(bool(v) for v in shapes),'dense/sparse producer mismatch')
    result['independent selective archive calls']=counts
    for role,begin in [('ordinary',genesis.BinaryIndex()),('grouped',genesis.GroupIndex(s.trust.rules()))]:
        empty=[(0,0,TreeHash.empty,b'x',0,0,False,begin.root)]
        obj=delivery(partial,[],empty,signal,b'')
        ans,_=read(s.trust,role,[],empty,obj,'',HOST,guard,s.notes,predicate=pred,installed=partial.journal)
        require(ans==((),),'wrong historical genesis answer')
    first_count=int.from_bytes(partial.job[16:20],'big');offset=20+4*first_count
    false=bytearray(partial.job);false[offset]^=1
    job=area/'false-complement.job';job.write_bytes(false)
    image=locations(True)[1];out=job.with_suffix('.executed')
    env={**os.environ,'RISC0_SERVER_PATH':str(SDK/'sdk/r0vm')}
    env.pop('RISC0_DEV_MODE',None)
    subprocess.run([HOST,'execute',image,job,out],check=True,capture_output=True,env=env)
    bad=out.read_bytes()
    require(bad[:20]==partial.journal[:20] and bad[20:52]!=partial.journal[20:52],'bad auxiliary witness kept original root')
    reject('independently executed false complement root vs original signature',lambda:inspect(packet,bad))
    (area/'result.json').write_text(json.dumps(result,indent=2)+'\n');print(result)


def controls():
    import byte_row_projection as byte
    from ct_cold_disclosure import TreeHash
    import partial_raw_gap_service as integrity
    import shared_window_genesis as genesis
    case,n,budget='go',49152,8192
    s,rows,_,_,dates=subset(case,n,budget);guard,pred=prediction(case)
    base=PRIOR/'go49152/budget';area=base/'8192-service'
    def smallest(paths):
        return min((p for p in paths if p.is_file()),key=lambda p:p.stat().st_size)
    ordinary=smallest([area/'structured-literal',area/'literal-strong',base/'structured-literal',area/'literal'])
    prior=smallest([area/'structured-mixed',base/'structured-mixed',base/'8192.warm'])
    full_packet=ordinary.read_bytes();all_packet=prior.read_bytes()
    full=checksum.restore(transport(full_packet));projection=checksum.restore(transport(all_packet))
    tag,signal,calendar,layout,body=full
    require(tag==b'RGfull01' and calendar==dates and genesis.records(body,layout,n)==rows,'different complete raw tape')
    require(transport((base/'8192.warm').read_bytes())==projection,'different original selected-row packets')
    installed=(base/'8192.executed').read_bytes()
    require(installed==(base/'8192.journal').read_bytes(),'different prior independent selected row journal')
    labels=pred[0](guard,[(len(v),[(128,v)] if v else []) for v in rows],pred[1])
    leaves=[TreeHash.leaf(v) for v in rows];work={}
    for name,role,query,gold in profiles(case,n):
        q=read_questions(codec.decode(query.read_bytes()))
        held,high=integrity.raw_context(s.trust,dates,q,signal,leaves,s.notes)
        original,used=integrity.answer(s.trust,role,dates,q,held,leaves,labels,rows.__getitem__)
        checked,info=byte.read(s.trust,role,dates,q,projection,'',HOST,guard,s.notes,
                               installed=installed,predicate=(*pred,'intervals'))
        require(original==checked and caps.encode([sha256(caps.encode(a)).digest() for a in original])==gold.read_bytes(),
                'matched strong control changed original historical answers')
        work[name]=dict(queries=len(q),signed_size=high,returned_positions=len(used),all_h=info)
    out=dict(literal_bytes=len(full_packet),all_h_bytes=len(all_packet),literal_path=str(ordinary),all_h_path=str(prior),
             literal_sha256=sha256(full_packet).hexdigest(),all_h_sha256=sha256(all_packet).hexdigest(),work=work)
    (ROOT/'sparse/go49152/8192-mixed/controls.json').write_text(json.dumps(out,indent=2)+'\n');print(out)


def child(case,n,budget,mode,name,role):
    d=ROOT/'sparse'/(case+str(n))/(str(budget)+'-'+mode)
    q=read_questions(codec.decode((d/(name+'.req')).read_bytes()));dates=caps.decode((d/(name+'.dates')).read_bytes())
    _,trust,_,_,_,notes=config(case);guard,predicate=prediction(case)
    ans,_=read(trust,role,dates,q,unpack((d/(name+'.cold')).read_bytes()),locations(True)[2].read_text().strip(),
               HOST,guard,notes,predicate=predicate)
    sys.stdout.buffer.write(caps.encode([sha256(caps.encode(a)).digest() for a in ans]))


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('action',choices=('execute','local','cold','negative','controls','child'));cli.add_argument('case',choices=('go','sabre'))
    cli.add_argument('n',type=int);cli.add_argument('budget',type=int);cli.add_argument('--mode',default='mixed')
    cli.add_argument('--structured',action='store_true');cli.add_argument('--cohort');cli.add_argument('--role');args=cli.parse_args()
    if args.action=='negative':negative()
    elif args.action=='controls':controls()
    elif args.action=='child':child(args.case,args.n,args.budget,args.mode,args.cohort,args.role)
    else:run_cases(args.case,args.n,args.budget,args.mode,args.action,args.structured)
