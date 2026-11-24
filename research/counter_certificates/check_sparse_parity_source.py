"""Reopen the sparse parity predicate under the same original Go or CT rows and compare the exact signed packets."""

from base64 import b64decode
from hashlib import sha256
import argparse
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory

from check_causal_cochange_origin import public, location
from detached_graph_read import Trust
import external_prefix_caps as caps
from multihead_repair_receiver import best_transport, transport
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
from shared_window_genesis_head import pack_head
import sparse_parity_signed_frontier as forest
import sparse_parity_source as scheme
from source_public_sample import load


AREA = Path('tmp/first-reader-parity-2026-11-23')
FILES = Path('tmp/checkpoint-boundaries-2026-11-19')
ENTRY = Path(__file__).resolve()


def captured(case, tag, n, notes):
    data = (FILES/(tag+'.json')).read_bytes()
    fields = json.loads(data)
    if case=='go':
        sample = load(data,notes,None)
        head = b64decode(fields['SignedHead'],validate=True)
    else:
        sample = load(data,Path(__file__).with_name('ct_public_prefix.py'),case)
        head = fields['SignedHead']
    links = [[b64decode(v,validate=True) for v in fields.get(x,())] for x in ('ToHead','ToPinned','AfterPinned')]
    signed = [head,sample.end,sample.tree.at(sample.end).root,consistency_path(sample.tree.at(sample.end),n),*links]
    return sample,signed


def result(value):
    return sha256(caps.encode(value)).digest()


def detached(action, config, notes, request, wire, *, local=None):
    """Fresh filesystem contains only public configuration, the query, packet, and the specified prior state."""
    with TemporaryDirectory() as td:
        directory = Path(td)
        (directory/'trust').write_bytes(config)
        (directory/'note').symlink_to(notes.resolve())
        (directory/'request').write_bytes(caps.encode(request))
        (directory/'packet').write_bytes(wire)
        for name,value in (local or {}).items():
            (directory/name).write_bytes(value)
        child = subprocess.run([sys.executable,ENTRY,'child',action],cwd=directory,capture_output=True)
        require(child.returncode==0,child.stderr.decode(errors='replace'))
        return child.stdout


def child(action):
    trust = Trust(*caps.decode(Path('trust').read_bytes()))
    notes = Path('note').resolve()
    q = caps.decode(Path('request').read_bytes())
    require(q[0]==scheme.PROFILE, 'unknown public parity policy')
    x = transport(Path('packet').read_bytes())
    if action=='enroll':
        _,n,m,mode,width=q
        data,sig=x
        return caps.encode(scheme.enrolled(trust,n,m,data,sig,notes,mode,width))

    _,n,m,end,positions,width=q
    if action=='later-forest':
        root,proof=x
        return result(forest.read(trust,n,m,end,root,positions,proof,notes))
    if action=='signed-two-forest':
        root,old,signature,proof=x
        return result(forest.read(trust,n,m,end,root,positions,proof,notes,held=(old,signature),prior_signed=True))
    if action=='later-standard':
        root,signed,proof=x
        return result(scheme.latest_only(trust,n,m,positions,end,root,signed,proof,notes))
    if action=='raw-pin-only':
        root=Path('end-root').read_bytes()
        return result(scheme.pinned_only(n,m,positions,end,root,x))
    if action=='cached-forest':
        conf=caps.decode(Path('state').read_bytes())
        root,proof=x
        return result(forest.read(trust,n,m,end,root,positions,proof,notes,registered=(conf,Path('pin').read_bytes()),prior_signed=True))
    if action=='cold-two':
        h,peaks,sig,ctx,proof=x
        conf=scheme.raw_only(trust,n,m,h,peaks,sig,notes,width)
        pin=scheme.pin(conf)
    elif action=='full-replay':
        old,sig,ctx,markers=x
        require(ctx[0]==end and len(old)==n,'wrong original query cutoff')
        conf,advice=scheme.enrolled(trust,n,m,old,sig,notes,'all',width)
        held={(a,w):v for a,w,v in conf[6]}
        raw=scheme.originals(end,ctx[1],positions,markers,held)
        _,_,bits=scheme.tariff(m,'all',raw,positions)
        proof=[b'SPread01',markers,[[],b''],scheme.Advice(advice,width).proof(bits)]
        pin=scheme.pin(conf)
    else:
        require(action=='registered','unknown original evidence mode')
        ctx,proof=x
        conf=caps.decode(Path('state').read_bytes())
        pin=Path('pin').read_bytes()
    require(conf[3:5]==[n,m] and conf[11]==width and ctx[0]==end, 'different public historical query')
    return result(scheme.read(trust,pin,conf,positions,ctx,proof,notes))


def independent(rows, n, m, positions):
    """Literal bit oracle using a list of candidate partners and character-wise parity."""
    width=max(1,((m-1).bit_length()+7)//8)
    truth=[]
    bits=[]
    for record in rows[:m]:
        bit=0
        for byte in record:
            bit ^= bin(byte).count('1')%2
        bits.append(bit)
    for j in positions:
        payload=rows[j]
        first=(int.from_bytes(payload[:width].ljust(width,b'\0'),'big')+j)%m
        candidates=[p for p in range(m) if p!=first]
        other=candidates[(int.from_bytes(payload[-width:].rjust(width,b'\0'),'big')+j)%len(candidates)]
        require(j>=n,'cold question entered the fixed training prefix')
        truth.append(((j,payload),) if bits[first]!=bits[other] else ())
    return tuple(truth)


def rejects(callback):
    try:callback()
    except ValueError:return
    raise AssertionError('accepted modified independently authenticated material')


def flip(data,index=0,bit=0):
    out=bytearray(data)
    out[index]^=1<<bit
    return bytes(out)


def run(case,n,m,end):
    graph,trust,_,_,notes=public(case)
    config=(graph/'trust').read_bytes()
    width=32
    earlier='go43008' if case=='go' else 'sabre16' if n<=16 else 'sabre8192'
    pre,oldsig=captured(case,earlier,n,notes)
    old=pre.rows[:n]
    _,peaks,_=scheme.early(trust,n,old,oldsig,notes)
    oldroot=pre.tree.at(n).root
    states={}
    setups={}
    for mode in ('one','all'):
        setup,method=best_transport([old,oldsig])
        enrolled=caps.decode(detached('enroll',config,notes,[scheme.PROFILE,n,m,mode,width],setup))
        require(tuple(enrolled)==scheme.enrolled(trust,n,m,old,oldsig,notes,mode,width),'different prospective installation')
        conf,data=enrolled
        advice=scheme.Advice(data,width)
        states[mode]=conf,advice
        setups[mode]=dict(acquisition_bytes=len(setup),codec=method,semantic_bytes=len(data),
                          held_header_bytes=len(caps.encode(conf)),provider_packed_bits_tree_words=sum(map(len,advice.tree.layers)))
    direct=scheme.raw_only(trust,n,m,oldroot,peaks,oldsig,notes,width)
    states['two']=direct,scheme.Advice(b'',width)
    boot,method=best_transport([oldroot,peaks,oldsig])
    setups['two']=dict(acquisition_bytes=len(boot),codec=method,semantic_bytes=0,held_header_bytes=len(caps.encode(direct)))

    # Both stateful enrollments have completed using only the earlier captured bytes.
    newer='go49152' if case=='go' else 'sabre8192'
    post,newsig=captured(case,newer,end,notes)
    require(post.rows[:n]==old,'original signed raw prefix changed')
    ext=[] if pre.signed_size==post.signed_size else [
        bytes.fromhex(v) for v in json.loads((location(case)/'operator-extension.json').read_text())['Proof']]
    root=post.tree.at(end).root
    ctx=[end,root,newsig,consistency_path(post.tree.at(end),n),ext]
    external=forest.Source(trust.origin,notes,post.tree,[(n,oldsig),(end,newsig)],ext)
    queries={'first':[n],'next16':list(range(n,min(end,n+16)))}
    stats={}

    for label,positions in queries.items():
        truth=independent(post.rows,n,m,positions)
        gold=result(truth)
        cases={}; faults=set()
        request=[scheme.PROFILE,n,m,end,positions,width]

        def price(action,packet,*,local=None):
            wire,codec=best_transport(packet)
            checked=detached(action,config,notes,request,wire,local=local)
            require(checked==gold,'isolated verifier returned a different full original record')
            return dict(bytes=len(wire),codec=codec)

        for mode,(conf,advice) in states.items():
            local={'state':caps.encode(conf),'pin':scheme.pin(conf)}
            split=scheme.send(conf,advice,positions,post.tree,post.rows,end)
            joint=scheme.send(conf,advice,positions,post.tree,post.rows,end,joint=True)
            signed=external.proof(conf,advice,positions,end,post.rows)
            simple=price('registered',[ctx,split],local=local)
            combined=price('registered',[ctx,joint],local=local)
            compact=price('cached-forest',[root,signed],local=local)
            arms={'split':simple,'joint':combined,'official-joint':compact}
            winner=min(arms,key=lambda k:arms[k]['bytes'])
            markers={j:post.rows[j] for j in positions}
            _,past,bits=scheme.tariff(m,mode,markers,positions)
            if mode=='one':
                require(len(past)<=len(positions) and len(bits)<=3*len(positions),'exceeded sparse-pair decoded operand budget')
            cases[mode]=dict(signed_response=arms[winner]['bytes'],method=winner,encodings=arms,
                 old_positions=sorted(past),opened_old_rows=len(past),advice_bits_read=len(bits),advice_positions=sorted(bits),
                 selected_raw_bytes=sum(map(len,split[2][0])),split_old_frontier_bytes=len(split[2][1]),
                 packed_advice_opening_bytes=sum(map(len,split[3][0]))+len(split[3][1]),
                 joint_frontier_bytes=len(joint[3]),joint_official_frontier_bytes=len(signed[4]))

            def read_signed(x,pin=local['pin'],state=conf):
                return forest.read(trust,n,m,end,root,positions,x,notes,registered=(state,pin),prior_signed=True)
            bad=caps.decode(caps.encode(signed))
            bad[2][0]=flip(bad[2][0])
            rejects(lambda:read_signed(bad));faults.add(mode+'/changed-selector')
            if past:
                bad=caps.decode(caps.encode(signed));bad[3][0]=flip(bad[3][0])
                rejects(lambda:read_signed(bad));faults.add(mode+'/changed-used-old-bit')
            if bits:
                bit=min(bits);used=sorted({p//(8*width) for p in bits})
                i=used.index(bit//(8*width));byte=(bit//8)%width
                bad=caps.decode(caps.encode(signed));bad[5][0][i]=flip(bad[5][0][i],byte,bit%8)
                rejects(lambda:read_signed(bad));faults.add(mode+'/changed-used-advice-bit')
            if mode=='one':
                wrong=caps.decode(caps.encode(conf));wrong[10]=bytes(32)
                rejects(lambda:read_signed(signed,state=wrong));faults.add(mode+'/wrong-advice-root')
                rejects(lambda:forest.read(trust,n,m-1,end,root,positions,signed,notes,registered=(conf,local['pin'])))
                faults.add(mode+'/wrong-public-mapper-parameters')
            if mode=='two':
                two_sig={'split':price('cold-two',[oldroot,peaks,oldsig,ctx,split]),
                         'joint':price('cold-two',[oldroot,peaks,oldsig,ctx,joint]),
                         'official-joint':price('signed-two-forest',[root,oldroot,pack_head(trust.origin,oldsig[0]),signed])}
                proof=scheme.send(conf,advice,positions,post.tree,post.rows,end,joint=True,only_later=True)
                late_forest=external.proof(conf,advice,positions,end,post.rows,only_later=True)
                late={'standard':price('later-standard',[root,newsig,proof]),'official-joint':price('later-forest',[root,late_forest])}
                cases[mode].update(cold_both_original_licenses=two_sig,best_cold_both=min(v['bytes'] for v in two_sig.values()),
                                   cold_only_later_signature=late,best_cold_later=min(v['bytes'] for v in late.values()),
                                   independently_held_later_root_only=price('raw-pin-only',proof,local={'end-root':root}))
                cases['full-replay']=price('full-replay',[old,oldsig,ctx,split[1]])
        stats[label]=dict(questions=len(positions),positions=positions,pair_indices=[scheme.pair(post.rows[j],m,j) for j in positions],
             matches=sum(map(len,truth)),answer=gold.hex(),modes=cases,rejected=sorted(faults))
    output=dict(case=case,registered_prefix=n,unknown_bit_positions=m,later_raw_end=end,
        raw_old_operator_head=pre.signed_size,raw_later_operator_head=post.signed_size,
        earlier_raw_root=oldroot.hex(),later_raw_root=root.hex(),operator_checkpoint_changed=pre.signed_size!=post.signed_size,
        profile=scheme.PROFILE.hex(),one_old_row_semantic_bits=scheme.Blocks(m,1).bits,all_semantic_bits=m,
        verified_scope='signed raw records and a locally registered public parity policy',setup=setups,workloads=stats)
    AREA.mkdir(exist_ok=True,parents=True)
    (AREA/(case+str(n)+'-pairs.json')).write_text(json.dumps(output,indent=2)+'\n')
    print(case,n,[(k,{a:v.get('signed_response',v.get('bytes')) for a,v in row['modes'].items()}) for k,row in stats.items()],flush=True)


if __name__=='__main__':
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action',choices=('run','child'));parser.add_argument('case')
    parser.add_argument('n',nargs='?',type=int);parser.add_argument('m',nargs='?',type=int);parser.add_argument('end',nargs='?',type=int)
    args=parser.parse_args()
    if args.action=='child':
        sys.stdout.buffer.write(child(args.case))
    else:
        run(args.case,args.n,args.m,args.end)
