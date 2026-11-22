"""Check joint source cutoffs against original runs, single-cut projections and signed one-pass WASM replay."""

import argparse
from dataclasses import replace
from hashlib import sha256
from io import BytesIO
import json
import os
from pathlib import Path
import re
from struct import pack
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory
from time import perf_counter
from types import SimpleNamespace

from check_ct_certified_service import policy
from check_derived_source_cut import pack as compressed,unpack
from check_extension_crossover import brotli_bytes
from check_source_extension import pinned
import checkpoint_manifest as manifests
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
import derived_source_cut as single
from detached_graph_read import signed_link
import external_prefix_caps as caps
import fork_checkpoint as carry
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_window_genesis as genesis
import shared_window_genesis_head as head
import source_cut_batch as batch
import source_cut_batch_full as full
import source_cut_native as previous


CASES={'go':(144,(1,16,17,18,19,20,77,127,128,135,143,144)),'sabre':(464,(384,416,432,448))}


def refuse(fun):
    try:fun()
    except (ValueError,IndexError):return
    raise AssertionError('accepted a changed proof')


def rows_from_bytes(data):
    require(type(data) is bytes and len(data)%76==0,'invalid cutoff openings')
    return [batch.Cut(int.from_bytes(data[i:i+8],'big'),int.from_bytes(data[i+8:i+12],'big'),data[i+12:i+44],data[i+44:i+76])
            for i in range(0,len(data),76)]


def verify_packet(case,requested,wire,image,root,*,verifier=verified_journal,decode_receipt=bytes):
    value=unpack(wire)
    require(type(value) is list and len(value)==6 and value[0]==b'BUcold01' and type(value[1]) is bytes,'incorrect projected source response')
    _,cert,signature,ids,data,proof=value
    trust,_,host,notes=pinned(case,root)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'certificate';path.write_bytes(decode_receipt(cert))
        journal=verifier(host,image,path)
    result=batch.read(trust.raw_image,trust.policy,requested,journal,ids,rows_from_bytes(data),proof)
    end=int.from_bytes(journal[80:88],'big');epochs=int.from_bytes(journal[88:92],'big')
    require(0<epochs<=end and epochs<1<<trust.bits,'outside the approved original source calendar')
    signed_size,signed=_signed(trust,end,journal[124:156],signature,notes)
    return result,(signed_size,signed)


def _signed(trust,end,raw,value,notes):
    if type(value) is list and len(value)==2:
        return head.read_digest(trust.origin,end,raw,value,notes)
    return signed_link(trust.origin,value,SimpleNamespace(size=end,raw=raw),notes)


def read_direct(case,cuts,wire,root,*,verifier=verified_journal,decode_receipt=bytes):
    value=unpack(wire)
    require(type(value) is list and len(value)==4 and type(value[1]) is bytes,'unrecognized direct source projection')
    tag,cert,signature,proof=value
    trust,_,host,notes=pinned(case,root)
    with TemporaryDirectory() as tmp:
        path=Path(tmp)/'parent';path.write_bytes(decode_receipt(cert))
        parent=verifier(host,trust.raw_image.hex(),path)
    require(parent[:40]==b'CPCARRY1'+trust.policy and 0<int.from_bytes(parent[48:52],'big')<1<<trust.bits,'incorrect original source')
    end=int.from_bytes(parent[40:48],'big')
    if tag==b'BUold001':
        require(len(cuts)==len(proof),'different old cutoff basket')
        return tuple(single.verify(trust,parent,signature,t,v,notes)[0][:2] for t,v in zip(cuts,proof,strict=True))
    require(tag in (b'BUread01',b'BUread02'),'different direct source proof')
    batch._cuts(cuts,end)
    framed=(b'BUinput1' if tag==b'BUread01' else b'BUdense1')+trust.raw_image+parent
    framed+=pack('>I',len(cuts))+b''.join(pack('>Q',t) for t in cuts)+proof
    if tag==b'BUread02':framed=full.normalize(trust.raw_image,parent,framed)
    out,rows=batch.verify(trust.raw_image,parent,framed)
    _signed(trust,end,out[124:156],signature,notes)
    return tuple((v.journal(trust.policy),v.raw) for v in rows)


def signed_replay(s,cuts,stop):
    fixed=head.prove(s.trust.origin,s.signature,s.tree,stop,s.notes)
    standard,_=genesis.pack(fixed,s.raw[:stop],None)
    br=min((b'GRB'+bytes([i])+brotli_bytes(caps.encode([fixed,genesis.record_tape(s.raw[:stop],i),None]),compress=True)
            for i in range(3)),key=len)
    wire=min((standard,br),key=len);begin=perf_counter()
    decoded=(genesis.TAG+wire[3:4]+brotli_bytes(wire[4:],compress=False)) if wire[:3]==b'GRB' else wire
    signed,rows,wasm=genesis.unpack(decoded,stop);assert wasm is None
    tree=Directory(TreeHash,True)
    for raw in rows:tree.append_leaf(TreeHash.leaf(raw))
    signed_size,_,_=head.read(s.trust.origin,tree.at(stop),signed,s.notes)
    # Each completed original raw entry reaches the installed stateful WASM exactly once.
    calendar=[v.size for v in s.views['ordinary'][1:] if v.size<stop]+[stop]
    old=carry.EMPTY_CHAIN;base=0;out=[]
    with policy(s.reader,s.wasm,s.trust.policy) as mapper:
        for epoch,end in enumerate(calendar,1):
            labels=mapper(rows[base:end])
            for t in cuts:
                if base<t<end:
                    m,_=manifests.make(s.trust.policy,base,rows[base:t],labels[:t-base])
                    out.append(batch.Cut(t,epoch,carry.append(old,m.statement()),tree.at(t).root))
            full,_=manifests.make(s.trust.policy,base,rows[base:end],labels);old=carry.append(old,full.statement())
            if end in cuts:out.append(batch.Cut(end,epoch,old,tree.at(end).root))
            base=end
    return out,carry.source_journal(s.trust.policy,stop,len(calendar),old),dict(records=stop,signed_size=signed_size,
        wire_bytes=len(wire),zstd_bytes=len(standard),brotli_bytes=len(br),checked_seconds=perf_counter()-begin)


def compressions(messages):
    """Number of distinct SHA-256 compression-chain edges including actual FIPS padding in the free-function model."""
    states={};plain=0
    for message in messages:
        m=message+b'\x80'+bytes((-len(message)-9)%64)+pack('>Q',8*len(message));state=0
        for p in range(0,len(m),64):
            state=states.setdefault((state,m[p:p+64]),1+len(states));plain+=1
    return dict(total_blocks=plain,distinct_prefix_blocks=len(states))


def hard_family(n):
    leaves=[TreeHash.leaf(pack('>I',i)) for i in range(n)]
    names=[(f'key.{i:08d}'.encode(),) for i in range(n)]
    messages=[]
    for t in range(1,n+1):
        m,_=manifests.from_leaves(bytes(32),0,leaves[:t],names[:t])
        msg=b'CPGRPS01'+pack('>I',t)+m.entries()
        assert sha256(msg).digest()==m.statement()[-32:];messages.append(msg)
    work=compressions(messages)
    assert work['distinct_prefix_blocks']==work['total_blocks']==sum((12+73*i+9+63)//64 for i in range(1,n+1))
    return dict(cuts=n,singleton_entry_bytes=73,**work)


def run_command(host,args,env,log):
    with log.open('w') as output:subprocess.run([host,*args],check=True,env=env,stdout=output,stderr=output)
    s=log.read_text()
    found=re.search(r'user_cycles=(\d+) segments=(\d+)',s)
    return dict(user_cycles=int(found[1]),segments=int(found[2])) if found else {}


def build_guest(base,root,revision,*,name='source_cut_batch'):
    approved={'source_cut_batch':'904dcf3f3198670293c2f87b8ba8198a5e6a22a64b0d32209b1c9d01d980783f',
              'source_cut_issuers':'de7ff7a071232da95fb3ddb21e3ebc52a2890baf94132ffcab1c081d913dbbb7'}
    require(name in approved,'unknown historical source guest')
    revision=subprocess.check_output(['git','rev-parse',revision+'^{commit}'],text=True).strip()
    rel=Path('research/counter_certificates/ct_semantic_vm')
    archive=subprocess.check_output(['git','archive',revision,rel])
    work=base/('rebuild-'+revision[:12]);work.mkdir(exist_ok=True,parents=True)
    with tarfile.open(fileobj=BytesIO(archive)) as tar:tar.extractall(work,filter='data')
    sys.path.insert(0,str((work/rel).resolve()))
    from build_recursion import compile_layer
    tools=(root/'ct-semantic-vm-2026-11-18').resolve()
    os.environ['CARGO_NET_OFFLINE']='true'
    image=compile_layer('step',None,None,(tools/'rust/bin/rustc',tools/'target/release/ct-semantic-host'),
                        (base/'rv-target').resolve(),work.resolve(),'00'*32,binary=name)
    binary=(work/(name+'.bin')).read_bytes()
    require(image==approved[name],'different historical research guest')
    (base/(name+'.bin')).write_bytes(binary);(base/(name+'.id')).write_text(image+'\n')
    return dict(revision=revision,image=image,packaged_binary_sha256=sha256(binary).hexdigest())


def run(case,base,root,stock,prove):
    end,cuts=CASES[case];dest=base/case;dest.mkdir(exist_ok=True,parents=True)
    s=build_case(case,end,root=root);real=[v.size for v in s.views['ordinary'][1:]]
    parent=root/'large-original-source-2026-11-22'/case/str(end)/'published'/str(len(real))/'source.receipt'
    parent_bytes=parent.read_bytes();j=verified_journal(s.host,s.trust.raw_image.hex(),parent)
    tape=batch.evidence(s,j,cuts);claim,rows=batch.verify(s.trust.raw_image,j,tape)
    dense=full.evidence(s,j,cuts);assert full.normalize(s.trust.raw_image,j,dense)==tape
    for label,data in [('input',tape),('expected',claim),('rows',b''.join(v.encode() for v in rows)),('parent',parent_bytes),('dense',dense)]:
        (dest/label).write_bytes(data)
    env=dict(os.environ,RISC0_SERVER_PATH=str((root/'ct-semantic-vm-2026-11-18/sdk/r0vm').resolve()),RAYON_NUM_THREADS='10')
    env.pop('RISC0_DEV_MODE',None)
    original=root/'source-transition-reuse-2026-11-22'
    stock_old=original/'source_cut_projection.bin';stock_new=base/'source_cut_batch.bin'
    individual=[];sparse=[];measured=[];messages=[];signed_size=None
    for t,expected in zip(cuts,rows,strict=True):
        witness=single.evidence(s,t);(actual,raw,m),(signed_size,_)=single.verify(s.trust,j,s.signature,t,witness,s.notes)
        assert (actual,raw)==(expected.journal(s.trust.policy),expected.raw)
        messages.append(b'CPGRPS01'+pack('>I',len(m.rows))+m.entries())
        assert sha256(messages[-1]).digest()==m.statement()[-32:]
        wire=compressed([b'CPterm01',parent_bytes,s.signature,witness])
        path=dest/f'single-{t}';path.mkdir(exist_ok=True)
        f=path/'old.wire';f.write_bytes(wire)
        previous.prepare(case,t,f,path,root)
        sample=run_command(s.host,['execute',stock_old,path/'input',path/'journal',path/'parent.receipt'],env,path/'execute.log')
        assert (path/'expected').read_bytes()==(path/'journal').read_bytes()
        physical=root/'large-original-source-2026-11-22'/case/str(t)/'measured-from-256.json'
        if physical.exists():
            a=json.loads(physical.read_text());assert bytes.fromhex(a['journal'])==actual
            measured.append(dict(cut=t,user_cycles=a['cycles'],segments=a['segments']))
        individual.append(dict(cut=t,original_issuance=t in real,cold_bytes=len(wire),private_bytes=(path/'input').stat().st_size,**sample))
        sparse.append(witness)
    result=run_command(s.host,['execute',stock_new,dest/'input',dest/'journal',parent],env,dest/'execute.log')
    assert (dest/'journal').read_bytes()==claim
    # Reusing the parent and transport compressor across single-cut packets is a strong existing direct control.
    signature=head.prove(s.trust.origin,s.signature,s.tree,end,s.notes,digest_only=True)
    signatures=(signature,s.signature)
    shared=min((compressed([b'BUold001',parent_bytes,v,sparse]) for v in signatures),key=len)
    off=128+8*len(cuts)
    joint=min((compressed([b'BUread01',parent_bytes,v,tape[off:]]) for v in signatures),key=len)
    materialized=min((compressed([b'BUread02',parent_bytes,v,dense[off:]]) for v in signatures),key=len)
    for name,packet in [('direct-shared-single',shared),('direct-joint',joint),('direct-dense',materialized)]:
        (dest/name).write_bytes(packet)
        assert read_direct(case,cuts,packet,root)==tuple((v.journal(s.trust.policy),v.raw) for v in rows)
    direct={}
    for stop in sorted({end,max(cuts)}):
        received,old,info=signed_replay(s,cuts,stop);assert received==rows
        if stop==end:assert old==j
        direct[stop]=info
    refuse(lambda:batch.verify(s.trust.raw_image,j,tape[:-1]));refuse(lambda:batch.verify(s.trust.raw_image,j,tape+b'x'))
    refuse(lambda:batch.verify(s.trust.raw_image,j,tape[:-1]+bytes([tape[-1]^1])))
    refuse(lambda:batch.verify(s.trust.raw_image,j[:52]+bytes(32),tape))
    all_ids=list(range(len(rows)));sub=sorted({0,len(rows)//2,len(rows)-1})
    top=claim[160:]
    for ids in [all_ids,sub,[len(rows)-1]]:
        selected=[rows[i] for i in ids];sizes=[v.size for v in selected];proof=batch.expose(rows,ids)
        assert batch.read(s.trust.raw_image,s.trust.policy,sizes,claim,ids,selected,proof)==tuple((v.journal(s.trust.policy),v.raw) for v in selected)
        refuse(lambda:batch.read(s.trust.raw_image,s.trust.policy,sizes,claim,ids,[replace(selected[0],chain=bytes(32)),*selected[1:]],proof))
        refuse(lambda:batch.read(s.trust.raw_image,s.trust.policy,sizes,claim[:-32]+bytes(32),ids,selected,proof))
    sealed={}
    if stock:
        image=(base/'source_cut_batch.id').read_text().strip()
        if prove and not (dest/'child.receipt').is_file():
            begin=perf_counter();pending=dest/'child.next'
            run_command(s.host,['prove',stock_new,dest/'input',pending,'succinct',parent],env,dest/'prove.log')
            elapsed=perf_counter()-begin
            require(verified_journal(s.host,image,pending)==claim,'reproved catalogue does not match the original source')
            pending.replace(dest/'child.receipt');(dest/'prove-seconds').write_text(str(elapsed)+'\n')
        receipt=(dest/'child.receipt').read_bytes()
        assert verified_journal(s.host,image,dest/'child.receipt')==claim
        for name,ids in [('all',all_ids),('three',sub),('last',[len(rows)-1])]:
            selected=[rows[i] for i in ids];sizes=[v.size for v in selected];opening=batch.expose(rows,ids)
            packet=min((compressed([b'BUcold01',receipt,v,ids,b''.join(row.encode() for row in selected),opening])
                        for v in signatures),key=len)
            (dest/('certified-'+name)).write_bytes(packet)
            begin=perf_counter();answer,signed=verify_packet(case,sizes,packet,image,root);latency=perf_counter()-begin
            assert answer==tuple((v.journal(s.trust.policy),v.raw) for v in selected) and signed[0]==signed_size
            if name=='last':
                fields=unpack(packet);fields[4]=fields[4][:-1]+bytes([fields[4][-1]^1])
                refuse(lambda:verify_packet(case,sizes,compressed(fields),image,root))
                refuse(lambda:verify_packet(case,sizes,packet,'00'*32,root))
            sealed[name]=dict(wire_bytes=len(packet),disclosed_rows=len(ids),merkle_witness_bytes=len(opening),detached_seconds=latency,
                              wire_sha256=sha256(packet).hexdigest())
        sealed.update(stock_receipt_bytes=len(receipt),sha256=sha256(receipt).hexdigest(),image=image,prove_seconds=(dest/'prove-seconds').read_text().strip())
    return dict(case=case,end=end,cuts=cuts,old_original_issued_cuts=real,approved_parent_image=s.trust.raw_image.hex(),
                signed_size=signed_size,private_sparse_bytes=len(tape),private_dense_bytes=len(dense),
                same_parent_shared_old_bytes=len(shared),same_parent_joint_sparse_bytes=len(joint),same_parent_dense_bytes=len(materialized),
                actual_flat_group_hash_compression=compressions(messages),checked_projection=result,
                selected_catalogue_root=top.hex(),individual_projected=individual,original_physical_from_256=measured,
                retained_source_costs_exclude_initial_parent=True,signed_single_pass_raw_from_genesis=direct,certified=sealed)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=tuple(CASES),nargs='?')
    p.add_argument('--stock',action='store_true');p.add_argument('--prove',action='store_true')
    p.add_argument('--build',metavar='GIT_REVISION');p.add_argument('--family',type=int)
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--base',type=Path,default=Path('tmp/batch-source-cut-2026-11-22'))
    p.add_argument('--read',type=Path);p.add_argument('--cut',type=int,action='append')
    a=p.parse_args()
    if a.build:out=build_guest(a.base,a.root,a.build)
    elif a.family:out=hard_family(a.family)
    elif a.read:
        items,signed=verify_packet(a.case,a.cut,a.read.read_bytes(),(a.base/'source_cut_batch.id').read_text().strip(),a.root)
        out=dict(rows=[(j.hex(),r.hex()) for j,r in items],signed_size=signed[0],signed=signed[1].hex())
    else:out=run(a.case,a.base,a.root,a.stock or a.prove,a.prove)
    print(json.dumps(out,sort_keys=True))
