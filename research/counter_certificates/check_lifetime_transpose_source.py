"""Price retrospectively routed native current heads on genuine signed logs and real old BI questions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import perf_counter
from lifetime_stable_control import Stable

from check_causal_cochange_origin import HOST,public
from check_extended_source_queries import questions,native,cold
from check_lifetime_transpose import AREA,stable
from check_named_prefix_patricia import inputs,calendar
from check_original_anchor_source import actual
from check_shared_window_service import wanted
import checkpoint_manifest as manifests
from detached_graph_read import Trust
import external_prefix_caps as caps
import lifetime_transpose as layout
import lifetime_transpose_source as source
import lifetime_validity_flat as flat
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import shared_manifest_source as carry


SCRIPT=Path(__file__).resolve()


def answer_hash(value):return sha256(caps.encode(value)).digest()


def isolated(kind,config,notes,registration,pin,header,queries,wire):
    with TemporaryDirectory() as td:
        d=Path(td)
        for name,value in [('trust',config),('qs',caps.encode(queries)),('packet',wire)]:(d/name).write_bytes(value)
        if kind=='warm':(d/'pin').write_bytes(pin);(d/'header').write_bytes(caps.encode(header))
        else:
            (d/'host').symlink_to(HOST.resolve());(d/'notes').symlink_to(notes.resolve())
        child=subprocess.run([sys.executable,SCRIPT,'child',kind],cwd=d,capture_output=True)
        require(child.returncode==0,child.stderr.decode(errors='replace'));return child.stdout


def counts(h,events):
    st,roots=stable(events)
    if isinstance(h,Stable):
        require(h.roots==tuple(st.refs[u] for u in roots),'different stable partition roots')
        return dict(epochs=len(events),keys=len(h.keys),versions=len(h.lives),native_joins=len(h.native.pairs),
                    stable_joins=len(st.pairs),height=max(h.native.height[u] for u in h.current),stable_height=max(st.height[u] for u in roots),
                    native_atoms=len(h.native.atoms),birth_registry_hashes=max(0,len(h.keys)-1))
    if isinstance(h,flat.Flat):
        D=len(h.keys);I=len(h.lives)
        depth=((max(1,D)-1).bit_length()+max(((len(v)-1).bit_length() for v in h.by.values()),default=0)
               if h.grouped else (max(1,I)-1).bit_length())
        return dict(epochs=len(events),keys=D,versions=I,native_joins=max(0,I-1),stable_joins=len(st.pairs),height=depth,
                    stable_height=max(st.height[u] for u in roots),native_atoms=I,group_wrapper_hashes=D if h.grouped else 0,
                    stable_atoms=len(st.atoms),birth_registry_hashes=0 if h.grouped else max(0,D-1))
    from linear_lifetime_archive import LinearHistory
    if isinstance(h,LinearHistory):
        return dict(epochs=len(h.roots),keys=len(h.keys),native_joins=h.joins,stable_joins=len(st.pairs),
                    sparse_blocks=sum(v.retained is None for v in h.blocks),width=h.width)
    return dict(epochs=len(h.roots),keys=len(h.keys),versions=len(h.lives),forward_built=len(h.forward.pairs),forward_used=h.used_forward,
                native_joins=len(h.native.pairs),stable_joins=len(st.pairs),height=max(h.native.height[u] for u in h.current),
                stable_height=max(st.height[u] for u in roots),native_atoms=len(h.native.atoms),stable_atoms=len(st.atoms),
                routing_edges=len(h.edge),birth_registry_hashes=max(0,len(h.keys)-1))


def run(case,n):
    if case=='go' and n==189:
        from margin_source import AREA as margin_area
        from original_extension_indexes import build_case
        folder=margin_area/'extension';s=build_case(case,n,folder=folder);signed=s.signature
        parent=folder/case/str(n)/'published'/str(len(s.views['ordinary'])-1)/'source.receipt'
    else:s,epochs,parent,signed=actual(case,n)
    graph,trust,_,_,notes=public(case);config=(graph/'trust').read_bytes()
    ms=carry.from_binary_job(trust,s.ordinary.job()[0]);shared=[parent.read_bytes(),signed,carry.encode(ms)]
    qs=questions(s,'ordinary',False)+questions(s,'ordinary',True)
    common=max({v for labels in s.labels for v in labels},key=lambda k:(sum(k in labels for labels in s.labels),k))
    for e,view in enumerate(s.views['ordinary'][1:],1):
        p=view.size-1
        qs.append([e,p,s.tree.at(p).root,common,max(0,p-4),p,True,view.mapping])
    goal=answer_hash(wanted(s,qs));direct=native(s,'ordinary',qs)
    require(answer_hash(cold(s,'ordinary',qs,direct))==goal,'different complete original BI')
    d={};last_header=None
    for method in ('sqrt','dyadic','stable','flat','grouped','linear','linear-density'):
        reg=[b'LTreg001',method,*shared];hist,views,directory,head,events=source.register(trust,HOST,notes,reg)
        require(tuple(views)==tuple(s.views['ordinary']),'different original issued cut ledger')
        r=source.make(hist,views,directory,qs,s);pin=source.header_hash(head)
        if method in ('linear','linear-density'):
            from linear_lifetime_disk import Disk,pack_seekable
            with TemporaryDirectory() as td:
                path=Path(td)/'archive'
                path.write_bytes(pack_seekable(hist))
                with path.open('rb') as file:
                    disk=Disk(file)
                    material=source.make(disk,views,directory,qs,s,root_at=disk.root)
                    require(caps.encode(material)==caps.encode(r),'seekable prover changed a historical source packet')
        require(answer_hash(source.read(trust,pin,head,qs,r))==goal,'different original answer')
        warm,codec=best_transport(r);boot,boot_codec=best_transport(reg);full,cc=best_transport([reg,r])
        require(isolated('warm',config,notes,reg,pin,head,qs,warm)==goal,'isolated registered-reader mismatch')
        require(isolated('cold',config,notes,reg,pin,head,qs,full)==goal,'isolated first-reader mismatch')
        if last_header is not None and last_header!=head:
            try:source.read(trust,source.header_hash(last_header),head,qs,r)
            except ValueError:pass
            else:raise AssertionError('accepted a different held native layout')
        last_header=head
        if r[-1]:
            bad=caps.decode(caps.encode(r));bad[-1][0]+=b'x'
            try:source.read(trust,pin,head,qs,bad)
            except ValueError:pass
            else:raise AssertionError('accepted changed raw payload')
        bad_qs=caps.decode(caps.encode(qs));bad_qs[-1][-1]=bytes(32)
        try:source.read(trust,pin,head,bad_qs,r)
        except ValueError:pass
        else:raise AssertionError('accepted different independent original BI root')
        d[method]=dict(**counts(hist,events),source_registration=len(boot),source_codec=boot_codec,warm_bytes=len(warm),warm_codec=codec,
            cold_bytes=len(full),cold_codec=cc,held_header_bytes=len(caps.encode(head)),registered_pin=pin.hex(),final_root=hist.roots[-1].digest.hex())
    result=dict(case=case,raw_size=n,authority='verified original CARRY and normalized source, deterministic local derivation of new roots',
        independent_BI_cold=len(best_transport(direct)[0]),source_receipt_sha256=sha256(shared[0]).hexdigest(),original_queries=len(qs),
        returned=sum(map(len,wanted(s,qs))),answer_sha256=goal.hex(),layouts=d)
    AREA.mkdir(exist_ok=True,parents=True);(AREA/(case+str(n)+'-source.json')).write_text(json.dumps(result,indent=2)+'\n')
    print(case,n,[(k,v['native_joins'],v['stable_joins'],v['cold_bytes']) for k,v in d.items()],flush=True)


def large(case,n,width):
    raw,labels,leaves,origin,trust,mapper_seconds=inputs(case,n);frames=[];start=0
    for end in calendar(case,n,width):
        m,_=manifests.from_leaves(trust.policy,start,leaves[start:end],labels[start:end]);frames.append(m);start=end
    modes={};fingerprint=sha256()
    for method in ('dyadic','sqrt','stable','flat','grouped'):
        tic=perf_counter();h,events=source.compile_frames(frames,method);seconds=perf_counter()-tic
        stat=counts(h,events);expected={};read_count=siblings=0
        for t,f in enumerate(events):
            expected.update(f)
            for k in dict.fromkeys([*list(f)[:8],h.keys[t%len(h.keys)]]):
                proof=h.open(t,k)
                if k in expected:
                    if method=='grouped':
                        checked=flat.verify_group(h.roots[t],t,k,proof[1],proof[2])
                        siblings+=len(proof[2][0][-1])+len(proof[2][1][-1])
                    elif method=='flat':
                        checked=flat.verify(h.roots[t],t,k,proof[1],proof[2]);siblings+=len(proof[2][-1])
                    else:checked=layout.verify(h.roots[t],k,proof);siblings+=len(proof[2])
                    require(checked==expected[k],'different projected original head')
                else:
                    birth=(flat.group_birth(h.roots[t],k,h.birth_open(k)) if method=='grouped' else
                           layout.check_birth(len(h.keys),h.births.root(),k,h.birth_open(k)))
                    require(birth is None or birth>t,'wrong date absence')
                read_count+=1
            if method=='sqrt':fingerprint.update(caps.encode([[k,v] for k,v in sorted(f.items())]))
        modes[method]=dict(**stat,build_seconds_single_run=seconds,point_checks=read_count,siblings=siblings)
    data=dict(case=case,raw_size=n,width=width,operator_size=origin.signed_size,source_root=origin.tree.at(n).root.hex(),source='original signature + full genuine mapper replay',
        mapper_seconds_single_run=mapper_seconds,events_sha256=fingerprint.hexdigest(),layouts=modes)
    AREA.mkdir(exist_ok=True,parents=True);(AREA/(case+str(n)+'-replay.json')).write_text(json.dumps(data,indent=2)+'\n')
    print(case,n,[(k,v['native_joins'],v['stable_joins'],v['height']) for k,v in modes.items()],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('action');p.add_argument('case');p.add_argument('n',nargs='?',type=int)
    p.add_argument('--width',type=int,default=0);a=p.parse_args()
    if a.action=='child':
        load=lambda x:Path(x).read_bytes()
        cfg=Trust(*caps.decode(load('trust')));qs=caps.decode(load('qs'));packet=transport(load('packet'))
        if a.case=='warm':head=caps.decode(load('header'));pin=load('pin')
        else:
            reg,packet=packet;_,_,_,head,_=source.register(cfg,Path('host').resolve(),Path('notes').resolve(),reg);pin=source.header_hash(head)
        sys.stdout.buffer.write(answer_hash(source.read(cfg,pin,head,qs,packet)))
    elif a.action=='replay':large(a.case,a.n,a.width)
    else:run(a.case,a.n)
