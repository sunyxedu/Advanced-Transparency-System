"""Resume from one previously authenticated local commitment and check the original nonzero-start BI and BG2 executions."""

from base64 import b64encode
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from struct import pack,unpack_from
import subprocess
from tempfile import TemporaryDirectory

import binary_historical_control as binary
from causal_graph_receipt import profile_wire
from checkpoint_manifest import from_leaves
from ct_cold_disclosure import TreeHash
from ct_semantic_index import verified_journal
from detached_graph_read import signed_link
import external_prefix_caps as caps
import flat_sorted_source as flat
import fork_checkpoint
import language_handoff_service as lang
from monotone_graph import Reader,field
from multihead_repair_receiver import best_transport,transport
from packed_digit_runs import require
import registered_rows as grouped
from rfc_source_batch import aligned_widths,push_aligned,fold
from rfc_catalog_query import verify_consistency


DIR=Path('tmp/held-dual-source-2026-11-23')
SDK=Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
INDEX=Path('tmp/horizon-projection-2026-11-21')
CHECK=Path('tmp/large-original-source-2026-11-22/target/release/check_language_native_issuer')


def bare(case,n):
    if n==128:
        from check_shared_window_service import open128
        return open128(case)
    from original_extension_indexes import build_case
    from margin_source import AREA
    return build_case(case,n,folder=AREA/'extension') if (case,n)==('go',189) else build_case(case,n)


def images():
    return {'ordinary':(INDEX/'final-binary_issuances.id').read_text().strip(),
            'grouped':(INDEX/'final-registered_rows.id').read_text().strip()}


def compact(tree,count):
    cut=tree.at(count);a=0;out=[]
    for j in reversed(range(count.bit_length())):
        if count>>j&1:
            out.append(cut.subroot(a,1<<j));a+=1<<j
    return out


SEED_LAYOUT={
    'go':(0x64e000,177,'478ff710465a0ab6f820fba7afcf1d092d83b3b5c86bfaad4b6f685343fee8d8'),
    'sabre':(0x5ac000,176,'b566b454ce981950f8ec5ffff89310dcbf25424452ed6c7f1c67ee596bba57ce'),
}


def baseline(case,program,length):
    # This is a compression dictionary, not a new root of trust. Only the held end-state digest authorizes a restore.
    addr,pages,expected=SEED_LAYOUT[case]
    require(type(length) is int and length%65536==0 and pages*65536<=length<=64<<20,'out-of-profile original language extent')
    raw=Path(program).read_bytes();require(raw[:4]==b'R0BF','unrecognized installed program')
    start=12+unpack_from('<I',raw,8)[0];size=unpack_from('<I',raw,start)[0];elf=raw[start+4:start+4+size]
    require(elf[:6]==bytes.fromhex('7f454c460101') and len(elf)==size,'incorrect installed original ELF')
    table=unpack_from('<I',elf,28)[0];step,num=unpack_from('<HH',elf,42)
    require(step==32 and table+step*num<=size,'unsupported public load table');memory=bytearray(pages*65536)
    for i in range(num):
        typ,offset,a,_,read,allocated,_,_=unpack_from('<IIIIIIII',elf,table+i*step)
        if typ!=1:continue
        require(read<=allocated and offset+read<=size,'invalid public program segment')
        lo,hi=max(a,addr),min(a+read,addr+len(memory))
        if lo<hi:memory[lo-addr:hi-addr]=elf[offset+lo-a:offset+hi-a]
    require(sha256(memory).hexdigest()==expected,'program does not contain approved original starting memory')
    memory.extend(bytes(length-len(memory)));return memory


def memory_openings(case,program,memory):
    before=baseline(case,program,len(memory));delta=(int.from_bytes(before,'little')^int.from_bytes(memory,'little')).to_bytes(len(before),'little')
    forms=[('literal',memory)]
    for w in (64,256,1024,4096):
        chunks=[(i//w,delta[i:i+w]) for i in range(0,len(delta),w) if any(delta[i:i+w])]
        forms.append((str(w),[b'RLpages1',w,chunks]))
    return forms


def restore_memory(case,program,opening,n):
    if type(opening) is bytes:
        require(len(opening)==n,'different literal original memory');return opening
    require(type(opening) is list and len(opening)==3 and opening[0]==b'RLpages1' and opening[1] in (64,256,1024,4096),
            'incorrect public-program state difference')
    _,w,parts=opening;out=baseline(case,program,n);previous=-1
    for j,v in parts:
        require(type(j) is int and previous<j<n//w and type(v) is bytes and len(v)==w and any(v),'invalid changed original language block')
        pos=j*w;out[pos:pos+w]=(int.from_bytes(out[pos:pos+w],'little')^int.from_bytes(v,'little')).to_bytes(w,'little');previous=j
    return bytes(out)


def hold(state,memory):
    return sha256(b'RLhold01'+sha256(caps.encode(state)).digest()+sha256(memory).digest()).digest()


def source_delta(old,new,start,end):
    a=old.views['ordinary'][-1];require(new.views['ordinary'][start]==a,'old BI state is not in genuine new history')
    native=new.ordinary;before=native.states[start];after=native.states[end]
    p=new.trust.rules()
    data=b'BIinput1'+bytes([2])+profile_wire(p,new.trust.origin.encode(),new.trust.raw_image)+pack('>Q',start)+before.state.encode()+before.vm
    data+=b''.join(compact(native.directory,start))+pack('>I',end-start)+b''.join(field(t) for t in native.tapes[start:end])
    expected=b'BIclaim1'+bytes((2,p.bits))+p.scope+new.trust.raw_image+before.wire()+after.wire()
    gb,eg=new.grouped.job(new.trust,start,end)
    return data,expected,gb,eg


def admit(case,wire,where):
    return admit_fields(case,transport(wire),where)


def admit_fields(case,fields,where):
    tag,flat_proof,j,signed,split_receipt,memory_delta,sparse,front=fields
    require(tag==b'RLanchor' and type(sparse) is bool and len(j)==2,'invalid earlier original acquisition')
    trust,program,wasm,notes=lang.locations(case);im=images();where.mkdir(parents=True,exist_ok=True)
    file=where/'old-native';file.write_bytes(flat_proof)
    fid=(Path('tmp/flat-sorted-source-2026-11-22')/'approved/flat_sorted_source.id').read_text().strip()
    jf=verified_journal(SDK,fid,file);original={}
    for kind,public in zip(('ordinary','grouped'),j,strict=True):
        original[kind]=flat.bind(kind,trust,im[kind],public,jf,signed,notes).native
    x,y=original['ordinary'][1],original['grouped'][1];n=x.state.size
    (where/'single-prefix.bin').write_bytes(split_receipt);(where/('memory.sparse' if sparse else 'memory.delta')).write_bytes(memory_delta)
    subprocess.run([lang.NATIVE,'sparse' if sparse else 'single',trust.raw_image.hex(),program,where,where],capture_output=True,check=True)
    report=json.loads((where/'state.json').read_bytes());memory=(where/'linear.memory').read_bytes();journal=(where/'original.journal').read_bytes()
    require(n==y.cut.size and x.state.raw==y.cut.raw and x.vm==y.cut.continuation and x.index==y.index and
            journal==fork_checkpoint.source_journal(trust.policy,n,x.index,x.vm) and report['linear_sha256']==sha256(memory).hexdigest() and
            len(front)==n.bit_count() and fold(front)==x.state.raw,'separately licensed earlier machine, original state or raw tree disagrees')
    state=[b'RLstart1',case,trust.raw_image,journal,report,x.wire(),y.wire(),front,list(original['ordinary'][2:])]
    return hold(state,memory),state,memory


def enroll(case,n,where):
    s=bare(case,n);initial=lang.ROOT/(case+str(n)+'-seed');sparse=initial.exists()
    if not sparse:initial=lang.OLD/('hybrid-sabre256' if (case,n)==('sabre',128) else 'hybrid-'+case+str(n))
    file=initial/('memory.sparse' if sparse else 'memory.delta');native_receipt=initial/'single-prefix.bin'
    require(file.is_file() and native_receipt.is_file(),'missing real original resumable boundary')
    flat_home=Path('tmp/flat-sorted-source-2026-11-22');flat_proof=flat_home/(case if n==128 else case+str(n))/'receipt';im=images()
    journals=[verified_journal(s.host,im[k],s.receipts[k]) for k in ('ordinary','grouped')]
    initial_wire,codec=best_transport([b'RLanchor',flat_proof.read_bytes(),journals,s.signature,native_receipt.read_bytes(),file.read_bytes(),
        sparse,compact(s.tree,n)])
    where.mkdir(parents=True,exist_ok=True);(where/'enrollment').write_bytes(initial_wire)
    root,state,memory=admit(case,initial_wire,where);(where/'held').write_bytes(root);(where/'start.cbor').write_bytes(caps.encode(state))
    (where/'enroll.cost').write_text(json.dumps(dict(prior_acquisition=len(initial_wire),codec=codec,resident_language_bytes=len(memory),
        native_state_opening=file.stat().st_size,held_bytes=len(root),raw_size=n,old_native_indices=len(s.views['ordinary'])-1,
        split_root=state[4]['native_split_merkle']))+'\n')
    return root,state,memory


def _native(trust,im,kind,scratch,private,source):
    name='binary_issuances' if kind=='ordinary' else 'registered_rows';folder=scratch/kind;folder.mkdir()
    (folder/'input').write_bytes(private);(folder/'source').write_bytes(source)
    result=subprocess.run([CHECK,im[kind],INDEX/('final-'+name+'.bin'),folder/'input',trust.raw_image.hex(),folder/'source',folder/'output'],
                          capture_output=True,check=True)
    journal=(folder/'output').read_bytes();r=Reader(journal)
    require(r.take(8)==(b'BIclaim1' if kind=='ordinary' else b'BGclaim2') and r.number(1)==2 and r.number(1)==trust.bits
            and r.take(32)==trust.rules().scope and r.take(32)==trust.raw_image,'wrong native issuer identity')
    state=binary.Endpoint if kind=='ordinary' else grouped.State
    before,after=state.parse(r),state.parse(r);r.done();return before,after,json.loads(result.stdout)


def replay(case,held,packet,*,resident=None,check_end=None,observe=None):
    return replay_fields(case,held,transport(packet),resident=resident,check_end=check_end,observe=observe)


def replay_fields(case,held,fields,*,resident=None,check_end=None,observe=None):
    tag,state,opening,signature,external_link,dates,rows,bi_tape,bg_tape=fields
    require(tag==b'RLsuffix' and type(rows) is list and rows and all(type(r) is bytes for r in rows),'invalid raw suffix frame')
    trust,program,wasm,notes=lang.locations(case);im=images()
    if resident is not None:
        require(state is None and opening is None,'redundant state material in resident request');state,memory=resident
    else:
        require(type(state) is list and len(state)==9 and type(state[4]) is dict,'missing held-state preimage')
        memory=restore_memory(case,program,opening,state[4]['linear_bytes'])
    require(type(memory) is bytes and hold(state,memory)==held,'unlicensed continuation opening')
    who,identity,image,previous,report,old_bi,old_bg,front,earlier_public=state
    require(who==b'RLstart1' and identity==case and image==trust.raw_image and previous[:40]==b'CPCARRY1'+trust.policy
            and report['linear_sha256']==sha256(memory).hexdigest(),'different authenticated original state')
    rb=Reader(old_bi);xb=binary.Endpoint.parse(rb);rb.done();rg=Reader(old_bg);xg=grouped.State.parse(rg);rg.done()
    c,e=xb.state.size,xb.index;require(xg.index==e and (xg.cut.size,xg.cut.raw,xg.cut.continuation)==
        (c,xb.state.raw,xb.vm) and previous==fork_checkpoint.source_journal(trust.policy,c,e,xb.vm),'earlier authentic native state mismatch')
    require(type(dates) is list and dates and all(a<b for a,b in zip([c,*dates],dates)) and dates[-1]==c+len(rows),
            'wrong genuine suffix calendar')
    peaks=list(zip(aligned_widths(0,c),front,strict=True));require(fold(front)==xb.state.raw,'invalid earlier native raw frontier')
    with TemporaryDirectory() as folder:
        scratch=Path(folder);(scratch/'state.json').write_text(json.dumps(report));(scratch/'linear.memory').write_bytes(memory)
        labels,execution=lang.candidate_labels(case,rows,wasm,previous,scratch)
        require(len(labels)==len(rows),'source mapper omitted original input')
        if observe is not None:observe.update(rows=tuple(rows),labels=tuple(labels),start=c,front=tuple(front))
        pos=c;chain=xb.vm;newraw=xb.state.raw
        for size in dates:
            local=rows[pos-c:size-c];claims=labels[pos-c:size-c];m,_=from_leaves(trust.policy,pos,[TreeHash.leaf(v) for v in local],claims)
            chain=fork_checkpoint.append(chain,m.statement())
            for w,h in zip(aligned_widths(pos,size),m.roots,strict=True):push_aligned(peaks,w,h)
            newraw=fold([h for w,h in peaks]);pos=size
        source=fork_checkpoint.source_journal(trust.policy,pos,e+len(dates),chain)
        before,after,bwork=_native(trust,im,'ordinary',scratch,bi_tape,source);gstart,gend,gwork=_native(trust,im,'grouped',scratch,bg_tape,source)
        require(before==xb and gstart==xg and (after.index,after.state.size,after.state.raw,after.vm)==(e+len(dates),pos,newraw,chain)
                and (gend.index,gend.cut.size,gend.cut.raw,gend.cut.continuation)==(after.index,pos,newraw,chain),
                'current native transitions do not start at the held original root or consume the exact suffix')
        latest,public=signed_link(trust.origin,signature,after.state,notes)
        last,prior=earlier_public;verify_consistency(last,latest,prior,public,tuple(external_link))
        if check_end is not None:
            require((after.state.mapping,gend.root)==tuple(check_end),'different independently pinned later BI or BG2')
    return after,gend,dict(bi=bwork,bg=gwork,rows=len(rows),returned_labels=sum(len(v) for v in labels),language=execution)
