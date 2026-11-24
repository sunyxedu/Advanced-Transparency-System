"""Roll a previously authenticated key root through three genuine new releases using the original raw suffix once."""

from base64 import b64decode,b64encode
from bisect import bisect_left
import json
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory
import zlib

import zstandard

from check_ct_certified_service import policy
from check_reusable_native_panel import AREA,SOURCE,CUTS,COMPLETE,FIXED
from check_shared_window_genesis import config
from check_vindex_portable_packet import original_before,out_head
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from legacy_posting_capacity import recover
from packed_digit_runs import require
from rank_page_cover import Directory
from reusable_posting_controls import heights,typed_control,known_frontier,insert
from posting_append_controls import known_count_proof
from rfc_catalog_query import verify_consistency
from shared_window_genesis_head import public_roots
from universal_posting_append import Continuation,open_old
from vindex_history import fold
from vindex_signed_extension import signed_corpus


def peaks(cut):
    if cut.n.bit_count()==1:return []
    hs=heights(cut.n);a=0;result=[]
    for h in hs:result.append(cut.subroot(a,1<<h));a+=1<<h
    return result


def restore(n,root,proof):
    hs=heights(n);require(n>0 and (not proof if len(hs)==1 else len(proof)==len(hs)),'incorrect old frontier size')
    ds=proof if proof else [root];require(fold(ds)==root,'unauthenticated compact history');return list(zip(hs,ds,strict=True))


def add(stack,node):
    h=0
    while stack and stack[-1][0]==h:node=TreeHash.join(stack.pop()[1],node);h+=1
    stack.append((h,node))


def compress_small(raw):
    p=run(['node','-e',"const z=require('node:zlib'),f=require('node:fs');f.writeFileSync(1,z.brotliCompressSync(f.readFileSync(0),{params:{[z.constants.BROTLI_PARAM_QUALITY]:11}}))"],input=raw,capture_output=True,check=True).stdout
    return min((b'N'+raw,b'Z'+zstandard.ZstdCompressor(level=9).compress(raw),b'D'+zlib.compress(raw,9),b'B'+p),key=len)


def unpack_frame(wire):
    if wire[:1]==b'J':return decode(zstandard.ZstdDecompressor().decompress(wire[1:]))
    require(wire[:1]==b'S','invalid joint receipt')
    shared,coded=decode(wire[1:]);c,p=coded[:1],coded[1:]
    if c==b'N':aux=p
    elif c==b'Z':aux=zstandard.ZstdDecompressor().decompress(p)
    elif c==b'D':aux=zlib.decompress(p)
    else:
        require(c==b'B','invalid proof compression')
        aux=run(['node','-e',"const z=require('node:zlib'),f=require('node:fs');f.writeFileSync(1,z.brotliDecompressSync(f.readFileSync(0)))"],input=p,capture_output=True,check=True).stdout
    return [zstandard.ZstdDecompressor().decompress(shared),aux]


def read_source(common,independent,key,*,replayed_raw=None):
    note,link,raw_start,output_start,lookups,frames=decode(common)
    _,t,_,wasm,vm,go=config('go');size,authorities=public_roots('sum.golang.org',note,go)
    require(len(independent)==len(lookups)==len(frames)+1,'incomplete actual publication sequence')
    first=independent[0]['Size']
    if replayed_raw is None:
        raw=restore(first,bytes.fromhex(independent[0]['Raw']),raw_start)
    else:
        require(not raw_start and fold([h for _,h in replayed_raw]).hex()==independent[0]['Raw'],'unrelated held raw replay')
        raw=replayed_raw.copy()
    output_size,last_out,_=out_head(lookups[0]);output=restore(output_size,last_out,output_start);s=first;segments=[]
    with policy(vm,wasm,t.policy) as run_mapper:
        for pin,keys,records in zip(independent[1:],lookups[1:],frames,strict=True):
            require(s+len(records)==pin['Size'],'missing original chronological rows');found=[]
            for i in range(0,len(records),128):
                b=records[i:i+128];mapped=run_mapper(b);require(len(mapped)==len(b),'incorrect original mapper length')
                for j,(row,ns) in enumerate(zip(b,mapped,strict=True)):
                    add(raw,TreeHash.leaf(row))
                    if key in ns:found.append(s+i+j)
            s=pin['Size'];h=fold([v for _,v in raw]);require(h.hex()==pin['Raw'],'original raw view differs')
            n,digest,state=out_head(keys);output_size+=1;add(output,TreeHash.leaf(state));require(n==output_size and fold([v for _,v in output])==digest,'VIndex output history fork')
            segments.append((s,found))
    verify_consistency(s,size,h,authorities[size],tuple(link))
    return lookups,segments


def compare():
    packets,_,cases,_=decode((AREA/'panel.cbor').read_bytes());case=next(c for c in cases if c['cohort']=='observed' and c['old']==163840 and c['key']=='github.com/aws/aws-sdk-go')
    key=case['key'].encode();i=CUTS.index(case['old']);dates=[case['old'],*case['dates']];ix=[CUTS.index(t) for t in dates]
    refs,_=decode((AREA/'confirmed.cbor').read_bytes());expect=[refs[key][j] for j in ix];pub=SOURCE/'all-multi-operator.pub';registered=json.loads((AREA/'pins').read_bytes());pins=[registered[j] for j in ix]
    raw,rawtree,note,_,_=signed_corpus();frozen=json.loads((SOURCE/'all-multi-responses.json').read_bytes());keys=[b64decode(frozen[j]['Windows'][key.decode()]['Keys'],validate=True) for j in ix]
    out=Directory(TreeHash,True)
    for f in frozen:out.append_leaf(TreeHash.leaf(out_head(b64decode(next(iter(f['Windows'].values()))['Keys']))[2]))
    material=[note,original_before(dates[-1]),peaks(rawtree.at(dates[0])),peaks(out.at(i+1)),keys,[raw[a:b] for a,b in zip(dates,dates[1:])]]
    common=encode(material);folder=AREA/'full-aws';folder.mkdir(parents=True,exist_ok=True);zipper=zstandard.ZstdCompressor(level=9);shared=zipper.compress(common)
    # Split transport serializes the common input exactly once. The alternative
    # combined price uses the *identical* complete CBOR representation.
    (folder/'common.zstd').write_bytes(shared);recovered=zstandard.ZstdDecompressor().decompress((folder/'common.zstd').read_bytes())
    key_bodies,segments=read_source(recovered,pins,key);require([sum(len(ps) for _,ps in segments[:j+1]) for j in range(len(segments))]==case['suffix_counts'],'different actual native suffix')
    expected_rows=[];costs={}
    for method,pid in case['arms'].items():
        original=packets[pid];slot=compress_small(original);joined=zipper.compress(encode([common,original]));split=encode([shared,slot]);wire=min((b'S'+split,b'J'+joined),key=len)
        actual_common,packet=unpack_frame(wire);require(actual_common==recovered and packet==original,'transport altered native proof or shared source')
        if method in ('upa','upa_count'):
            dec=open_old(expect[0],0,dates[0],packet);state=dec.resume()
        elif method in FIXED:state=recover(expect[0],0,dates[0],packet)[0].resume()
        else:
            dec=typed_control(expect[0],dates[0],packet);state=Continuation(0,dates[0],expect[0],None,list(dec.stack))
        hs=[expect[0]]+[state.advance(end,ps) for end,ps in segments];require(hs==expect,'the actual old proof yielded another original value root')
        if not expected_rows:
            expected_rows=[dict(Date=j,Key=key.decode(),Value=h.hex(),Body=b64encode(body).decode()) for j,(h,body) in enumerate(zip(hs,key_bodies,strict=True))]
        costs[method]=dict(old_payload=len(packet),old_tagged_best=len(slot),split=len(split)+1,joint=len(joined)+1,complete=len(wire))
        if method in ('upa','upa_count','fixed','gap','runs'):(folder/(method+'.packet')).write_bytes(wire)
    with TemporaryDirectory() as directory:
        path=Path(directory)/'scopes';path.write_text(json.dumps(pins));r=run([(AREA/'native').resolve(),pub.resolve(),path],input=''.join(json.dumps(r)+'\n' for r in expected_rows).encode(),cwd=directory,capture_output=True,check=True)
        require(json.loads(r.stdout)==len(dates),'unverified signed roots')
    # Give a previously authorized count and retained client peaks exactly the
    # same sequential publisher, and charge only the first control datum once.
    old_ps=decode((SOURCE/'mapped.cbor').read_bytes())[1][key][:case['old_n']];pos_tree=Directory(TreeHash,True)
    from vindex_history import leaf
    for p in old_ps:pos_tree.append_leaf(leaf(p))
    oldcut=pos_tree.at(len(old_ps));known_packet=known_count_proof(oldcut);known=known_frontier(expect[0],len(old_ps),known_packet)
    for arm,extra in [('prelicensed_count',b'KNO1'+known_packet),('retained_frontier',b'HELD')]:
        slot=compress_small(extra);split=b'S'+encode([shared,slot]);joint=b'J'+zipper.compress(encode([common,extra]));physical=min((split,joint),key=len)
        fixed,received=unpack_frame(physical);require(fixed==recovered and received==extra,'incorrect optional incumbent transport')
        realized=known_frontier(expect[0],len(old_ps),received[4:]) if arm=='prelicensed_count' else known
        state=Continuation(0,dates[0],expect[0],None,list(realized.stack));require([state.advance(t,v) for t,v in segments]==expect[1:],'conditional known-count control changed a true later root')
        costs[arm]=dict(old_payload=len(extra),old_tagged_best=len(slot),split=len(split),joint=len(joint),complete=len(physical))
    # A true genesis replay uses the input records once. It cannot rely on the
    # held map making the old count public; derive its per-key stack anew.
    old_raw=raw[:dates[0]];raw_stack=[];key_stack=[];old_count=0
    _,trust,_,wasm,vm,_=config('go')
    with policy(vm,wasm,trust.policy) as mapper:
        for a in range(0,len(old_raw),128):
            batch=old_raw[a:a+128];mapped=mapper(batch);require(len(batch)==len(mapped),'incomplete genesis mapper')
            for j,(row,ks) in enumerate(zip(batch,mapped,strict=True)):
                add(raw_stack,TreeHash.leaf(row))
                if key in ks:insert(key_stack,a+j);old_count+=1
    require(fold([h for _,h in raw_stack]).hex()==pins[0]['Raw'] and fold([h for _,h in key_stack])==expect[0],'full original prefix replay disagrees with the original signed map')
    require(old_count==len(old_ps),'different replayed count')
    live=Continuation(0,dates[0],expect[0],None,key_stack);require([live.advance(t,v) for t,v in segments]==expect[1:],'full replay failed to reproduce new roots')
    no_old_raw_frontier=[*material];no_old_raw_frontier[2]=[];unbuffered=encode(no_old_raw_frontier);old_blob=encode(old_raw)
    split=b'R'+encode([zipper.compress(unbuffered),zipper.compress(old_blob)]);joined=b'F'+zipper.compress(encode([unbuffered,old_blob]))
    selected=min((split,joined),key=len)
    if selected[:1]==b'R':
        x,y=decode(selected[1:]);first_part=zstandard.ZstdDecompressor().decompress(x);initial_rows=zstandard.ZstdDecompressor().decompress(y)
    else:first_part,initial_rows=decode(zstandard.ZstdDecompressor().decompress(selected[1:]))
    require(initial_rows==old_blob,'full raw control omitted part of the original input')
    _,independent_segments=read_source(first_part,pins,key,replayed_raw=raw_stack)
    require(independent_segments==segments,'full raw and anchored suffix mapping differ')
    costs['full_signed_raw_replay']=dict(old_payload=len(old_blob),old_tagged_best=len(zipper.compress(old_blob)),split=len(split),joint=len(joined),complete=min(len(split),len(joined)))
    ranked=lambda items:min(items,key=lambda v:costs[v]['complete']);complete=ranked(COMPLETE);fixed=ranked((*COMPLETE,*FIXED))
    result=dict(key=case['key'],dates=dates,actual_value_roots=[p.hex() for p in expect],raw_suffix_once_bytes=sum(map(len,raw[dates[0]:dates[-1]])),old_raw_bytes_if_replayed_once=sum(map(len,raw[:dates[0]])),common_zstd9_bytes=len(shared),
                old_raw_frontier_words=len(material[2]),old_output_frontier_words=len(material[3]),official_signature_bytes=len(note),native_key_claims_bytes=list(map(len,keys)),real_suffix_counts=case['suffix_counts'],
                capacity=case['capacity'],known_count_compact_words=case['known_count_frontier_words'],full_comparison=costs,best_complete=complete,best_known_budget_shape=fixed)
    (folder/'report.json').write_text(json.dumps(result,indent=2)+'\n');print('complete example',[(v,costs[v]['complete']) for v in (complete,fixed,'upa')],flush=True)


if __name__=='__main__':compare()
