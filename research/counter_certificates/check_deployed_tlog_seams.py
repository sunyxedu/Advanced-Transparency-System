"""Reuse verified Go historical heads, and replay the complete original service from deployed newline data tiles."""

import argparse
from base64 import b64decode
from dataclasses import asdict
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from types import SimpleNamespace

from check_ct_certified_service import policy
from check_deployed_tlog_ranges import build
from check_extension_crossover import brotli_bytes
from check_shared_window_service import wanted
from check_signed_projection import load as load_cbor
import checkpoint_manifest as manifest
from ct_cold_disclosure import TreeHash
import deployed_tlog_range as tiles
import external_prefix_caps as caps
import fork_checkpoint
from monotone_graph import Reader
from original_extension_indexes import build_case
from packed_digit_runs import require
from rank_page_cover import Directory
import shared_manifest_source as source
from source_public_sample import load


def relay_prior(cache,local,tool,signed,domain,boot,old,pin,lo,hi,raw):
    hidden=tiles.shape(old,old,lo,hi)
    cells=sorted({q for a,w in hidden for q in tiles.perfect(a,w)})
    vals=tiles.read_cells(cache,tiles.Charge(),tool,signed,cells,old,'sdk-full',local,domain)
    proof=[tiles.fold(vals[q] for q in tiles.perfect(a,w)) for a,w in hidden]
    got,_,_=tiles.close(old,old,lo,raw,proof);require(got==pin,'wrong reusable old-root range')
    bare=b'TGentry1'+b''.join(pack('>I',len(row))+row for row in raw)+b''.join(proof)
    return b'TGreuse1'+pack('>I',len(boot))+boot+bare,len(bare)


def read_prior_packet(tool,old,pin,lo,hi,packet):
    h=Reader(packet);require(h.take(8)==b'TGreuse1','unrecognized nested prior proof')
    tiles.bootstrap_read(tool,old,pin,h.take(h.number(4)))
    require(0<=lo<hi<=old and h.take(8)==b'TGentry1','invalid original historic range')
    rows=[h.take(h.number(4)) for _ in range(hi-lo)]
    proof=[h.take(32) for _ in tiles.shape(old,old,lo,hi)];h.done()
    a,b,_=tiles.close(old,old,lo,rows,proof);require(a==b==pin,'wrong prior entry proof root')
    return rows


def compressed(raw):
    import zstandard
    z=zstandard.ZstdCompressor(level=19).compress(raw);b=brotli_bytes(raw,compress=True)
    return min((b'TG0'+raw,b'TGz'+z,b'TGb'+b),key=len),dict(plain=3+len(raw),zstd19=3+len(z),brotli11=3+len(b))


def body_wire(boot,data):return compressed(b'TGentry0'+pack('>I',len(boot))+boot+data)


def verify_bodies(tool,wire,end,pin):
    import zstandard
    tag,body=wire[:3],wire[3:]
    require(tag in (b'TG0',b'TGz',b'TGb'),'unknown original log-data response')
    if tag==b'TGb':body=brotli_bytes(body,compress=False)
    elif tag==b'TGz':
        require(0<=zstandard.frame_content_size(body)<=1<<30,'unbounded data tile');body=zstandard.ZstdDecompressor().decompress(body,max_output_size=1<<30,allow_extra_data=False)
    r=Reader(body);kind=r.take(8);require(kind in (b'TGentry0',b'TGdirect'),'different original log packet')
    public=r.take(r.number(4))
    if kind==b'TGentry0':
        tiles.bootstrap_read(tool,end,pin,public);payload=r.take(len(r.data)-r.at)
    else:payload=r.take(r.number(4))
    raw=[row for _,_,row in tiles.records(payload,end)]
    if kind==b'TGdirect':
        certified=tiles.sdk(tool,'inspect',public);N=certified['Size']
        require(0<end<=N,'data outside signed log');proof=[r.take(32) for _ in tiles.shape(N,end,0,end)]
        top,old,_=tiles.close(N,end,0,raw,proof);require(top.hex()==certified['Root'] and old==pin,'incorrect joint source proof')
    r.done()
    t=Directory(TreeHash,True)
    for row in raw:t.append_leaf(TreeHash.leaf(row))
    require(t.at(end).root==pin,'actual static entries do not match the signed historical root')
    return raw,t


def semantic(tool,s,wire,end,pin):
    raw,tree=verify_bodies(tool,wire,end,pin);calendar=[v.size for v in s.views['ordinary'][1:]]
    labels=[];frames=[];start=0;chain=fork_checkpoint.EMPTY_CHAIN
    with policy(s.reader,s.wasm,s.trust.policy) as mapper:
        for stop in calendar:
            names=mapper(raw[start:stop]);f,_=manifest.make(s.trust.policy,start,raw[start:stop],names)
            chain=fork_checkpoint.append(chain,f.statement());frames.append(f);labels.extend(names);start=stop
    _,bi,_,bg=source._histories(s.trust,frames)
    require([x.state for x in bi]==s.views['ordinary'] and tuple(s.views['grouped'])==bg,'different genuine original issuer views')
    gold=load_cbor(s.graph,'answers');summary={}
    for kind,views in [('ordinary',[v.state.mapping for v in bi]),('grouped',[v.root for v in bg])]:
        q=s.requests[kind]
        for index,n,old,_,a,b,_,aux in q:
            require(0<=index<len(views) and views[index]==aux and 0<=a<=b<=n<=([0]+calendar)[index]
                    and tree.at(n).root==old,'different application-held original raw or key pin')
        answers=wanted(SimpleNamespace(labels=labels,raw=raw),q)
        require(all(sha256(caps.encode(y)).digest()==g for y,g in zip(answers,gold,strict=True)),'wrong native historic answer')
        summary[kind]=dict(queries=len(q),returned_positions=sum(map(len,answers)),held_raw_pins=len({row[1] for row in q}),
                           held_issuances=len(views))
    return dict(calendar=calendar,original_carry=fork_checkpoint.source_journal(s.trust.policy,end,len(calendar),chain).hex(),
                roles=summary,wasm_sha256=sha256(s.wasm.read_bytes()).hexdigest())


def run(folder,root,online):
    tool=build(folder);case=root/'checkpoint-boundaries-2026-11-19/go49152.json'
    signed=b64decode(json.loads(case.read_bytes())['SignedHead'],validate=True)
    external=tiles.sdk(tool,'inspect',signed);N=external['Size'];s=build_case('go',144,root=root)
    corpus=load(case.read_bytes(),root/'streaming-source-2026-11-19/public-go',None)
    priors={144:s.views['ordinary'][-1].raw,49152:corpus.tree.at(49152).root}
    store=tiles.Store(folder/'http',online);local=folder/'sdk-store';local.mkdir(exist_ok=True)
    original=json.loads((folder/'results.json').read_text());out={};bootstraps={}
    for old,pin in priors.items():
        domain,boot,charge=tiles.bootstrap(tiles.Cache(store),tool,signed,old,pin,local)
        (folder/f'prior-{old}.wire').write_bytes(boot);assert tiles.bootstrap_read(tool,old,pin,boot)==signed
        bootstraps[old]=(domain,boot);out[old]=dict(compact_bootstrap_bytes=len(boot),consistency_hashes=len(domain['Proof']),
                                                   direct_sdk_bootstrap=asdict(charge),cases={})
        cache={m:tiles.Cache(store) for m in ('sdk-full','sdk-prefix','http-ranges','http-one-span')}
        for name,req in original['cases'].items():
            if req['old']!=old:continue
            lo,hi=req['left'],req['right'];hints={}
            for i in range(lo//256,(hi-1)//256+1):
                w=min(256,old-i*256);whole=tiles.tile(-1,i,min(256,N-i*256));body,_=store.get(whole)
                hints[tiles.tile(-1,i,w)]=tiles.records(body,min(256,N-i*256))[:w]
            per={}
            for m,session in cache.items():
                per[m]={}
                for label,client in (('cold',tiles.Cache(store)),('ordered_session',session)):
                    rows,c=tiles.query(client,hints,tool,signed,old,pin,old,pin,lo,hi,m,local,domain=domain)
                    assert tuple(rows)==corpus.rows[lo:hi];per[m][label]=asdict(c)
            compact,bare=relay_prior(tiles.Cache(store),local,tool,signed,domain,boot,old,pin,lo,hi,rows)
            assert read_prior_packet(tool,old,pin,lo,hi,compact)==rows
            (folder/(name+'.prior-proof')).write_bytes(compact)
            out[old]['cases'][name]=dict(bare_range_if_verified_prior=bare,self_contained=len(compact),methods=per)
    pin=priors[144];data,_=store.get(tiles.tile(-1,0,144));separate,prices=body_wire(bootstraps[144][1],data)
    # All prefix leaves are already materialized, so a separate consistency proof repeats some binary components.
    r=Reader((folder/'entire-old.proof').read_bytes());require(r.take(8)==b'TGrange1' and r.take(r.number(4))==signed,'different deployed source')
    actual=[r.take(r.number(4)) for _ in range(144)];assert actual==[row for _,_,row in tiles.records(data,144)]
    frontier=r.take(len(r.data)-r.at);r.done()
    joint,joint_prices=compressed(b'TGdirect'+pack('>I',len(signed))+signed+pack('>I',len(data))+data+frontier)
    assert verify_bodies(tool,joint,144,pin)[0]==verify_bodies(tool,separate,144,pin)[0]
    wire=min((joint,separate),key=len)
    (folder/'go144-semantic.wire').write_bytes(wire)
    normalized=semantic(tool,s,wire,144,pin)
    malformed=bytearray(bootstraps[144][1]);malformed[-1]^=1
    try:tiles.bootstrap_read(tool,144,pin,bytes(malformed))
    except ValueError:pass
    else:raise AssertionError('changed native consistency link accepted')
    return dict(official_signed_size=N,prior=out,go144_held_pin=pin.hex(),semantic=normalized,semantic_wire=prices,
                joint_signed_data_wire=joint_prices,best_actual_data_wire=len(wire),
                semantic_body_origin_bytes=len(data),semantic_packet_sha256=sha256(wire).hexdigest(),rejected_invalid_link=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('--out',type=Path,default=Path('tmp/deployed-tlog-tiles-2026-11-22'))
    p.add_argument('--root',type=Path,default=Path('tmp'));p.add_argument('--fetch',action='store_true');a=p.parse_args()
    result=run(a.out,a.root,a.fetch);(a.out/'prior-results.json').write_text(json.dumps(result,sort_keys=True)+'\n')
    print(json.dumps({k:v for k,v in result.items() if k!='prior'},sort_keys=True))
