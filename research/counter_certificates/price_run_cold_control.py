"""Price every source in the same complete issuer-held sessions and record receipt/context contributions."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from alphabetic_source import compact_claim
import check_extended_source_queries as existing
from check_extension_crossover import brotli_bytes
from check_run_source_proof import ROOT
from check_shared_window_service import open128,wanted
from check_native_crossover import SORTED_HOME
from ct_semantic_index import verified_journal
import external_prefix_caps as caps
import flat_sorted_source as flat
from native_crossover_reader import SORTED,carriage,public_config,read as native_read
from original_extension_indexes import build_case
from price_native_crossover_context import context_size
import rank_source_windows as carry
import shared_window_codec as codec
import shared_window_genesis as genesis
import shared_window_genesis_head as signed
from shared_window_service import pack_questions
from snapshot_hash_archive import Archive
import snapshot_window_service as sorted_queries


def context(path):
    fields=codec.decode(path.read_bytes())
    tag,cert,signature,data=fields
    prior,_=data
    z,b=context_size(tag,cert,signature,prior)
    whole=(path.stat().st_size,path.with_suffix('.br11').stat().st_size)
    return dict(standard=whole[0],brotli=whole[1],context_sw=z,context_br=b,
                query_br=whole[1]-b,best=min(whole),cert=len(cert),receipt_sha256=sha256(cert).hexdigest())


def matched(case,n):
    s=open128(case) if n==128 else build_case(case,n)
    root=ROOT/(case+str(n))
    directory=Archive()
    flat_data=flat.Material(s,directory)
    f=SORTED_HOME/(case if n==128 else case+str(n))/'receipt'
    image=(SORTED_HOME/'approved/flat_sorted_source.id').read_text().strip()
    statement=verified_journal(s.host,image,f)
    csource=(Path('tmp/recursive-source-2026-11-20')/('source-'+case)/str(len(flat_data.frames))/'source.receipt' if n==128 else
             Path('tmp/large-original-source-2026-11-22')/case/str(n)/'published'/str(len(flat_data.frames))/'source.receipt')
    link=signed.prove(s.trust.origin,s.signature,s.tree,n,s.notes)
    z,_=genesis.pack(link,s.raw,None)
    b=min((b'GRB'+bytes([i])+brotli_bytes(caps.encode([link,genesis.record_tape(s.raw,i),None]),compress=True)
           for i in range(3)),key=len)
    results={}
    for kind in ('ordinary','grouped'):
        prior=verified_journal(s.host,s.images[kind],s.receipts[kind])
        approval=flat.bind(kind,s.trust,s.images[kind],prior,statement,s.signature,s.notes)
        prices={}
        for many in (False,True):
            name='complete_popular' if many else 'rare_latest_and_absence'
            q=existing.questions(s,kind,many)
            truth=caps.encode(wanted(s,q))
            wire=codec.encode(pack_questions(q))[0]
            conf=public_config(case,kind)
            row={}
            for mode,value in [('raw-sw',z),('raw-br',b)]:
                assert caps.encode(native_read(conf,kind,wire,value))==truth
                row[mode]=len(value)
            body,_=carry.build(s,q)
            for label,p in [('native',existing.native(s,kind,q)),('carry',[b'RCorig01',csource.read_bytes(),s.signature,body])]:
                sw,br,_=carriage(p)
                assert caps.encode(native_read(conf,kind,wire,min((sw,br),key=len)))==truth
                row[label]=min(len(sw),len(br))
            p,_=sorted_queries.build(s,flat_data,directory,kind,q)
            assert caps.encode(sorted_queries.read(approval,q,p))==truth
            sw,br,_=carriage([SORTED,f.read_bytes(),s.signature,[compact_claim(kind,s.sources[kind],q),p]])
            assert caps.encode(native_read(conf,kind,wire,min((sw,br),key=len)))==truth
            row['flat']=min(len(sw),len(br))
            for tag,where in [('coordinate',root),('strict-coordinate',root/'control/strict'),('OSlot',root/'control')]:
                folder=where/('slot-query' if tag=='OSlot' else 'queries')/kind/name
                path=folder/'window.sw'
                if path.is_file():row[tag]=context(path)
            prices[name]=row
        results[kind]=prices
    (root/'matched-cold.json').write_text(json.dumps(results,indent=2)+'\n')
    print({kind:{n:{k:v if isinstance(v,int) else v['best'] for k,v in q.items()}for n,q in p.items()}for kind,p in results.items()})


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case');p.add_argument('n',type=int)
    a=p.parse_args();matched(a.case,a.n)
