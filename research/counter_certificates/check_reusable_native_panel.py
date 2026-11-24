"""Price the old witness just once when an authentic VIndex key has multiple later cumulative roots."""

from base64 import b64decode,b64encode
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from hashlib import sha256
import json
from pathlib import Path
from shutil import copyfile,which
from struct import pack,unpack
from subprocess import run
from tempfile import TemporaryDirectory
import zlib

import zstandard
from check_native_posting_appends import replay
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from external_prefix_caps import decode,encode
from length_hidden_append import make as fixed_proof
from optimal_posting_guards import make as guarded_proof
from packed_digit_runs import require
from posting_append_controls import count_proof,known_count_proof,position_proofs
from rank_page_cover import Directory
from reusable_posting_controls import Seed,fixed_horizon_shape,full_runs,known_frontier,typed_control,universal_words
from universal_posting_append import Continuation,make,open_old
from vindex_external_audit import ExternalAudit,verify_lookup
from vindex_history import leaf
from vindex_signed_extension import AREA as SOURCE,CUTS,signed_corpus


AREA=SOURCE/'reusable-native-panel'
PREFIX='all-multi-'
COMPLETE=('count','gcount','ncount','upa_count','gap','ef','runs')
FIXED=('fixed','gshape','nshape')


def anchor_indices(counts):
    return [i for i,n in enumerate(counts[:-1]) if n and len({v for v in counts[i+1:] if v>n})>=2]


def verify_native():
    AREA.mkdir(parents=True,exist_ok=True);rows,raw,_,_,source=signed_corpus();postings=replay(rows)
    retained=decode((SOURCE/'mapped.cbor').read_bytes());require(retained[0][0]==raw.root() and retained[1]==postings,'independent mapper replay changed original positions')
    frozen=json.loads((SOURCE/(PREFIX+'responses.json')).read_bytes());binding=[];pins=[];catalogue=Directory(TreeHash,False)
    for i,s in enumerate(frozen):
        require(s['Size']==CUTS[i] and s['Raw']==raw.at(CUTS[i]).root.hex(),'signed source/checkpoint mismatch')
        scope=b64decode(next(iter(s['Windows'].values()))['Keys'],validate=True).split(b'\n\n',1)[1]
        entry,note=scope.split(b'\n\n',1);parts=entry.splitlines();lines=note.splitlines()
        require(parts[2]==f'index {i}'.encode() and int(lines[1])==i+1,'wrong output catalogue leaf date')
        catalogue.append_leaf(TreeHash.leaf(b64decode(parts[1].removeprefix(b'extra '),validate=True)))
        require(b64decode(lines[2],validate=True)==catalogue.root(),'the native output history forked')
        binding.append(scope);pins.append({k:s[k] for k in ('Size','Map','Raw')})
    (AREA/'pins').write_text(json.dumps(pins));source_file=AREA/'lookups.jsonl';refs={};sizes={};count=0;anchors=0
    with TemporaryDirectory(dir=AREA) as folder,source_file.open('w') as out:
        db=ExternalAudit(folder)
        try:
            db.build(((k,bisect_right(CUTS,p)+1,p) for k in sorted(postings) for p in postings[k]),len(CUTS))
            require(all(db.root(i+1)[1].hex()==x['Map'] for i,x in enumerate(pins)),'independent posting reconstruction differs from the native published catalogue')
            for k,ps in sorted(postings.items()):
                counts=[bisect_left(ps,t) for t in CUTS];selected=anchor_indices(counts)
                if not selected:continue
                key=k.decode('ascii');roots=[None]*len(CUTS);fees=[None]*len(CUTS);anchors+=len(selected)
                for i in range(min(selected),len(CUTS)):
                    value,proof,data=db.lookup(i+1,k);require(value is not None,'missing genuine positive key');verify_lookup(db.root(i+1)[1],k,value,proof)
                    stanza=b'c2sp.org/tlog-vindex-keys@v1\nproof'+(b' '+b64encode(proof) if proof else b'')+b'\n'+k+b' '+b64encode(value)+b'\n\n'
                    body=stanza+binding[i];roots[i]=value;fees[i]=len(body)
                    json.dump(dict(Date=i,Key=key,Value=value.hex(),Body=b64encode(body).decode()),out,separators=(',',':'));out.write('\n');count+=1
                refs[k]=roots;sizes[k]=fees
        finally:db.close()
    project=SOURCE/'upstream-build';code=project/'reusable-lookups';code.mkdir(exist_ok=True,parents=True)
    copyfile(Path(__file__).with_name('reusable_vindex_lookups.go.in'),code/'main.go')
    tool=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go';go=tool if tool.exists() else which('go') or '/usr/local/go/bin/go'
    exe=(AREA/'native').resolve();run([go,'build','-mod=mod','-p','3','-o',exe,'./reusable-lookups'],cwd=project,check=True)
    with TemporaryDirectory() as fresh,source_file.open('rb') as data:
        r=run([exe,(SOURCE/(PREFIX+'operator.pub')).resolve(),(AREA/'pins').resolve()],stdin=data,cwd=fresh,capture_output=True,check=True)
        require(json.loads(r.stdout)==count,'not all stock signed native lookups verified')
    (AREA/'confirmed.cbor').write_bytes(encode([refs,sizes]));summary=dict(source=source,actual_signed_stock_key_claims=count,eligible_names=len(refs),anchors=anchors,
                              output_authority='registered local VIndex output operator; real signed raw SumDB original',original_mapper_sha256=retained[0][1].hex())
    (AREA/'prepared.json').write_text(json.dumps(summary,indent=2)+'\n');print('signed native lookup scopes',count,'distinct names',len(refs),'eligible anchors',anchors,flush=True)


def test_codec(packets):
    """One codec tag uniform across literal, Zstd9, DEFLATE9 and Brotli11."""
    z=zstandard.ZstdCompressor(level=9);raws=list(packets);sizes={}
    # Batch the official Node Brotli implementation; avoid a process per small proof.
    script="""const fs=require('node:fs'),z=require('node:zlib'),a=fs.readFileSync(0),out=[];let i=0;while(i<a.length){let n=a.readUInt32BE(i);i+=4;const t=a.subarray(i,i+n);i+=n;let c=z.brotliCompressSync(t,{params:{[z.constants.BROTLI_PARAM_QUALITY]:11}});if(!z.brotliDecompressSync(c).equals(t))process.exit(2);const b=Buffer.alloc(4);b.writeUInt32BE(c.length);out.push(b)}process.stdout.write(Buffer.concat(out))"""
    for start in range(0,len(raws),512):
        batch=raws[start:start+512];payload=b''.join(pack('>I',len(p))+p for p in batch);br=run(['node','-e',script],input=payload,capture_output=True,check=True).stdout
        require(len(br)==4*len(batch),'incomplete codec comparison')
        for i,p in enumerate(batch):
            actual=z.compress(p);deflated=zlib.compress(p,9);require(zlib.decompress(deflated)==p and zstandard.ZstdDecompressor().decompress(actual)==p,'lossy codec')
            fees=[len(p),len(actual),len(deflated),unpack('>I',br[4*i:4*i+4])[0]];sizes[p]=1+min(fees)
    return sizes




def fixed_words(packet,k):
    from compact_manifest_projection import natural
    from length_hidden_append import constraints
    from monotone_graph import Reader
    rd=Reader(packet);form=rd.take(4);natural(rd);m=rd.number(1);r=natural(rd);H=k.bit_length()
    carry=rd.number(1) if r+k+1>1<<H else None
    _,_,need=constraints(m,r,H,carry);digests=0;typed=1
    for kind,d in need:
        if form==b'LHA2':
            eq=(kind=='equal') if kind=='equal' or d==0 else bool(rd.number(1))
        else:
            code=rd.number(1);d=code>>1;eq=bool(code&1)
        if eq:natural(rd);typed+=1
        else:rd.take(32);digests+=1
        rd.take(32*d);digests+=d
    rd.done();return digests,typed


def make_panel():
    prepared=json.loads((AREA/'prepared.json').read_bytes());refs,keysizes=decode((AREA/'confirmed.cbor').read_bytes());postings=decode((SOURCE/'mapped.cbor').read_bytes())[1]
    sizes=[0]
    for i,n in enumerate(CUTS):
        _,rows=decode((SOURCE/'whole-native-transitions'/f'raw-{i}').read_bytes());require(len(rows)==n-(CUTS[i-1] if i else 0),'wrong shared signed raw extent')
        sizes.append(sizes[-1]+sum(map(len,rows)))
    pooled={};all_payloads=[];all_meta=[];cases=[];indices=0
    def pooled_id(data,words):
        if data not in pooled:
            pooled[data]=len(all_payloads);all_payloads.append(data);all_meta.append(words)
        else:
            require(all_meta[pooled[data]]==words,'one encoded witness has different old operand counts')
        return pooled[data]
    for key,expected in refs.items():
        ps=postings[key];counts=[bisect_left(ps,t) for t in CUTS];t=Directory(TreeHash,True)
        for pos in ps:t.append_leaf(leaf(pos))
        for i in anchor_indices(counts):
            n=counts[i];cut=t.at(n);old_end=CUTS[i];K=counts[-1]-n;root=cut.root
            require(expected[i]==root,'anchor is not the actual stock key value')
            full_count=make(cut,ps,K,counted=True);counted=open_old(root,0,old_end,full_count);require(counted.known_count==n and counted.max_appends is None,'counted evidence is not reusable for all target sizes')
            ga,ef=position_proofs(cut,ps,0,old_end)
            base={'count':count_proof(cut,ps),'gcount':guarded_proof(cut,ps,1,True),'ncount':guarded_proof(cut,ps,1,True,ordinal_start=0),
                  'upa_count':full_count,'gap':ga,'ef':ef,'runs':full_runs(ps,n)}
            known=known_count_proof(cut);known_seed=known_frontier(root,n,known);base_ids={};base_openings={}
            for name,data in base.items():
                if name=='upa_count':seed=counted;words=universal_words(data)
                else:
                    seed=typed_control(root,old_end,data);require(seed.n==n,'ordinary control did not recover real old count');words=seed.digest_words,seed.typed_positions
                base_openings[name]=seed;base_ids[name]=pooled_id(data,words)
            require(guarded_proof(cut,ps,K,True)==base['gcount'] and guarded_proof(cut,ps,K,True,ordinal_start=0)==base['ncount'],
                    'old counted controls accidentally depend on the target suffix size')
            for label,target in [('observed',K),('fixed16',16),('fixed64',64)]:
                later=[j for j in range(i+1,len(CUTS)) if counts[j]-n<=target];ks=[counts[j]-n for j in later]
                if len({k for k in ks if k>0})<2:continue
                last=later[-1];S=ps[n:counts[last]];want=[expected[j] for j in later]
                require(all(t.at(n+k).root==h for k,h in zip(ks,want,strict=True)),'true signed target key changed')
                actual=make(cut,ps,target);opening=open_old(root,0,old_end,actual)
                require(opening.max_appends is None or opening.max_appends>=target,'achieved capacity below requested budget')
                require(make(cut,ps,target,counted=True)==full_count,'universal full count changed across different requested capacities')
                arms=dict(base_ids);arms['upa']=pooled_id(actual,universal_words(actual))
                openings=list(base_openings.values())+[known_seed,opening]
                for name,data in zip(FIXED,[fixed_proof(cut,ps,target),guarded_proof(cut,ps,target),guarded_proof(cut,ps,target,ordinal_start=0)],strict=True):
                    arms[name]=pooled_id(data,fixed_words(data,target));openings.append(fixed_horizon_shape(root,old_end,target,data))
                for seed in openings:
                    state=Continuation(0,old_end,seed.root,None,list(seed.stack)) if isinstance(seed,Seed) else seed.resume()
                    results=[];used=0
                    for date,used_now in zip(later,ks,strict=True):
                        results.append(state.advance(CUTS[date],S[used:used_now]));used=used_now
                    require(results==want,'one-time opening failed on a real sequential release')
                indices+=len(want)*len(openings)
                cases.append(dict(cohort=label,key=key.decode(),old=old_end,old_n=n,requested=target,capacity=opening.max_appends,
                                  dates=[CUTS[j] for j in later],suffix_counts=ks,suffix_positions_once=len(S),
                                  old_native_keys_body=keysizes[key][i],all_later_native_keys_bodies=sum(keysizes[key][j] for j in later),
                                  full_old_raw_bytes=sizes[i+1],common_raw_suffix_bytes=sizes[last+1]-sizes[i+1],
                                  known_count_frontier_bytes=len(known),known_count_frontier_words=known_seed.digest_words,
                                  prepaid_frontier_extra_bytes=len(known)+len(varint(n)),arms=arms))
    require(sum(c['cohort']=='observed' for c in cases)==prepared['anchors'],'lost a real multi-root anchor')
    (AREA/'panel.cbor').write_bytes(encode([all_payloads,all_meta,cases,indices]));print('genuine repeat-root panel',len(cases),'target-method checks',indices,'distinct encodings',len(all_payloads),flush=True)


def measure():
    packets,meta,cases,checks=decode((AREA/'panel.cbor').read_bytes());costmap=test_codec(packets);coded=[costmap[p] for p in packets];raw=[len(p) for p in packets];structural=[sum(w) for w in meta]
    summary=defaultdict(Counter);winners=defaultdict(Counter);samples=defaultdict(list)
    for c in cases:
        group=c['cohort'];stat=summary[group];stat['anchors']+=1;stat['later_roots']+=len(c['dates']);stat['different_positive_counts']+=len({v for v in c['suffix_counts'] if v>0});stat['finite']+=c['capacity'] is not None
        stat['future_positions_charged_once']+=c['suffix_positions_once'];stat['old_native_qualification_if_unheld']+=c['old_native_keys_body'];stat['later_qualifications_for_external_comparison']+=c['all_later_native_keys_bodies']
        stat['known_count_frontier_bytes']+=c['known_count_frontier_bytes'];stat['prepaid_frontier_extra_installed_bytes']+=c['prepaid_frontier_extra_bytes'];ids=c['arms'];u=ids['upa']
        rows={}
        for tariff,costs in [('literal_bytes',raw),('codec_bytes_including_tag',coded),('native_old_operands',structural)]:
            def best(names):return min(names,key=lambda x:costs[ids[x]])
            complete=best(COMPLETE);specific=best((*COMPLETE,*FIXED));cfee=costs[ids[complete]];sfee=costs[ids[specific]];ufee=costs[u]
            stat[tariff+':full_same_format']+=costs[ids['upa_count']];stat[tariff+':upa_only']+=ufee
            stat[tariff+':best_unlimited']+=cfee;stat[tariff+':with_upa']+=min(cfee,ufee);stat[tariff+':best_prior_including_known_budget_shape']+=sfee
            stat[tariff+':including_known_budget_shape_and_upa']+=min(sfee,ufee)
            stat[tariff+':strict_vs_same_format']+=ufee<costs[ids['upa_count']];stat[tariff+':strict_vs_unlimited']+=ufee<cfee
            stat[tariff+':strict_vs_known_budget_portfolio']+=ufee<sfee;stat[tariff+':equal_vs_unlimited']+=ufee==cfee
            winners[group+' / '+tariff][complete]+=1
            rows[tariff]=[complete,cfee,specific,sfee,ufee]
        stat['upa_strictly_fewer_old_hashes_than_upa_count']+=meta[u][0]<meta[ids['upa_count']][0]
        stat['upa_strictly_fewer_literal_bytes_than_known_count_frontier']+=raw[u]<c['known_count_frontier_bytes']
        record={k:v for k,v in c.items() if k!='arms'};record['priced']=rows;record['upa_operands']={'old_digests':meta[u][0],'old_ordinals':meta[u][1]}
        record['full_upa_operands']={'old_digests':meta[ids['upa_count']][0],'old_ordinals':meta[ids['upa_count']][1]};record['raw_bytes']={k:raw[i] for k,i in ids.items()};record['coded_bytes']={k:coded[i] for k,i in ids.items()};record['old_native_terms']={k:meta[i] for k,i in ids.items()}
        score=rows['codec_bytes_including_tag'][1]-coded[u];exact=rows['codec_bytes_including_tag'][3]-coded[u]
        for kind,value in [('vs_unlimited',score),('vs_fixed_shape',exact),('where_complete_wins',-score),('same_grammar_words',structural[ids['upa_count']]-structural[u])]:
            pool=samples[group+' / '+kind];pool.append((value,record));pool.sort(key=lambda x:-x[0]);del pool[5:]
    result=dict(source=json.loads((AREA/'prepared.json').read_bytes()),source_target_method_checks=checks,tariffs='32-byte SHA digests and typed old positions separately; joint tables sum independent anchored readers; codec tag included for every compressed-or-literal choice',
                observed_independent_anchors=sum(c['cohort']=='observed' for c in cases),cohorts={k:dict(v) for k,v in summary.items()},baseline_selections={k:dict(v) for k,v in winners.items()},examples={k:[{'improvement':n,**c} for n,c in v] for k,v in samples.items()})
    (AREA/'report.json').write_text(json.dumps(result,indent=2)+'\n')
    for k,v in result['cohorts'].items():
        print(k,v['anchors'],v['codec_bytes_including_tag:best_unlimited'],v['codec_bytes_including_tag:with_upa'],v['codec_bytes_including_tag:best_prior_including_known_budget_shape'],v['codec_bytes_including_tag:including_known_budget_shape_and_upa'],flush=True)


if __name__=='__main__':
    import argparse
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('stage',choices=('all','native','panel','price'),nargs='?',default='all');a=p.parse_args()
    if a.stage in ('all','native'):verify_native()
    if a.stage in ('all','panel'):make_panel()
    if a.stage in ('all','price'):measure()
