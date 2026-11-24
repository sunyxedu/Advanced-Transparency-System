"""Recover historical VIndex windows from cached newer pages and recheck at the earlier native root."""

from base64 import b64decode,b64encode
from bisect import bisect_left
from collections import Counter
from functools import cache
from hashlib import sha256
from itertools import combinations,product
import json
from pathlib import Path
from shutil import copyfile,which
from subprocess import run
from tempfile import TemporaryDirectory

import zstandard
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode,decode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,inclusion_path,verify_consistency,verify_inclusion
from vindex_cardinality import HeightOpening,prove_count,verify_count
from vindex_history import Gateway,Page,fold,leaf,verify_positions
from vindex_portable_old import Material,PrefixIndex,best_native_old,recover,render,rights,two_prefixes
from vindex_signed_extension import AREA as DATA,CUTS,signed_corpus
from vindex_seam_suffix import binary_old,find_seam,residual

AREA=Path('tmp/portable-vindex-old-2026-11-24')
PREFIX='all-multi-'


def build():
    out=DATA/'upstream-build'
    if not (out/'go.mod').exists():
        from check_vindex_numeric_windows import build as upstream_build
        upstream_build(out)
    project=out/'portable-old';project.mkdir(exist_ok=True,parents=True)
    copyfile(Path(__file__).with_name('vindex_portable_old.go.in'),project/'main.go')
    go=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    binary=(AREA/'native').resolve();run([go if go.exists() else which('go'),'build','-mod=mod','-p','3','-o',binary,'./portable-old'],cwd=out,check=True)
    return binary


def load_data():
    _,signed_tree,_,_,_=signed_corpus()
    wire=json.loads((DATA/(PREFIX+'responses.json')).read_bytes());refs=json.loads((DATA/(PREFIX+'independent.json')).read_bytes());events=decode((DATA/'mapped.cbor').read_bytes())[1]
    keys=sorted(wire[0]['Windows']);pages={};roots={};key_bytes={};raw=[]
    for i,(v,r) in enumerate(zip(wire,refs,strict=True)):
        require(v['Size']==r['size']==CUTS[i] and v['Map']==r['map'] and v['Raw']==signed_tree.at(CUTS[i]).root.hex(),'wrong native map or signed original prefix')
        raw.append(dict(Size=CUTS[i],Map=r['map'],Raw=v['Raw']))
        for k in keys:
            x=v['Windows'][k];b=r['lookups'][k][0];root=None if b is None else bytes.fromhex(b);roots[i,k]=root;key_bytes[i,k]=len(b64decode(x['Keys']))
            before=CUTS[i];expected=root;source=[]
            for v64 in x['Pages'] or []:
                m=Material(b64decode(v64),before);z=m.page
                require(m.prefix(len(z.positions))==expected,'page from unrelated value log');source.append(m)
                expected=fold(z.peaks) if z.preceding else None;before=z.positions[0]
            require(expected is None,'truncated genuine values material');pages[i,k]=tuple(source)
    return keys,pages,roots,key_bytes,events,raw


def original_count(pages,low):
    for i,m in enumerate(pages,1):
        if m.page.preceding==0 or m.page.positions[0]<=low:return i
    return 0


def named_bytes(items,baseline=()):
    return sum(map(len,{m.body for m in items}.difference(m.body for m in baseline)))


def digest(ps):
    return sha256(b''.join(p.to_bytes(8,'big') for p in ps)).hexdigest()


def gateway(ps,end,root):
    # This honest full-page oracle uses true old positions to generate two
    # stronger detached structural controls. Their *outgoing* proof is priced.
    def read(before):
        idx=bisect_left(ps,before)
        return render(0,(),ps[:idx]) if idx else None
    return Gateway(read,0,end,root)


def count_wire(proof):
    items=[[p.position,list(p.left_siblings)] if isinstance(p,HeightOpening) else p for p in proof.mountains]
    return [items,proof.last]


def assertions():
    # Different monotone input material below the old cutoff can coexist with
    # an intact earlier prefix. The exhaustive digest match is a locally
    # computed rewrite and still has to open at the *old* root.
    old=Directory(TreeHash,True);ps=(1,3,7)
    for p in ps:old.append_leaf(leaf(p))
    material=(Material(render(0,(),(*ps,11,14)),20),);r=old.root()
    require(recover(material,r,15,0) is None,'incorrect unverified date clip')
    match=recover(material,r,15,0,search=True);require(rights(match,material,r,15,0,15)==ps,'failed earlier digest match')
    require(recover((Material(render(0,(),(1,5,11,14)),20),),r,15,0,search=True) is None,'different source fabricated old output')
    # On small valid but semantically different source lists, require indexed
    # reachability to agree with checking all possible explicit right clips.
    for mask in range(1,16):
        genuine=tuple(i+11 for i in range(4) if mask>>i&1);t=Directory(TreeHash,True)
        for position in genuine:t.append_leaf(leaf(position))
        orig=t.root()
        for other in range(1,16):
            ns=tuple(i+11 for i in range(4) if other>>i&1);whole=Material(render(0,(),ns),20,10)
            source=[whole]
            if len(ns)>1:
                source.append(Material(render(1,(leaf(ns[0]),),ns[1:]),20,10))
            indexed=PrefixIndex(source)
            for lo in (10,13,16):
                first=recover(source,orig,18,lo,start=10,search=True);second=indexed.recover(orig,18,lo,start=10)
                require((first is None)==(second is None),'indexed detection disagrees across public policies')
                if second is not None:require(rights(second,source,orig,18,lo,18,start=10)==tuple(p for p in genuine if p>=lo),'an untrusted late policy changed the authenticated old result')



def experiment():
    AREA.mkdir(parents=True,exist_ok=True);assertions();keys,pages,roots,key_sizes,events,pins=load_data();native=build()
    plans=[];registered=set();examples={};cohorts={};details={};qualified_pairs=0;index_work=Counter()
    targets=set();limit=used=0;dictionary={}
    for key in keys:
        for i,j in combinations(range(len(CUTS)),2):
            if pages[j,key]:
                seam=find_seam(pages[j,key][0].page,roots[i,key])
                if seam and seam.count_hint&1:targets.add(seam.hashes[-1]);limit=max(limit,CUTS[i])
    target_count=len(targets)
    for p in range(limit):
        if not targets:break
        h=leaf(p);used+=1
        if h in targets:dictionary[h]=p;targets.remove(h)
    def record(job):
        ident=(job['Old'],job['New'],job['Key'],job['Lo'],job['Hi'],job['A'],job['B'],tuple(map(tuple,job['Steps'])),job.get('Direct'),job.get('Seam'),job.get('Dictionary'),job.get('Residual'))
        if ident not in registered:registered.add(ident);plans.append(job)
    for key in keys:
        unique={m.body:m for view in range(len(CUTS)) for m in pages[view,key]};source=tuple(unique.values());numbers={m.body:n for n,m in enumerate(source)}
        idx=PrefixIndex(source);index_work['variant_rows']+=idx.variants;index_work['preparation_joins']+=idx.joins;index_work['unique_material']+=len(source)
        ids=[[numbers[m.body] for m in pages[v,key]] for v in range(len(CUTS))]
        ps=tuple(events.get(key.encode(),()));tree=Directory(TreeHash,True)
        for p in ps:tree.append_leaf(leaf(p))
        @cache
        def original_modes(i,lo):
            old=ps[:bisect_left(ps,CUTS[i])];return best_native_old(old,CUTS[i],lo,tree),binary_old(old,tree,CUTS[i],lo)[0]
        compressors=[zstandard.ZstdCompressor(level=9,dict_data=zstandard.ZstdCompressionDict(pages[t,key][0].body,dict_type=zstandard.DICT_TYPE_RAWCONTENT)) if pages[t,key] else None for t in range(len(CUTS))]
        for i,j in combinations(range(len(CUTS)),2):
            A,B=pages[i,key],pages[j,key];e=CUTS[i];oldroot=roots[i,key];kind='old-absent' if oldroot is None else 'changed' if oldroot!=roots[j,key] else 'unchanged'
            old=ps[:bisect_left(ps,e)];qualified_pairs+=1
            for label,low,high in [('entire',0,e),('early',e//3,2*e//3),('recent',max(0,e-64),e)]:
                gold=tuple(p for p in old if low<=p<high);common=dict(Old=i,New=j,Key=key,Lo=low,Hi=high,Digest=digest(gold));counter=cohorts.setdefault(label+' / '+kind,Counter());counter['questions']+=1;counter['old_and_new_keys_bytes']+=key_sizes[i,key]+key_sizes[j,key];counter['old_keys_only_bytes']+=key_sizes[i,key]
                direct_n=original_count(A,low);old_fee=named_bytes(A[:direct_n]);prepaid=min(1,len(B));active=B[:prepaid]
                counter['stock_old_values']+=old_fee;counter['warm_identical_stock_old_values']+=named_bytes(A[:direct_n],active)
                @cache
                def solve(a,b):
                    pool=(*B[:b],*A[:a]);how=recover(pool,oldroot,e,low)
                    if how is None:return None
                    guide=[[1,s.material,s.end] if s.material<b else [0,s.material-b,s.end] for s in how]
                    return guide
                @cache
                def best(base,late_only=False):
                    options=[]
                    for a in ((0,) if late_only else range(len(A)+1)):
                        for b in range(base,len(B)+1):
                            how=solve(a,b)
                            if how is not None:options.append((named_bytes((*A[:a],*B[:b]),B[:base]),a+b,-b,a,b,how))
                    require(options,'honest newer prefix material failed to cover the old query');v=min(options)
                    return v[0],v[3],v[4],v[5]
                cold=best(0);warm=best(prepaid);late=best(0,True);all_late=best(len(B),True)
                for wanted,paid in ((cold,0),(warm,prepaid)):
                    minim,checks=two_prefixes(idx,ids[i],ids[j],oldroot,e,low,prepaid=(0,paid))
                    require(minim is not None and minim[0]==wanted[0] and rights(minim[3],source,oldroot,e,low,high)==gold,'indexed roots and monotone acquisition frontier disagree with the brute-force oracle')
                    index_work['frontier_queries']+=1;index_work['reachability_probes']+=checks
                require(cold[0]<=old_fee and warm[0]<=named_bytes(A[:direct_n],active) and all_late[0]==0,'portable strategy violates paid-prefix bound')
                counter['cold_portable_values']+=cold[0];counter['cold_new_only_values']+=late[0];counter['warm_portable_extra_values']+=warm[0]
                counter['warm_zero_extra']+=warm[0]==0;counter['cold_strict']+=cold[0]<old_fee;counter['warm_strict_over_shared_stock']+=warm[0]<named_bytes(A[:direct_n],active)
                counter['warm_donor_page_bytes']+=named_bytes(active)
                full,bin_old=original_modes(i,low) if old else (None,b'')
                stock_strong=min([len(bin_old),len(compressors[j].compress(bin_old)),len(compressors[j].compress(full))]) if old and compressors[j] else len(bin_old)
                counter['direct_old_binary_values']+=len(bin_old);counter['warm_strong_direct_codec_old']+=min(stock_strong,named_bytes(A[:direct_n],active))
                held=warm[0];bare=plain=min(stock_strong,held);seam=find_seam(active[0].page,oldroot) if active and old else None
                if seam:
                    counter['opaque_seam']+=1
                    for ordinal_table in (False,True):
                        extra,body=residual(seam,old,tree,e,low,dictionary if ordinal_table else None)
                        p=Page.parse(body,0,e);require(tuple(v for v in p.positions if low<=v<high)==gold,'peeling the cached old frontier changed the original result')
                        record(dict(common,A=0,B=1,Steps=[],Seam=True,Dictionary=ordinal_table,Residual=b64encode(extra).decode()))
                        if ordinal_table:bare=min(bare,len(extra));counter['seam_zero_dictionary']+=not extra
                        else:plain=min(plain,len(extra))
                counter['warm_mixed_with_seam_no_table']+=plain;counter['warm_mixed_with_seam_public_ordinals']+=bare;counter['warm_zero_with_seam_public_ordinals']+=bare==0
                counter['best_honest_single_native_old_values']+=len(full) if full is not None else 0
                if full is not None and j==i+1:record(dict(common,A=0,B=0,Steps=[],Direct=b64encode(full).decode()))
                for _,a,b,steps in [cold,warm,late,all_late]:record(dict(common,A=a,B=b,Steps=steps))
                steps=all_late[3];changes=[stop!=len(B[idx].page.positions) for side,idx,stop in steps]
                counter['reanchored_with_a_clip']+=any(changes);counter['reanchored_with_late_only_two_pages']+=len(steps)>1
                if old and any(changes) and len(steps)>1 and 'splice' not in examples:examples['splice']=dict(common,A=0,B=len(B),Steps=steps)
                if old and any(changes) and 'clip' not in examples:examples['clip']=dict(common,A=0,B=len(B),Steps=steps)
                if old and oldroot!=roots[j,key] and warm[0]==0 and 'warm' not in examples:examples['warm']=dict(common,A=warm[1],B=warm[2],Steps=warm[3]);details['warm']=[old_fee,len(full),named_bytes(active),*warm[:3]]
                if key=='github.com/kubernetes/kubernetes' and CUTS[i]==65536 and CUTS[j]==262144 and label=='recent':
                    go= gateway(old,e,oldroot);gn=gateway(ps,CUTS[j],roots[j,key]);co,po=prove_count(go);cn,pn=prove_count(gn)
                    verify_count(oldroot,0,e,co,po);verify_count(roots[j,key],0,CUTS[j],cn,pn)
                    late_tree=tree.at(cn);link=consistency_path(late_tree,co);bound=inclusion_path(late_tree,co)
                    verify_consistency(co,cn,oldroot,late_tree.root,link);verify_inclusion(cn,co,leaf(ps[co]),late_tree.root,bound)
                    cp=go.prove(low,high,False);require(verify_positions(oldroot,0,e,low,high,False,cp)==gold,'invalid direct compact original control')
                    witness=[co,count_wire(po),cn,count_wire(pn),list(link),ps[co],list(bound)]
                    compressed=zstandard.ZstdCompressor(level=9,dict_data=zstandard.ZstdCompressionDict(b''.join(m.body for m in active),dict_type=zstandard.DICT_TYPE_RAWCONTENT)).compress(full)
                    details['kubernetes']={'key':key,'old':e,'new':CUTS[j],'low':low,'high':high,'hits':gold,'signed_keys_bytes':[key_sizes[i,key],key_sizes[j,key]],
                        'old_default_pages_bytes':old_fee,'smallest_one_honest_native_old_page':len(full),'direct_compact_old_custom_cbor':len(encode([cp.before,cp.hits,cp.after,cp.hidden,cp.ops])),
                        'new_first_page_prepaid_bytes':named_bytes(active),'cold_portable_bytes':cold[0],'warm_portable_bytes':warm[0],'all_late_new_only_bytes':late[0],
                        'warm_zstd9_dictionary_compressed_best_single_old_page':len(compressed),'honest_binary_old':len(bin_old),'zstd9_dictionary_binary_old':len(compressors[j].compress(bin_old)),'public_seam_last':[len(residual(seam,old,tree,e,low,t)[0]) for t in (None,dictionary)],'old_and_new_counts':[co,cn],
                        'structural_count_proof_cbor':[len(encode([co,count_wire(po)])),len(encode([cn,count_wire(pn)]))],
                        'value_prefix_consistency_words':len(link),'first_append_rank_words':len(bound),'ordinary_known_count_relation_cbor':len(encode([co,cn,link,ps[co],bound])),
                        'ordinary_structural_count_relation_cbor':len(encode(witness)),'full_native_page_enumerations_for_counts':[named_bytes(A),named_bytes(B)]}
    output=AREA/'jobs.json';output.write_text(json.dumps(plans,separators=(',',':')));(AREA/'pins').write_text(json.dumps(pins));args=[native,(DATA/(PREFIX+'operator.pub')).resolve(),(AREA/'pins').resolve(),(DATA/(PREFIX+'responses.json')).resolve()]
    with TemporaryDirectory() as fresh,output.open('rb') as stream:
        result=run(args,stdin=stream,cwd=fresh,capture_output=True);require(result.returncode==0,result.stderr.decode()[:1400]);counts=json.loads(result.stdout)
        rejects=0
        def reject(plan):
            test=run(args,input=json.dumps([plan]).encode(),cwd=fresh,capture_output=True);require(test.returncode!=0,'altered old-scope certificate was accepted')
        q=examples['clip'];bad=dict(q,Steps=[s.copy() for s in q['Steps']]);which=next(s for s in bad['Steps'] if s[2]!=len(pages[q['New'],q['Key']][s[1]].page.positions));which[2]=len(pages[q['New'],q['Key']][which[1]].page.positions);reject(bad);rejects+=1
        reject(dict(q,B=0));rejects+=1
        if 'splice' in examples:reject(dict(examples['splice'],Steps=examples['splice']['Steps'][:-1]));rejects+=1
        reject(dict(q,Hi=CUTS[q['Old']]+1));rejects+=1
        explicit=next(v for v in plans if v.get('Seam') and not v.get('Dictionary') and v['Residual'])
        reject(dict(explicit,Residual=''));rejects+=1
        implicit=next(v for v in plans if v.get('Seam') and v.get('Dictionary') and not v['Residual'])
        reject(dict(implicit,Dictionary=False));rejects+=1
    report=dict(cuts=CUTS,keys=len(keys),date_key_pairs=qualified_pairs,public_ordinal_hash_precompute=used,public_ordinal_targets=target_count,ordinal_scan_cap=limit,scopes='both registered keys under their exact native heads; mapping semantics trusted only for the old result',
                counters={k:dict(v) for k,v in cohorts.items()},detached_native=counts,rejected=rejects,examples=examples,price_examples=details,exact_indexed_work=dict(index_work))
    (AREA/'report.json').write_text(json.dumps(report,indent=2)+'\n');print('detached native',counts,'rejected',rejects,'price sample',details['kubernetes'],flush=True)



if __name__=='__main__':experiment()
