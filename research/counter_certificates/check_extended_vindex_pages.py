"""Exercise authentic multi-page VIndex projections at eight releases of a single signed Go prefix."""

from base64 import b64decode,b64encode
from bisect import bisect_right,bisect_left
from collections import defaultdict
from hashlib import sha256
from itertools import combinations,product
import json
import os
from shutil import copyfile,which
from pathlib import Path
from subprocess import run
from tempfile import TemporaryDirectory

from check_shared_window_genesis import config
from check_vindex_numeric_windows import build,select
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from packed_digit_runs import require
from rank_page_cover import Directory
from rfc_catalog_query import consistency_path,verify_consistency,inclusion_path,verify_inclusion
from vindex_cold_windows import authenticate_raw,raw_frontier
from vindex_external_audit import ExternalAudit, verify_lookup
from vindex_history import Page, fold
from vindex_numeric_windows import numeric_endpoint
from vindex_page_cover import minimum,named_price,offers
from vindex_signed_extension import AREA,CUTS,LIMIT,fetch,positions,signed_corpus


def targets(events):
    bykey={k.decode('ascii'):ps for k,ps in events.items()}
    req,names=select(bykey,(LIMIT//2,LIMIT))
    frequent=sorted(bykey,key=lambda k:(-len(bykey[k]),k))
    populated=[k for k in frequent if all(any(s<=p<s+65536 for p in bykey[k]) for s in range(0,LIMIT,65536))]
    require(len(populated)>=3,'not enough keys living through four stock chunks')
    names=sorted(set(names+populated[:4]))
    return bykey,req,names


def assemble(raw,rows,events,names,prefix=''):
    binary=build(AREA/'upstream-build')
    with TemporaryDirectory(dir=AREA) as archive:
        db=ExternalAudit(archive)
        try:
            ordered=((k,bisect_right(CUTS,p)+1,p) for k in sorted(events) for p in events[k])
            db.build(ordered,len(CUTS))
            start=0;frames=[];refs=[]
            for index,cut in enumerate(CUTS,1):
                _,root=db.root(index)
                queries=[];lookups={}
                for text in names:
                    k=text.encode('ascii');other=numeric_endpoint(db,index,k)
                    require(other is not None,'unexpected empty genuine map')
                    val,proof,_=db.lookup(index,k);verify_lookup(root,k,val,proof)
                    lookups[text]=[val.hex() if val is not None else None,sha256(proof).hexdigest()]
                    queries.append(dict(Key=text,Endpoint=other.decode('ascii'),Windows=True))
                frames.append(dict(Rows=[b64encode(b).decode('ascii') for b in rows[start:cut]],
                                   Queries=queries,Map=root.hex(),Raw=raw.at(cut).root.hex()))
                refs.append(dict(size=cut,map=root.hex(),lookups=lookups));start=cut
            (AREA/(prefix+'independent.json')).write_text(json.dumps(refs))
        finally:
            db.close()
    manifest=AREA/(prefix+'upstream-input.json')
    with manifest.open('w') as f:json.dump(dict(Origin='sum.golang.org',Frames=frames),f,separators=(',',':'))
    del frames
    # The original Go writer checks the two SHA roots on each reported head,
    # verifies every dated /keys body, every /values response and NextPage,
    # and rejects a changed expected root for every real page.
    with TemporaryDirectory(dir=AREA) as d,manifest.open('rb') as src,(AREA/(prefix+'responses.part')).open('wb') as dst,(AREA/(prefix+'upstream.log')).open('wb') as log:
        run([binary,config('go')[3],d],stdin=src,stdout=dst,stderr=log,check=True,
            env=dict(os.environ,VINDEX_TEST_OUTPUT_VKEY=str((AREA/(prefix+'operator.pub')).resolve())))
    (AREA/(prefix+'responses.part')).replace(AREA/(prefix+'responses.json'))


def traces(raw,names,bykey,prefix=''):
    items={k:[] for k in names};items_raw={k:[] for k in names};stats={};states=Directory(TreeHash,True)
    refs=json.loads((AREA/(prefix+'independent.json')).read_bytes());returned=json.loads((AREA/(prefix+'responses.json')).read_bytes())
    for i,(cut,entry,ref) in enumerate(zip(CUTS,returned,refs,strict=True),1):
        require(cut==entry['Size']==ref['size'] and entry['Map']==ref['map'] and entry['Raw']==raw.at(cut).root.hex(), 'different independent native release')
        header=None
        for key in names:
            item=entry['Windows'][key];root,proof_sha=ref['lookups'][key];expected=bytes.fromhex(root) if root is not None else None
            packet=b64decode(item['Keys'],validate=True);section,binding=packet.split(b'\n\n',1)
            proof_line=section.splitlines()[1];proof=b'' if proof_line==b'proof' else b64decode(proof_line.removeprefix(b'proof '),validate=True)
            require(sha256(proof).hexdigest()==proof_sha,'different native point wire')
            head=binding.split(b'\n\n',1);fields=head[0].splitlines();require(fields[0]==b'c2sp.org/tlog-proof@v1' and fields[2]==f'index {i-1}'.encode(),'unexpected output index')
            state=b64decode(fields[1].removeprefix(b'extra '),validate=True)
            require(header is None or header==(state,head[1]),'two output checkpoints at one date');header=(state,head[1])
            pages=[];decoded=[];cursor=cut
            for encoded in item['Pages'] or []:
                body=b64decode(encoded,validate=True);p=Page.parse(body,0,cursor)
                require(expected==fold(p.frontier(p.end)[0]),'page is not rooted in the independently reconstructed source')
                expected=fold(p.peaks) if p.preceding else None
                cursor=p.positions[0];pages.append((body,cursor));decoded.append(p)
            require(expected is None,'missing older native page')
            whole=[p for page in reversed(decoded) for p in page.positions]
            require(whole==[p for p in bykey.get(key,[]) if p<cut], 'incomplete true original-key history')
            items[key].append((cut,packet,pages));items_raw[key].append(decoded)
            stats.setdefault(key,[]).append(dict(pages=len(pages),returned=len(whole),actual_next_page=sum(p.preceding>0 for p in decoded),
                                                  keys_bytes=len(packet),values_bytes=[len(b) for b,_ in pages],
                                                  cursors=[p.positions[0] for p in decoded],ranks=[p.preceding for p in decoded]))
        state,cp=header;states.append_leaf(TreeHash.leaf(state));lines=cp.splitlines()
        require(int(lines[1])==i and b64decode(lines[2],validate=True)==states.root(),'wrong actual signed output chronology')
    require(max(v['pages'] for rows in stats.values() for v in rows)>=2,'no genuine stock backward pagination')
    return items,items_raw,stats,states


def detached(prefix,raw):
    builddir=AREA/'upstream-build'
    if not (builddir/'go.mod').exists():build(builddir)
    project=builddir/'offline';project.mkdir(exist_ok=True,parents=True)
    copyfile(Path(__file__).with_name('vindex_multipage_reverify.go.in'),project/'main.go')
    cached=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.27.4.linux-amd64/bin/go'
    go=cached if cached.exists() else which('go') or '/usr/local/go/bin/go'
    binary=(AREA/'offline-native').resolve()
    run([go,'build','-mod=mod','-p','3','-o',binary,'./offline'],cwd=builddir,check=True)
    pub=(AREA/(prefix+'operator.pub')).resolve();src=AREA/(prefix+'responses.json')
    refs=json.loads((AREA/(prefix+'independent.json')).read_bytes())
    with TemporaryDirectory() as fresh:
        pins=Path(fresh)/'replayed-scopes.json'
        pins.write_text(json.dumps([dict(Size=n,Raw=raw.at(n).root.hex(),Map=r['map']) for n,r in zip(CUTS,refs,strict=True)]))
        with src.open('rb') as stream:
            got=run([binary,pub,pins],stdin=stream,capture_output=True,cwd=fresh,check=True)
        altered=json.loads(src.read_bytes());row=next(row for v in altered for row in v['Windows'].values() if len(row['Pages'] or [])>1)
        row['Pages'].pop();rejected=run([binary,pub,pins],input=json.dumps(altered).encode(),capture_output=True,cwd=fresh)
        require(rejected.returncode!=0,'detached verifier accepted a missing earlier page')
        return json.loads(got.stdout)


def intervals_cover(selected,low,high,whole):
    if low==high:return True
    if whole:return any(a<=low and high<=b for a,b in selected)
    stop=low
    for a,b in sorted(selected):
        if a<=stop:stop=max(stop,b)
        if stop>=high:return True
    return False


def solve(requests,allowed,state,parsed,bykey,whole):
    plans={};cost=0;read=set();hits_all=[];paid_keys=paid_pages=0
    groups=defaultdict(list)
    for key,a,b in requests:groups[key].append((a,b))
    for key,windows in groups.items():
        candidates=[o for o in offers(state[key]) if o.view in allowed]
        if any(not any((lo==hi or hi<=o.high) for o in candidates) for lo,hi in windows):return None
        value, chosen=minimum(windows,candidates,whole=whole)
        require(value==named_price(state[key],chosen),'interval optimum differs from cached requests')
        ranges=[];seen=set();logical=[];key_objects=set();page_objects=set()
        for o in chosen:
            read.add(o.view);cut,body,chain=state[key][o.view];key_objects.add(body)
            page_objects.update(b for b,_ in chain[:o.pages]);used=parsed[key][o.view][:o.pages]
            low=(0 if not used or used[-1].preceding==0 else used[-1].positions[0])
            require(o.low==low and o.high==cut,'selector inferred a different raw coverage from the actual verified pages')
            ranges.append((low,cut));logical.append([cut,o.pages,low]);seen.update(p for pg in used for p in pg.positions)
        for lo,hi in windows:
            require(intervals_cover(ranges,lo,hi,whole),'selected pages do not cover the caller range')
            hits=sorted(p for p in seen if lo<=p<hi)
            require(hits==[p for p in bykey.get(key,[]) if lo<=p<hi], 'selected physical pages changed original answers')
            hits_all.extend(hits)
        plans[key]=logical;paid_keys+=sum(map(len,key_objects));paid_pages+=sum(map(len,page_objects));cost+=value
    require(cost==paid_keys+paid_pages,'named fees mismatch')
    return dict(cost=cost,views=sorted(read),keys_bytes=paid_keys,pages_bytes=paid_pages,plans=plans),sorted(set(hits_all))


def attachment(plan,positions,requests,rows,raw,signed,path,output):
    used=plan['views'];dates={hi for _,_,hi in requests}|{CUTS[i] for i in used};bodies=[rows[p] for p in positions];words=[]
    full=raw.at(LIMIT)
    def hidden(a,n):
        v=full.subroot(a,n);words.append(v);return v
    got=raw_frontier(LIMIT,dates,positions,bodies,hidden)
    recovered=iter(words);checked=raw_frontier(LIMIT,dates,positions,bodies,lambda a,n:next(recovered,None))
    require(next(recovered,None) is None and checked==got and all(v==raw.at(s).root for s,v in checked.items()),'cold raw union does not recover each designated pin')
    sig=[signed,[list(path)]];authenticate_raw('go',LIMIT,got[LIMIT],sig,config('go')[-1]);chain=[]
    for i,j in zip(used,used[1:]):
        later=output.at(j+1);p=consistency_path(later,i+1);verify_consistency(i+1,j+1,output.at(i+1).root,later.root,p);chain.append(list(p))
    return dict(unique_raws=len(bodies),original_payload_bytes=sum(map(len,bodies)),original_multiproof_words=len(words),official_signed_note_bytes=len(signed),
                to_official_head_words=len(path),native_output_consistency_words=sum(map(len,chain)),
                attachments_cbor_bytes=len(encode([sig,bodies,words,chain])),note='Uncompressed raw response plus separately transmitted inter-output consistency paths; preconfigured source public keys and requests are external.')


def default_count(ps,cut):
    # At this maximum input horizon there are at most four nonempty raw
    # chunks, below the production cap of sixteen seeks. The stock DB returns
    # whole matching chunks until at least 100 positions have accumulated.
    pages=total=0
    for start in reversed(range(0,cut,65536)):
        total+=bisect_left(ps,min(cut,start+65536))-bisect_left(ps,start)
        if total>=100:
            pages+=1;total=0
    return pages+int(total>0)


def merge_ranges(selected):
    out=[]
    for a,b in sorted((o.low,o.high) for o in selected if o is not None):
        if out and a<=out[-1][1]:out[-1]=(out[-1][0],max(b,out[-1][1]))
        else:out.append((a,b))
    return tuple(out)


def hardest_request(states):
    # If S is a cheapest split plan for any requested family, requiring whole
    # connected components of union(S) preserves that split price and can only
    # increase the whole price. Each state needs at most one nested prefix.
    items=offers(states);choices=[[None]+[o for o in items if o.view==v] for v in range(len(states))]
    frontiers={merge_ranges(row) for row in product(*choices)};frontiers.discard(())
    advantage=positive=0;example=None
    for windows in sorted(frontiers):
        split,sp=minimum(windows,items,whole=False);whole,wh=minimum(windows,items,whole=True)
        require(split<=whole and named_price(states,sp)==split and named_price(states,wh)==whole,'wrong full/split component cost')
        if split<whole:
            positive+=1
            if whole-split>advantage:
                advantage=whole-split;example=dict(windows=windows,whole=whole,split=split,
                    split_views=[[CUTS[o.view],o.pages] for o in sp],whole_views=[[CUTS[o.view],o.pages] for o in wh])
    return dict(components_tested=len(frontiers),strict=positive,max_gain=advantage,example=example)


def posting_transition(states,bykey,parsed):
    # A separate optional transport between genuine per-key RFC roots. This
    # checks the independently known honest counts and next-rank boundary.
    # An opaque native page alone need not certify the claimed numeric count.
    key='github.com/kubernetes/kubernetes';a=CUTS.index(65536);z=len(CUTS)-1
    ps=bykey[key];old=bisect_left(ps,CUTS[a]);new=bisect_left(ps,CUTS[z]);tree=Directory(TreeHash,True)
    for p in ps:tree.append_leaf(TreeHash.leaf(p.to_bytes(8,'big')))
    old_root=tree.at(old).root;new_tree=tree.at(new);new_root=new_tree.root
    older,newer=parsed[key][a][0],parsed[key][z][0]
    require(older.end==old and newer.end==new and fold(older.frontier(old)[0])==old_root and
            fold(newer.frontier(new)[0])==new_root,'independently known count disagrees with this genuine page')
    relation=consistency_path(new_tree,old);boundary=inclusion_path(new_tree,old)
    verify_consistency(old,new,old_root,new_root,relation)
    verify_inclusion(new,old,TreeHash.leaf(ps[old].to_bytes(8,'big')),new_root,boundary)
    require(ps[old-1]<CUTS[a]<=ps[old],'wrong first appended position')
    old_page=states[key][a][2][0][0];new_page=states[key][z][2][0][0]
    return dict(key=key,old_size=CUTS[a],new_size=CUTS[z],old_postings=old,new_postings=new,last_old=ps[old-1],first_new=ps[old],
                count_scope='old and new numeric counts known from the full source replay',old_page_bytes=len(old_page),new_page_bytes=len(new_page),per_key_consistency_words=len(relation),
                next_rank_inclusion_words=len(boundary),count_pages_and_relation_cbor_bytes=len(encode([old_page,new_page,relation,ps[old],boundary])))


def assays():
    fetch();rows,raw,signed,path,provenance=signed_corpus();ev=positions(rows,raw);bykey,base,names=targets(ev)
    serials={k:[default_count(ps,n) for n in CUTS] for k,ps in bykey.items()}
    potential=sorted(k for k,counts in serials.items() if max(counts)>1)
    audit_names=sorted(set(names).union(potential));prefix='all-multi-'
    if not (AREA/(prefix+'responses.json')).exists() or not (AREA/(prefix+'operator.pub')).exists():assemble(raw,rows,ev,audit_names,prefix)
    verified_counts=detached(prefix,raw)
    states,parsed,stats,output=traces(raw,audit_names,bykey,prefix)
    for name in audit_names:
        expected=serials.get(name,[0]*len(CUTS))
        require([v['pages'] for v in stats[name]]==expected,'production pagination and source-chunk census differ')
    windows=[(w.key,w.lo,w.hi) for w in base]
    calendar=[(k,max(0,n-256),n) for n in CUTS for k in names]
    rotation=[(k,n-256,n) for k,n in zip(names,CUTS,strict=True)]
    occurrence=[]
    for k,_,n in rotation:
        ps=bykey.get(k,[]);j=bisect_left(ps,n)
        occurrence.append((k,ps[j-1] if j else max(0,n-256),n))
    results={};cells={}
    for cohort,questions in [('seven',windows),('narrow-at-each-issue',calendar),('different-key-at-each-issue',rotation),('last-real-occurrence-at-each-issue',occurrence)]:
        for whole in (True,False):
            label=cohort+('/whole' if whole else '/split');answers={};last=len(CUTS)-1;early=CUTS.index(LIMIT//2)
            pairs=list(combinations(range(len(CUTS)),2));candidates={'all':range(len(CUTS)),'last':[last],'reference-two':[early,last]}
            prev=None
            for pair in pairs:
                sol=solve(questions,pair,states,parsed,bykey,whole)
                if sol is not None and (prev is None or sol[0]['cost']<prev[0]):prev=(sol[0]['cost'],pair)
            require(prev is not None,'no pair served cohort');candidates['best-two']=prev[1]
            for name,allowed in candidates.items():
                result,hits=solve(questions,allowed,states,parsed,bykey,whole)
                result['attachments']=attachment(result,hits,questions,rows,raw,signed,path,output)
                result['views']=[CUTS[i] for i in result['views']];result['permitted']=[CUTS[i] for i in allowed];answers[name]=result
            results[label]=answers;print(label,{k:p['cost'] for k,p in answers.items()},flush=True)
    # Independently look for a strict split/whole separation on actual narrow
    # and crossing windows, including both sides of every purchased boundary.
    for key in names:
        options=offers(states[key]);points=sorted({x for o in options for v in (o.low,o.high) for x in (v-1,v,v+1) if 0<=x<=LIMIT});strict=0;best=None;count=0
        for lo,hi in combinations(points,2):
            count+=1;full=min(o.cost for o in options if o.low<=lo and hi<=o.high)
            split,which=minimum([(lo,hi)],options,whole=False);require(named_price(states[key],which)==split<=full,'broken native single-range price')
            if split<full:
                strict+=1
                if best is None or best[0]<full-split:best=[full-split,lo,hi,full,split,[[CUTS[o.view],o.pages] for o in which]]
        cells[key]=dict(tested=count,strict=strict,best=best)
    family={k:hardest_request(states[k]) for k in potential}
    result=dict(cuts=CUTS,default_source_chunk=65536,production_page_target=100,source=provenance,mapper_policy_sha256=config('go')[1].policy.hex(),
                distinct_keys=len(bykey),total_occurrences=sum(map(len,bykey.values())),accounts='genuine signed original SumDB; local logged VIndex map checkpoints verified by pinned upstream client',
                detached_verified_keys_pages_next=verified_counts,workload_names=names,native_audit_name_count=len(audit_names),all_potential_native_multipage_keys=len(potential),
                optional_posting_transition=posting_transition(states,bykey,parsed),exhaustive_families=family,all_other_keys_nested_from_zero=len(bykey)-len(potential),
                native_pages=stats,single_window_grid=cells,results=results)
    (AREA/'report.json').write_text(json.dumps(result,indent=2)+'\n')
    print('max genuine pages',max(r['pages'] for rs in stats.values() for r in rs),'grid strict',sum(c['strict'] for c in cells.values()),'families',sum(c['components_tested'] for c in family.values()),'largest certified gap',max((c['max_gain'] for c in family.values()),default=0),flush=True)


if __name__=='__main__':assays()
