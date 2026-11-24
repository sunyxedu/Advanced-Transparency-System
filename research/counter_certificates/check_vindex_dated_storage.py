"""Materialize and verify dated native VIndex archives, including packed and block-coded pointer comparators."""

from base64 import b64decode
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack
from subprocess import run
from tempfile import TemporaryDirectory
from time import process_time
from types import SimpleNamespace

from check_shared_window_genesis import config
from ct_cold_disclosure import TreeHash,visit
import external_prefix_caps as caps
from packed_digit_runs import require
from rfc_catalog_query import consistency_path
from vindex_cold_windows import authenticate_raw,raw_signature
from vindex_dated_plan import NativePlan
from vindex_dated_storage import Archive,write_common,write_map
import vindex_calendar_lca as calendar
from vindex_external_audit import ExternalAudit,SourceValues,verify_lookup
from vindex_history import Page,fold,verify_at_checkpoint,verify_positions
from vindex_signed_extension import AREA as LONG,CUTS,signed_corpus


AREA=Path('tmp/dated-native-navigation-2026-11-24')
OLD=Path('tmp/trillian-external-audit-2026-11-23')
LARGE=Path('tmp/vindex-stateless-map-2026-11-24/native')
MODES=('direct','block','rank','rank-local','calendar')


def reader(folder,source,mode,*,leaf_hashes=True,**kwargs):
    if mode=='calendar':
        return calendar.Archive(folder,source,leaf_hashes=leaf_hashes,**kwargs)
    return Archive(folder,source,mode,leaf_hashes=leaf_hashes,**kwargs)


def prepare(name):
    source=LARGE if name=='go262144' else OLD/name/'dated'
    folder=AREA/name
    folder.mkdir(parents=True,exist_ok=True)
    p=NativePlan(source)
    common=write_common(p,folder/'common')
    reduced=write_common(p,folder/'calendar-common',calendar=True)
    stats={}
    for mode in MODES:
        for precomputed in (True,False):
            variant=mode+('' if precomputed else '-derived')
            if mode=='calendar':
                stats[variant]=calendar.write(p,folder/variant,leaf_hashes=precomputed)
            else:
                stats[variant]=write_map(p,folder/variant,mode,leaf_hashes=precomputed)
            a=reader(folder,source,mode,leaf_hashes=precomputed,mapped=True,meter=False)
            if mode=='calendar':
                if precomputed:
                    a.verify_source_links(p)
            else:
                require(all(a._children(i)==pair for i,pair in enumerate(p.pairs)),'incorrect true historical child version')
            require(all(a.root(i)==h for i,h in enumerate(p.roots)),'different historical map root')
            a.close()
    old={f.name:f.stat().st_size for f in source.iterdir() if f.is_file()}
    J,G,D=p.branch_rows,len(p.counts),len(p.key_offsets)
    require(sum(old.values())==66*(J+G)+8*(1+p.epochs)+sum(old[k] for k in ('keys','values','positions','perfect')),
            'unexpected fields in retained original index')
    result=dict(J=J,G=G,D=D,E=p.epochs,original=old,common=common,calendar_common=reduced,maps=stats,root_only=len(p.root_only),
        structural_sites=2*D-1 if D else 0,subsequent_attachments=p.superseded_edges,
        change_pattern={str(v):n for v,n in p.changes.items()},aliased_perfect_values=G-len(p.other_values),
        map_roots_fingerprint=p.identity.hex(),source_directory=str(source))
    (folder/'storage.json').write_text(json.dumps(result,indent=2)+'\n')
    print(name,'child section',{k:stats[k]['children'] for k in MODES if k!='calendar'},flush=True)
    return source,folder,p,result


def _original_frame_file(rows,path):
    with (path/'raw.frames').open('wb') as f:
        for data in rows:
            f.write(pack('>I',len(data)))
            f.write(data)
    source=SourceValues(path)
    offset=0
    try:
        for data in rows:
            source.append(offset,TreeHash.leaf(data))
            offset+=4+len(data)
        for f in source.files.values():
            f.flush()
        return source.root()
    finally:
        source.close()


def corpus(name,folder):
    if name!='go262144':
        area=OLD/name
        dates=[0,*json.loads((area/'calendar').read_bytes())]
        case='go' if name.startswith('go') else 'sabre' if name.startswith('sabre') else 'argon'
        source=json.loads((area/'signed').read_bytes())
        roots=tuple(bytes.fromhex(v) for v in (area/'raw.roots').read_text().splitlines())
        signed_size=authenticate_raw(case,dates[-1],roots[-1],raw_signature(case,source),config('go')[-1])
        stock=[json.loads(line) for line in (area/'upstream.jsonl').read_text().splitlines()]
        gold=[json.loads(line) for line in (area/'expected').read_text().splitlines()]
        cases=[]
        maps=[]
        for e,(d,head,known,h) in enumerate(zip(dates,stock,gold,roots,strict=True)):
            require(head['End']==d and head['Raw']==known['raw']==h.hex(),'unrelated original input state')
            maps.append(bytes.fromhex(head['Map']))
            for record,q in zip(head['Queries'],known['questions'],strict=True):
                require(record['Key']==q['key'],'different old issuer query')
                cases.append((e,q['key'].encode(),bytes.fromhex(record['Value']) if record['Found'] else None,
                              b64decode(record['Proof'] or '',validate=True),q))
        authority=dict(kind='externally signed raw and locally independently replayed canonical maps',
                       external_signature_bundle_json_bytes=(area/'signed').stat().st_size,
                       installed_calendar_bytes=(area/'calendar').stat().st_size)
        return area,signed_size,dates,roots,maps,cases,authority
    rows,tree,signed,consistency,proof=signed_corpus()
    raw_area=folder/'source'
    raw_area.mkdir(exist_ok=True)
    require(_original_frame_file(rows,raw_area)==tree.root(),'different uniformly priced source store')
    dates=[0,*CUTS]
    roots=[tree.at(t).root for t in dates]
    parents=json.loads((LONG/'all-multi-independent.json').read_bytes())
    records=json.loads((LONG/'all-multi-responses.json').read_bytes())
    maps=[TreeHash.empty]
    cases=[]
    with TemporaryDirectory() as td:
        path=Path(td)/'scopes.json'
        path.write_text(json.dumps([dict(Size=n,Raw=roots[i].hex(),Map=r['map']) for i,(n,r) in enumerate(zip(CUTS,parents,strict=True),1)]))
        with (LONG/'all-multi-responses.json').open('rb') as f:
            checked=run([(LONG/'offline-native').resolve(),(LONG/'all-multi-operator.pub').resolve(),path],stdin=f,check=True,
                        cwd=td,capture_output=True)
        require(json.loads(checked.stdout)[0]==sum(len(r['Windows']) for r in records),'missing original VIndex signature or proof')
    for e,(n,ref,row) in enumerate(zip(CUTS,parents,records,strict=True),1):
        require(ref['size']==row['Size']==n and ref['map']==row['Map'] and row['Raw']==roots[e].hex(),'unrelated original VIndex state')
        maps.append(bytes.fromhex(ref['map']))
        for j,(key,value) in enumerate(sorted(row['Windows'].items())):
            raw_value,pin=ref['lookups'][key]
            digest=bytes.fromhex(raw_value) if raw_value is not None else None
            first=b64decode(value['Keys'],validate=True).split(b'\n\n',1)[0].splitlines()[1]
            path=b'' if first==b'proof' else b64decode(first.removeprefix(b'proof '),validate=True)
            require(sha256(path).hexdigest()==pin,'wrong stock lookup bytes')
            ps=[]
            at=n
            expected=digest
            for page in value['Pages'] or ():
                x=Page.parse(b64decode(page,validate=True),0,at)
                require(fold(x.frontier(x.end)[0])==expected,'wrong original value page')
                expected=fold(x.peaks) if x.preceding else None
                at=x.positions[0]
                ps.append(x.positions)
            require(expected is None,'incomplete original value history')
            actual=tuple(p for group in reversed(ps) for p in group)
            hi=n-1 if j%3==0 else n
            lo=0 if j%11==0 else max(0,hi-256)
            latest=bool(j%2)
            hits=tuple(p for p in actual if lo<=p<hi)
            if latest:hits=hits[-1:]
            q=dict(key=key,hi=hi,lo=lo,last=latest,hits=hits,raw_pin=tree.at(hi).root.hex(),
                   bodies=sha256(caps.encode([(p,rows[p]) for p in hits])).hexdigest())
            cases.append((e,key.encode(),digest,path,q))
    require(len(signed)>0,'missing trusted Go note')
    receipts=[b64decode(v['Windows']['!!unregistered:numeric-window!!']['Keys'],validate=True) for v in records]
    authority=dict(kind='genuine signed Go input and separately verified local test VIndex output issuer',
                   external_signature_and_consistency_cbor_bytes=len(caps.encode([signed,consistency])),
                   verified_native_release_receipt_bytes=sum(map(len,receipts)),
                   installed_test_issuer_key_bytes=(LONG/'all-multi-operator.pub').stat().st_size)
    return raw_area,proof['signed_size'],dates,roots,maps,cases,authority


def check_window(a,data,v,e,q,dates,raw_roots,rawdb):
    opening=a.window(data,q['lo'],q['hi'],q['last'])
    actual=verify_positions(v,0,dates[e],q['lo'],q['hi'],q['last'],opening)
    require(list(actual)==list(q['hits']),'incorrect witnessed original positions')
    pin=q['hi']
    cut=SimpleNamespace(n=dates[e],subroot=rawdb.subroot)
    cp=consistency_path(cut,pin)
    records=tuple(rawdb.rows(p) for p in actual)
    siblings=[]
    if actual:
        visit(pin,[(p,p+1) for p in actual],lambda s,w:siblings.append(rawdb.subroot(s,w)),lambda _:None,lambda *_:None)
    output=verify_at_checkpoint(v,0,dates[e],raw_roots[e],pin,bytes.fromhex(q['raw_pin']),q['lo'],pin,q['last'],opening,
                                tuple(cp),records,tuple(siblings))
    require(sha256(caps.encode(output)).hexdigest()==q['bodies'],'incorrect original returned-record digest')
    return len(actual)


def check(name):
    source,folder,p,storage=prepare(name)
    raw_area,signed,dates,roots,maps,cases,authority=corpus(name,folder)
    require(maps==p.roots,'different stock native chronology')
    db=ExternalAudit(source,existing=True)
    rawdb=SourceValues(raw_area,existing=True)
    answers=[]
    try:
        for e,key,want,native,q in cases:
            val,path,data=db.lookup(e,key)
            require((val,path)==(want,native),'existing path-copy archive disagrees with stock VIndex')
            answers.append(data)
        result={}
        for mode in MODES:
            for precomputed in (True,False):
                a=reader(folder,source,mode,leaf_hashes=precomputed)
                stats=Counter()
                try:
                    for (e,key,want,original,q),data in zip(cases,answers,strict=True):
                        a.reset()
                        val,path,ref=a.lookup(e,key)
                        require(a.cut_reads==1 and (val,path,ref)==(want,original,data),'wrong stock wire, posting locator or root access count')
                        verify_lookup(maps[e],key,val,path)
                        k,sz,pg=a.reads()
                        stats.update(lookups=1,present=val is not None,logical_reads=k,requested_bytes=sz,unique_4k_pages=pg,
                                     new_leaf_hashes=a.hash_calls,wire_bytes=len(path))
                        stats['max_pages']=max(stats['max_pages'],pg)
                        if mode=='rank' and precomputed:
                            stats['raw_occurrences']+=check_window(a,ref,val,e,q,dates,roots,rawdb)
                finally:a.close()
                result[mode+('' if precomputed else '-derived')]=dict(stats)
    finally:
        db.close()
        rawdb.close()
    common=sum(storage['common'].values())
    content=sum(storage['original'][k] for k in ('keys','positions','perfect'))
    raw_data={k:(raw_area/k).stat().st_size for k in ('raw.frames','raw.offsets','raw.perfect')}
    service={k:sum((storage['calendar_common'] if k.startswith('calendar') else storage['common']).values())+
               content+sum(v.values()) for k,v in storage['maps'].items()}
    out=dict(source_size=dates[-1],signed_size=signed,epochs=len(dates)-1,requests=len(cases),results=result,raw_data=raw_data,
             authority=authority,
             shared_metadata_bytes=common,shared_names_postings_bytes=content,native_and_postings_bytes=service,
             full_with_original_raw={k:v+sum(raw_data.values()) for k,v in service.items()},
             map_root_sha256=sha256(b''.join(maps)).hexdigest())
    (folder/'verified.json').write_text(json.dumps(out,indent=2)+'\n')
    print(name,len(cases),service,flush=True)


if __name__=='__main__':
    import sys
    check(sys.argv[1])
