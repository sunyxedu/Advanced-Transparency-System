"""Price the detached stock frequency receipt, existing indexes and original replay on identical signed queries."""

from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import perf_counter

from build_ordered_catalog_cut_source import AREA as CUT
from check_frequency_bank_source import detached,evidence,saved
from check_ordered_catalog_source import AREA as ORDERED
from ct_semantic_index import verified_journal
from external_prefix_caps import decode,encode
import frequency_bank_source as source
from multihead_repair_receiver import best_transport
from ordered_catalog_cold_crossover import unpack
from packed_digit_runs import require
from vindex_external_audit import SourceValues


HERE=Path(__file__).resolve().parent
ROOT=source.AREA/'sabre464'
GROUPED=CUT/'sabre464'/'crossover'
ORIGINAL=ORDERED/'sabre464'/'crossover'
OUT=ROOT/'crossover'


def verify_in_child(arm,query,packet,want):
    if arm=='frequency':
        cmd=[sys.executable,HERE/'frequency_bank_source.py','sabre',query,'--transport']
    elif arm in ('cut','legacy'):
        cmd=[sys.executable,HERE/'check_cut_catalog_crossover.py','read','sabre',arm,query]
    else:
        cmd=[sys.executable,HERE/'check_ordered_catalog_crossover.py','--read','sabre',query]
    start=perf_counter()
    result=subprocess.run(cmd,input=packet,capture_output=True)
    seconds=perf_counter()-start
    require(result.returncode==0,'independent '+arm+' verifier failed '+result.stderr.decode(errors='replace')[-550:])
    received=decode(result.stdout)
    if arm=='frequency':
        require(len(received[1])==1,'unexpected answered query count')
        received=[received[0],received[1][0]]
    require(received==want,'different original time, signature link or returned raw records')
    return seconds


def factor(obj,cache):
    tag,receipt,*left=obj
    key=sha256(receipt).hexdigest()
    if key not in cache:
        cache[key]=best_transport(receipt)
    paid,rc=cache[key]
    marginal,codec=best_transport([tag,*left])
    separate=b'OZs1'+len(paid).to_bytes(4,'big')+paid+marginal
    return separate,dict(receipt_bytes=len(receipt),receipt_sha256=key,compressed_receipt=len(paid),
                         receipt_codec=rc,selected_suffix_bytes=len(marginal)+8,suffix_codec=codec,
                         separate_bytes=len(separate))


def frozen():
    manifest=json.loads((ROOT/'preproof-freeze.json').read_bytes())
    rows=(ROOT/'break-even.json').read_bytes()
    require(sha256(rows).hexdigest()==manifest['screen']['sha256'] and
            sha256((ROOT/'input').read_bytes()).hexdigest()==manifest['input']['sha256'] and
            sha256((ROOT/'journal').read_bytes()).hexdigest()==manifest['journal']['sha256'] and
            not manifest['receipt_existed'] and not manifest['pending_existed'],'changed frozen input, statement or tariffs')
    return {r['label']:r for r in json.loads(rows)}


def historic_overlap(job,journal,receipt):
    small=source.prepare('sabre',16)
    early=source.AREA/'sabre16'/'receipt'
    old=verified_journal(source.HOST,source.IMAGE.read_text().strip(),early)
    require(old==small.expected and old[72:104]!=journal[72:104],'expected two independent original parent journals')
    views,external=source.read_journal(old,small.original.trust,small.original.signed,small.original.notes)
    late_views,later=source.read_journal(journal,job.original.trust,job.original.signed,job.original.notes)
    require(views==late_views[:len(views)] and external==later,'later stock proof changed an already issued authentic frequency view')
    qs,answers,proofs=[],[],[]
    with closing(SourceValues(small.original.archive,existing=True)) as store:
        for e,(n,root,pin) in enumerate(views,1):
            hot=max(sorted(small.original.names),key=lambda k:sum(p<n for p in small.original.names[k]))
            q=[e,n,root,hot,0,n,True,True,pin.fields()]
            opening,hits=evidence(small,store,q[:8])
            qs.append(q);answers.append(hits);proofs.append(opening)
    expected=[external,answers]
    for seal,link in [(early.read_bytes(),small.original.signed),(receipt,job.original.signed)]:
        require(detached('sabre',qs,[b'FQcold01',seal,link,proofs])==expected,'previous native opening fails under another stock seal')
    q=qs[-1].copy()
    q[:3]=[len(late_views),late_views[-1][0],late_views[-1][1]]
    detached('sabre',[q],[b'FQcold01',early.read_bytes(),small.original.signed,[proofs[-1]]],accept=False)
    return dict(old_receipt_sha256=sha256(early.read_bytes()).hexdigest(),later_receipt_sha256=sha256(receipt).hexdigest(),
                independent_original_parent_journal_sha256=[old[72:104].hex(),journal[72:104].hex()],
                identical_prior_native_seals=[v[2].seal('frequency').hex() for v in views],old_openings_cross_checked=len(qs),
                stale_receipt_rejected_for_newer_source=True)


def carry_controls():
    from check_carry_splice_source import assets
    from check_incidence_source import detached as registered
    import incidence_source
    import rolling_carry_catalog
    from detached_graph_read import Trust
    initial=frozen()
    cache={}
    for case,n in [('go',144),('sabre',464)]:
        job=source.prepare(case,n)
        _,_,cfg,*_=assets(case)
        trust=Trust(*cfg[0])
        held=rolling_carry_catalog.state_digest(incidence_source.scope(trust,'frequency'),incidence_source.genesis())
        archive=source.AREA.parent/'registered-incidence-2026-11-25'/(case+str(n))/'frequency'
        previous=json.loads((archive/'report.json').read_bytes())
        require(previous['genuine_carry']==sha256(job.original.parent.read_bytes()).hexdigest(),'unrelated original source receipt')
        views,signed=source.read_journal(job.expected,job.original.trust,job.original.signed,job.original.notes)
        full=[[t,h,p.occurrences,p.fields()] for t,h,p in views]
        reports={}
        for name in ('cuts','build'):
            packet=(archive/(name+'.cold')).read_bytes()
            start=perf_counter()
            seal,_,entries,external=registered(cfg,held,'frequency',packet)
            require(entries==full and external==signed and seal.hex()==previous['final'],
                    'previous original-only reconstruction changed historical pins')
            reports[name]=dict(bytes=len(packet),seconds=perf_counter()-start,issued=len(entries),held=seal.hex(),
                               sha256=sha256(packet).hexdigest())
        hist={}
        if case=='sabre':
            with closing(SourceValues(job.original.archive,existing=True)) as store:
                for label,price in initial.items():
                    q=decode((GROUPED/label/'query').read_bytes())
                    request=[*q,False]
                    _,answers=evidence(job,store,request)
                    packet=(archive/(label+'.cold')).read_bytes()
                    start=perf_counter()
                    _,_,entries,external,hits=registered(cfg,held,'frequency',packet,request)
                    seconds=perf_counter()-start
                    require(entries==full[:q[0]] and external==signed and hits==answers and
                            sha256(encode([external,hits])).hexdigest()==price['answer_sha256'],'wrong original-only first read')
                    _,cost=factor(unpack(packet),cache)
                    hist[label]=dict(**cost,bytes=len(packet),wire_sha256=sha256(packet).hexdigest(),
                                     answer_sha256=price['answer_sha256'],fresh_receiver_wall_s=seconds,
                                     saving_from_whole_compression=cost['separate_bytes']-len(packet),
                                     round_trip_bytes=len(packet)+len(encode(request)),
                                     largest_compressed_frequency_receipt_to_strictly_beat=len(packet)-price['suffix_and_split']-1)
        saved(source.AREA/(case+str(n))/'bare-source-control.json',dict(bare_source=reports,first=hist,actual_signed_size=signed))
        print(case,{k:r['bytes'] for k,r in reports.items()},{k:r['bytes'] for k,r in hist.items()},flush=True)


def run(controls):
    OUT.mkdir(exist_ok=True,parents=True)
    initial=frozen()
    job=source.prepare('sabre',464)
    require((ROOT/'journal').read_bytes()==job.expected,'different executed snapshots')
    cache={}
    if not controls:
        receipt=(ROOT/'receipt').read_bytes()
        journal=verified_journal(source.HOST,source.IMAGE.read_text().strip(),ROOT/'receipt')
        require(journal==job.expected,'missing standalone authority for frequency-bank answers')
        saved(OUT/'historical-overlap.json',historic_overlap(job,journal,receipt))
        baselines=json.loads((OUT/'controls.json').read_bytes())
        same_api=json.loads((ROOT/'bare-source-control.json').read_bytes())['first']
    report={}
    with closing(SourceValues(job.original.archive,existing=True)) as store:
        for label,price in initial.items():
            query=GROUPED/label/'query'
            q=decode(query.read_bytes())
            require(len(query.read_bytes())==price['question_bytes'],'different actual requester framing')
            paths={'cut':GROUPED/label/'cut.wire','legacy':GROUPED/label/'legacy.wire',
                   'raw':ORIGINAL/label/'raw.wire','carry':ORIGINAL/label/'carry.wire','bplus':ORIGINAL/label/'bplus.wire'}
            link=unpack(paths['cut'].read_bytes())[2]
            _,signed=source.read_journal(job.expected,job.original.trust,link,job.original.notes,compact=True)
            opening,hits=evidence(job,store,[*q,False])
            expected=[signed,hits]
            require(sha256(encode(expected)).hexdigest()==price['answer_sha256'],'changed original answer')
            cohort=OUT/label;cohort.mkdir(exist_ok=True)
            if controls:
                arms={}
                for arm,p in paths.items():
                    packet=p.read_bytes()
                    data={'bytes':len(packet),'round_trip_bytes':len(query.read_bytes())+len(packet),
                          'wire_sha256':sha256(packet).hexdigest(),
                          'fresh_receiver_wall_s':verify_in_child(arm,query,packet,expected)}
                    if arm!='raw':
                        _,facts=factor(unpack(packet),cache)
                        require(len(packet)<=facts['separate_bytes'],'available split framing beats archived packet')
                        data.update(facts)
                        data['saving_from_whole_compression']=facts['separate_bytes']-len(packet)
                    arms[arm]=data
                aliases={'raw':'raw','carry':'CARRY','bplus':'B+','legacy':'complete-ordered','cut':'cut-ordered'}
                require(all(arms[k]['bytes']==price['controls'][v] for k,v in aliases.items()),'frozen controls changed')
                report[label]=arms
                continue
            prior=baselines[label]
            require(all(sha256(paths[k].read_bytes()).hexdigest()==arm['wire_sha256'] for k,arm in prior.items()),
                    'previously cold-checked reference packet changed')
            registered=source.AREA.parent/'registered-incidence-2026-11-25'/'sabre464'/'frequency'/(label+'.cold')
            require(sha256(registered.read_bytes()).hexdigest()==same_api[label]['wire_sha256'],'changed projected CARRY control')
            arms={**prior,'carry-full-history':same_api[label]}
            obj=[b'FQcold02',receipt,link,[opening]]
            whole,whole_codec=best_transport(obj)
            separate,facts=factor(obj,cache)
            require(facts['selected_suffix_bytes']==price['suffix_and_split'],'issued query differs from frozen screen')
            decoded={}
            for name,wire in [('whole',whole),('separate',separate)]:
                seconds=verify_in_child('frequency',query,wire,expected)
                decoded[name]=dict(bytes=len(wire),fresh_receiver_wall_s=seconds,wire_sha256=sha256(wire).hexdigest())
                (cohort/(name+'.wire')).write_bytes(wire)
            cost=min(len(whole),len(separate))
            deltas={k:cost-arm['bytes'] for k,arm in arms.items()}
            fixed={k:facts['selected_suffix_bytes']-arm['selected_suffix_bytes']
                   for k,arm in arms.items() if k!='raw'}
            result=dict(**facts,complete_bytes=cost,round_trip_bytes=cost+len(query.read_bytes()),
                        public_query_bytes=len(query.read_bytes()),chosen='whole' if len(whole)<=len(separate) else 'separate',
                        whole_codec=whole_codec,saving_from_whole_compression=len(separate)-cost,
                        checked_transports=decoded,answer_sha256=price['answer_sha256'],original_signed_size=signed,
                        answer_count=len(hits),original_body_bytes=sum(len(b) for _,b in hits),complete_delta=deltas,
                        independent_suffix_delta=fixed,controls=arms)
            report[label]=result
            saved(cohort/'result.json',result)
    require(len(report)==5,'missing original cohort')
    saved(OUT/('controls.json' if controls else 'complete.json'),report)
    print(json.dumps({k:({arm:s['bytes'] for arm,s in d.items()} if controls else
                        (d['complete_bytes'],d['complete_delta'],d['independent_suffix_delta'])) for k,d in report.items()}),flush=True)


if __name__=='__main__':
    require(len(sys.argv)==2 and sys.argv[1] in ('controls','compare','carry'),'expected controls, carry, or compare')
    if sys.argv[1]=='carry':
        carry_controls()
    else:
        run(sys.argv[1]=='controls')
