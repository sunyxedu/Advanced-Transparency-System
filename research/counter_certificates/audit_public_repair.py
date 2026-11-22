"""Assemble matched historical storage, algebra, repairs, authentic old roots and cold controls."""

from hashlib import sha256
import json,subprocess
from pathlib import Path
from prefix_moment_archive import ROOT


def result(p):return json.loads(p.read_bytes())


def audit():
    archive=result(ROOT/'optimal-history.json')
    assert archive['all']['field_words']==46111 and archive['all']['prior_integer_C_words']==53576
    assert archive['all']['C']==7 and archive['actual']['C']==1 and archive['actual']['field_words']==21980
    assert result(ROOT/'row-check.json')['error_erasure_lanes']>=260
    assert result(ROOT/'pooled.json')['math']['partition_oracles']>=108
    out={};receivers=0
    for c,e in (('go',144),('sabre',464)):
        for kind in ('ordinary','grouped'):
            home=ROOT/(c+str(e))/kind
            checked=result(home/'checked.json');fresh=result(home/'isolated.json')
            for mode,v in checked['outputs'].items():
                assert len(v['receivers'])==len(fresh[mode])==12
                common=(home/(mode+'.public')).read_bytes()
                assert v['public_sha256']==sha256(common).hexdigest()
                assert all(x['common']==v['public_sha256'] and x['answer']==sha256((home/'expected').read_bytes()).hexdigest()
                           for x in fresh[mode])
                receivers+=len(fresh[mode])
            out[c+'/'+kind]=dict(questions=checked['asks'],returned=checked['returned'],source_size=checked['external_signed_size'],
                cases={k:(v['sheet_object_bytes'],v['public_bytes']) for k,v in checked['outputs'].items()},
                min_retained_raw_bytes=min(v['original_retained_body_bytes'] for v in checked['outputs']['raw']['receivers']),
                max_retained_raw_bytes=max(v['original_retained_body_bytes'] for v in checked['outputs']['raw']['receivers']),
                blind_payload_words=checked['declared_worst_payload'],observed_payload_words=checked['observed_max_payload'])
    large=ROOT/'large-public';exact=result(large/'exact-generations.json')
    assert exact['source_size']==49152 and exact['erasure_payload_words']==61
    from public_repair_service import unwire
    records={}
    for role in ('ordinary','grouped'):
        packet=(large/(role+'.public')).read_bytes();digest=sha256(packet).hexdigest()
        assert sha256(unwire(packet)[-1]).hexdigest()==exact['exact_public_sheet_sha256']
        cases=[result(large/(role+'-'+str(i)+'.json')) for i in range(3)]
        assert all(v['common_sha256']==digest and v['asks']==44151 and v['returned']==35339 for v in cases)
        isolated=[result(p) for p in large.glob(role+'-detached-*.json')]
        assert isolated and all(x['packet_sha256']==digest and x['sha256']==cases[x['cache']]['answer_digest'] for x in isolated)
        records[role]=dict(count=len(cases),detached=len(isolated),public=len(packet),requests=cases[0]['asks'],
                           outputs=cases[0]['returned'],raw_pins=cases[0]['raw_pins'],native_pins=cases[0]['native_historic_pins'],
                           input_cache_bytes=[v['cache_file_bytes'] for v in cases])
    flint=result(ROOT/'flint-cost.json');assert flint['version'].startswith('Ubuntu FLINT')
    references={}
    for p in [*ROOT.glob('*.json'),*large.glob('*.json'),Path('tmp/paced-moments-2026-11-22/go49152-final.json'),
              Path('tmp/paced-moments-2026-11-22/sabre8192-final.json'),
              Path('tmp/paced-moments-2026-11-22/independent-interval-optimum.json'),
              *Path('tmp/rateless-original-repair-2026-11-22').glob('*/verified.json'),
              *Path('tmp/striped-original-repair-2026-11-22').glob('*/verified.json')]:
        if p.name=='audit.json':continue
        json.loads(p.read_bytes());references[str(p)]=sha256(p.read_bytes()).hexdigest()
    changed=subprocess.check_output(['git','diff','--name-only','669afe5..HEAD','--','*.md','tmp/**'])
    assert not changed
    return dict(code_revision=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        exact_prefix=archive,verified_small_readers=receivers,small_services=out,large_verified=records,
        large_literal_controls=result(large/'literal-controls.json'),packed_exact_generation=exact,
        stateful_and_stale=result(ROOT/'service-errors.json'),kernel=flint,results_sha256=references,tracked_research_prose=0)


if __name__=='__main__':
    info=audit();(ROOT/'audit.json').write_text(json.dumps(info,indent=2,sort_keys=True)+'\n')
    print(info['verified_small_readers'],len(info['large_verified']),len(info['results_sha256']))
