"""Combine checked per-layer cycle counts, certified cold sessions and original common mapper costs."""

from hashlib import sha256
import json
import re
from pathlib import Path

from check_run_source_proof import ROOT


def load(path):
    return json.loads(path.read_bytes())


def raw_cycles(case,n):
    if n==49152:
        f=Path('tmp/large-original-source-2026-11-22/go-49152-hybrid-fresh.json')
        return load(f)['native']['execution']['user_cycles'],'physical suffix after the already certified 128 seed'
    original=Path('tmp/recursive-source-2026-11-20')/('source-'+case)
    count=4 if case=='sabre' else 3
    amounts=[load(original/str(i)/'step.json')['cycles'] for i in range(1,count+1)]
    extensions=[j for j in ((256,464) if case=='sabre' else (144,)) if j<=n]
    extra=Path('tmp/large-original-source-2026-11-22')/case
    amounts.extend(load(extra/str(k)/'publisher-cost.json')['user_cycles'] for k in extensions)
    return sum(amounts),'sum of all actual original native publication segments since genesis'


def main():
    result={}
    for case,n in [('sabre',128),('go',144),('sabre',464),('go',49152)]:
        d=ROOT/(case+str(n));controls=d/'control'
        fees={p.name.split('.')[0]:load(p)['native_user_cycles'] for p in controls.glob('*.measured.json')}
        fees['RCstrict']=load(controls/'strict/prices.json')['user_cycles']
        common_raw,scope=raw_cycles(case,n)
        native=sum(fees[k] for k in ('BI','BG2') if k in fees)
        rc=common_raw+native+fees['RCstrict']
        bh=common_raw+native+fees['BH']
        status={}
        if n!=49152:
            for tag,where in [('coordinate',d),('strict',controls/'strict')]:
                if (where/'verified.json').is_file():
                    cert=where/'receipt'
                    proof=load(where/'verified.json')
                    digest=sha256(cert.read_bytes()).hexdigest()
                    hist=where/'all-histories.json'; all_hist=load(hist) if hist.is_file() else None
                    assert digest==proof.get('receipt_sha256',proof.get('sha256'))
                    sdk=(where/'prove.log').read_text()
                    measured={k:int(v) for k,v in re.findall(r'(user_cycles|total_cycles|segments|receipt_bytes)=(\d+)',sdk)}
                    assert measured['receipt_bytes']==cert.stat().st_size
                    status[tag]=dict(receipt_sha256=digest,bytes=cert.stat().st_size,stock_sdk_costs=measured,
                                     checked_histories=all_hist)
            if (controls/'OSlot.receipt').is_file():
                status['payload_OSlot']=dict(bytes=(controls/'OSlot.receipt').stat().st_size,
                    sha256=sha256((controls/'OSlot.receipt').read_bytes()).hexdigest(),
                    matched_cold_cases=load(controls/'slot-query.json'))
        result[case+str(n)]=dict(raw_native_user_cycles=common_raw,raw_authority=scope,program_user_cycles=fees,
            original_issuer_user_cycles=native,common_plus_BH=bh,common_plus_RCstrict=rc,
            relative_index_saving=(fees['BH']-fees['RCstrict'])/fees['BH'],relative_combined_saving=(bh-rc)/bh,
            actual_stock=status,observed_cold=load(d/'matched-cold.json') if (d/'matched-cold.json').is_file() else None)
    out=dict(scope='User cycles are additive for this measured schedule. Original setup, recursive proving, padded clocks, I/O and wall time are separate.',
        complete_normalized_projection=load(ROOT/'projection.json'),examples=result,
        large_warm=load(ROOT/'go49152/warm/checked.json'),large_OSlot=load(ROOT/'go49152/control/slot-query.json'),
        incremental={case:load(ROOT/case/'incremental-OSlot.json') for case in ('go144','sabre464','go49152')},
        actual_incremental_from_stock_128=load(ROOT/'sabre464/increment-from-128.json'))
    (ROOT/'summary.json').write_text(json.dumps(out,indent=2)+'\n')
    print({k:(v['common_plus_RCstrict'],v['common_plus_BH'],round(v['relative_combined_saving']*100,3)) for k,v in result.items()})


if __name__=='__main__':main()
