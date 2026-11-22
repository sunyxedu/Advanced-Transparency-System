"""Time validated fully fresh processes on the actual smallest received packets, including query expansion and returned-data checking."""

import argparse
import json
import os
from statistics import median
from time import perf_counter
from check_paired_history_service import DATA,GOLD,detached
import paired_source_backends as base


def run(case,repetitions,core):
    n,_=base.CASES[case];root=base.ROOT/(case+str(n));delivery=root/'groth16'
    prior=json.loads((delivery/'checked.json').read_bytes())
    conditional=json.loads((root/'conditional.json').read_bytes())
    turns={}
    for cohort in ('sparse','all'):
        requests=DATA/(case+str(n))/'ordinary'/cohort/'request';q=prior[cohort];known=q['arms']['genesis']
        correct=(GOLD/(case+str(n))/'mixed-ordinary'/(cohort+'-answers')).read_bytes()
        methods=['genesis','ordinary','full-native' if cohort=='sparse' else 'directory','successor']
        files={};times={k:[] for k in methods}
        for family in methods:
            original=q['arms'][family];new=conditional[cohort][family]
            if new['extra']<=original['best']:f=delivery/cohort/(family+'-request-dict.wire')
            elif family=='genesis':
                fmt=min(original['transports'],key=lambda z:original['transports'][z]['bytes'])
                f=GOLD/(case+str(n))/'full-original-controls'/('original-genesis.'+fmt)
            else:
                fmt=min(original['full_transports'],key=lambda z:original['full_transports'][z]['bytes'])
                f=delivery/cohort/(family+'-'+fmt+'.wire')
            assert f.stat().st_size==new['best'];files[family]=f
        for r in range(repetitions):
            for family in methods[r%len(methods):]+methods[:r%len(methods)]:
                clock=perf_counter()
                response=detached(case,'raw' if family=='genesis' else 'groth16',family,requests,files[family],known['calendar'],cpu=core)
                t=perf_counter()-clock;assert response.returncode==0,response.stderr[-800:];assert response.stdout==correct
                times[family].append(t)
        turns[cohort]={k:dict(received=files[k].stat().st_size,seconds=values,median_seconds=median(values)) for k,values in times.items()}
        (root/'cold-times.json').write_text(json.dumps(dict(core=core,rotated_order=True,repetitions=repetitions,cohorts=turns),indent=2)+'\n')
        print(case,cohort,{k:round(median(v),3) for k,v in times.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__);p.add_argument('case',choices=base.CASES);p.add_argument('--repeat',type=int,default=3)
    p.add_argument('--core',type=int,default=max(os.sched_getaffinity(0)));v=p.parse_args();run(v.case,v.repeat,v.core)
