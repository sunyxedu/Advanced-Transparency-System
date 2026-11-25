"""Compare every true historical score, in a prime field or real arithmetic, with the chronological traversal."""

import argparse
from pathlib import Path
from statistics import median
from subprocess import run,check_output
from bench_native_cache_marginals import OUT
from check_matched_vindex_pages import save_report


def measure(case,core,trials):
    path=OUT/case;cpp=Path(__file__).with_name('native_cache_population_sweep.cpp')
    binary=path/'population'
    run(['c++','-std=c++20','-O3','-march=native','-Wall','-Wextra','-Werror',cpp,'-o',binary],check=True)
    report={}
    for layout in ('raw','map'):
        result={}
        for k in (1,8,256,0):
            for mode in ('field','float'):
                data=check_output(['taskset','-c',str(core),binary,path/layout,str(k),str(trials),mode,*(['rfc'] if layout=='raw' else [])],text=True)
                rows=[list(map(float,s.split())) for s in data.splitlines()]
                result[f'{k}-{mode}']=dict(visible_ms=median(v[0] for v in rows)/1e6,population_ms=median(v[1] for v in rows)/1e6,
                                      dated_evaluations=int(rows[0][2]),population_evaluations=int(rows[0][3]),
                                      issued_handles=int(rows[0][4]),range_endpoints=int(rows[0][5]),
                                      maximum_error=max(r[6] for r in rows),rfc_ms=median(r[7] for r in rows)/1e6 if layout=='raw' else None,
                                      rfc_evaluations=int(rows[0][8]),common_probability_table_ms=rows[0][9]/1e6,trials=rows)
                report[layout]=result
                save_report(path/'population.json',dict(case=case,core=core,rounds=trials,results=report))
    print(case,[(h,v['0-field']['dated_evaluations'],v['0-field']['population_evaluations'],
                round(v['0-field']['visible_ms'],2),round(v['0-field']['population_ms'],2)) for h,v in report.items()],flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case');p.add_argument('--core',type=int,required=True);p.add_argument('--trials',type=int,default=5)
    a=p.parse_args();measure(a.case,a.core,a.trials)
