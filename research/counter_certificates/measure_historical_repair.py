"""Compare cold repair advice construction and literal archive occupancy on the externally signed Go prefix."""

from array import array
from hashlib import sha256
import json,os
from pathlib import Path
from random import Random
from statistics import median
from time import perf_counter,process_time_ns
from disk_prefix_moments import CalendarMoments,Packed,save
from prefix_moment_archive import ROOT,MomentArchive,transform
from universal_row_repair import raw_fields
from scaled_go_direct_source import CALENDAR,original
from ct_cold_disclosure import TreeHash


def clock(fn,reps=5):
    samples=[];expected=None
    for _ in range(reps):
        begin=process_time_ns();value=fn();samples.append((process_time_ns()-begin)/1000)
        if expected is None:expected=value
        else:assert expected==value
    return median(samples),expected


def run():
    if hasattr(os,'sched_getaffinity'):os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
    trust,_,_,_,rows,tree,proof=original();n=len(rows);cap=512
    raw=array('Q',(raw_fields(TreeHash.leaf(v))[0] for v in rows))
    rng=Random(91622);cuts=[*sorted({rng.randrange(n//3,n) for _ in range(20)}),n-1,n]
    selected=(1,2,4,8,16,32,64,128,256,512)
    gold={(t,r):transform(raw[:t],0,0,r) for t in cuts for r in selected}
    direct={r:clock(lambda:transform(raw[:n-1],0,0,r),5)[0] for r in selected}
    modes={}
    for label in ('fixed','dense','critical','linear','finite','envelope','unbounded'):
        now=perf_counter()
        x=MomentArchive(None if label=='unbounded' else cap,'linear' if label=='unbounded' else label)
        old=0
        for end in CALENDAR:x.extend(raw[old:end]);old=end
        build=perf_counter()-now;f=ROOT/('go-'+label+'.mom');save(x,f);data={}
        with Packed(f) as packed:
            for r in selected:
                reads=[];times=[]
                for t in cuts:
                    fee,(v,prices)=clock(lambda:packed.prefix(t,r))
                    assert v==gold[t,r]
                    times.append(fee);reads.append(prices['raw_words'])
                data[r]=dict(worst_samples_raw=max(reads),median_samples_raw=median(reads),median_samples_us=median(times),
                             terminal_minus_one_us=times[-2],full_scan_terminal_minus_one_us=direct[r])
        modes[label]=dict(extra_words=x.words,original_words=len(x.raw),packed_bytes=f.stat().st_size,
                          build_seconds=build,queries=data,file_sha256=sha256(f.read_bytes()).hexdigest())
    by_calendar={}
    for label in ('dense','linear','fixed','envelope'):
        x=CalendarMoments(cap,label);old=0;start=perf_counter()
        for end in CALENDAR:x.extend(raw[old:end]);old=end
        elapsed=perf_counter()-start;report={}
        for r in selected:
            k=r.bit_length()-1;ends=sorted(set([*CALENDAR[::13],CALENDAR[-1]]));max_reads=0;max_total=0
            for t in ends:
                a,c=x.prefix(t,r);assert a==transform(raw[:t],0,0,r)
                max_reads=max(max_reads,c['distinct_raw_words']);max_total=max(max_total,c['band_raw_words'])
            report[r]=dict(max_distinct_raw=max_reads,max_band_reads=max_total)
        by_calendar[label]=dict(field_words=sum(map(len,x.states)),timestamp_words=sum(map(len,x.ends)),build_seconds=elapsed,query=report)
    return dict(original_records=n,raw_bytes=sum(map(len,rows)),signed_raw_root=tree.at(n).root.hex(),
                held_signature_kind=trust.origin,calendar=list(CALENDAR),cap=cap,cuts=cuts,profiles=modes,
                release_aware=by_calendar,full_release_table_words=len(CALENDAR)*cap,complete_table_all_prefixes_words=n*cap,
                measured_units='one genuine SHA-leaf field coordinate; OS page cache may be warm; CPU median; includes file read and tail arithmetic')


if __name__=='__main__':
    data=run();(ROOT/'go-archive.json').write_text(json.dumps(data,indent=2,sort_keys=True)+'\n')
    print({k:v['extra_words'] for k,v in data['profiles'].items()})
