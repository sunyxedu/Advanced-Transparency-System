"""Same-core, byte-checked comparison of scoped batch tokens, direct references, and native point-only VIndex."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from struct import Struct
import subprocess
from tempfile import TemporaryDirectory

from bench_backward_radix_native import FLAGS,build as original_binary,doubled
from bench_vindex_native_lifetime import OUT as OLD
from check_matched_vindex_pages import save_report
from check_vindex_dated_storage import LARGE,OLD as DATED
from check_vindex_lifetime_cache import NAMES
from stage_backward_radix_native import AREA as BASE
from stage_batch_spine_native import OUT
from stage_vindex_pointonly_native import write_budget
from vindex_dated_plan import NativePlan


FIELDS=('cpu_ns','wall_ns','hops','fresh_sha','sha_blocks','lookups','ranks','selects','reads','bytes')
MEASURE=Struct('>10Q')


def binary():
    repo=Path(__file__).resolve().parent
    files=[repo/n for n in ['batch_spine_native_point.cpp','historical_name_wire.hpp','backward_radix_native_files.hpp',
                            'vindex_native_lifetime_reader.hpp','vindex_pointonly_native.hpp']]
    key=sha256(b''.join(p.read_bytes() for p in files)+repr(FLAGS).encode()+subprocess.check_output(['c++','--version'])).hexdigest()
    target=OUT/('code-'+key[:16]);OUT.mkdir(exist_ok=True,parents=True)
    if not target.exists():
        with TemporaryDirectory(dir=OUT) as name:
            dest=Path(name)/'code';subprocess.run(['c++',*FLAGS,files[0],'-lcrypto','-o',dest],check=True);dest.replace(target)
    return target


def report(data):
    return {field:sum(r[i] for r in data)/len(data) for i,field in enumerate(FIELDS)}


def run(case,core,rounds):
    own=OUT/case;legacy=BASE/case;old=OLD/case
    newbin=binary();oldbin=original_binary()
    use=lambda names,root:{f:(root/f).stat().st_size for f in names}
    shared=use(('tokens','aggregates','heads'),own)|use(('names','lean-values'),legacy)
    costs={'wave':shared|use(('events',),own)|use(('wavelet',),legacy),
           'direct':shared|use(('cells','roots'),own),
           'full':shared|use(('cells','roots','gates','gate-pool'),own),
           'verify':use(('heads',),own)}
    oldbase=use(('routing/common','routing/rank-derived','post/keys'),old)|use(('vpoint-values',),legacy)
    # Fair allowed disk includes the genuine issued head on the new side. The actual roots are present
    # in the existing native routing file used by the native old point-only provider.
    vfolder=own/'old-budget';vfolder.mkdir(exist_ok=True)
    layout=NativePlan(LARGE if case=='go' else DATED/NAMES[case]/'dated')
    budget=write_budget(layout,vfolder/'vpoint-budget',sum(oldbase.values()),sum(costs['wave'].values()))
    for name in ('vpoint-values','pins'):
        f=vfolder/name
        if not f.exists():f.symlink_to((legacy/name).resolve())
    for mode in ('vpoint-budget','vpoint-budget-hot'):
        costs[mode]=oldbase|use(('vpoint-budget',),vfolder)
    costs['vpoint-full-hot']=oldbase|use(('banks/full',),old)
    costs['verify-vindex']=use(('pins',),legacy)
    gold=(own/'answers').read_bytes();old_gold=(legacy/'vindex-answers').read_bytes()
    qs=(legacy/'named-requests').read_bytes();n=int.from_bytes(qs[8:12],'big')
    runs={m:[] for m in costs};cold={m:[] for m in costs};resident={m:[] for m in costs};times={m:[] for m in costs}
    rng=Random(91144)
    with TemporaryDirectory(dir=own) as temp:
        temp=Path(temp);spool=temp/'output';timing=temp/'time'
        doubled_q=temp/'twice';doubled_q.write_bytes(doubled(qs))
        previous=temp/'legacy-proof';previous.write_bytes(old_gold*2)
        rejected={}
        for arm in ('verify','verify-vindex'):
            altered=bytearray(gold if arm=='verify' else old_gold*2);altered[-1]^=1
            bad=temp/'tampered';bad.write_bytes(altered)
            if arm=='verify':
                command=[newbin,own,legacy,arm,legacy/'named-requests',bad,spool,timing,'1']
            else:command=[oldbin,legacy,arm,doubled_q,timing,'-',bad]
            outcome=subprocess.run(command,capture_output=True)
            assert outcome.returncode,(case,arm,'altered authenticated proof accepted')
            rejected[arm]=outcome.stderr.decode()[-120:].strip()
        for _ in range(rounds):
            arms=list(costs);rng.shuffle(arms)
            for mode in arms:
                new=mode in ('wave','direct','full','verify')
                if new:
                    cmd=[newbin,own,legacy,mode,legacy/'named-requests',own/'answers',spool,timing,'2']
                else:
                    root=vfolder if mode.startswith('vpoint-budget') else legacy
                    cmd=[oldbin,root,mode,doubled_q,timing,'-' if mode=='verify-vindex' else spool,
                         previous if mode=='verify-vindex' else old]
                meta=list(map(int,subprocess.check_output(['taskset','-c',str(core),*cmd],text=True).split()))
                if mode not in ('verify','verify-vindex'):
                    assert spool.read_bytes()==(gold if new else old_gold*2),(case,mode,'different canonical old name proof')
                stats=list(MEASURE.iter_unpack(timing.read_bytes()))
                assert len(stats)==2*n
                runs[mode].append(report(stats[n:]))
                cold[mode].append(report(stats[:n]))
                times[mode].append(meta[0])
                resident[mode].append(meta[1] if new else meta[3])
    def med(rows):return {m:{f:median(s[f] for s in runs) for f in FIELDS} for m,runs in rows.items()}
    result=dict(case=case,affinity=core,rounds=rounds,questions=n,source=json.loads((own/'stage.json').read_bytes()),
                physical=costs,byte_matched_original=budget,medians=med(runs),fresh_first_pass=med(cold),samples=runs,
                startup_ns={m:median(s) for m,s in times.items()},process_rss_kib={m:median(s) for m,s in resident.items()},
                rejections=rejected)
    save_report(own/'matched.json',result)
    print(case,[(m,round(v['cpu_ns']/1e3,2),int(v['bytes'])) for m,v in result['medians'].items()],flush=True)


if __name__=='__main__':
    c=argparse.ArgumentParser();c.add_argument('cases',nargs='+');c.add_argument('--core',type=int,default=23)
    c.add_argument('--rounds',type=int,default=7)
    a=c.parse_args()
    for case in a.cases:run(case,a.core,a.rounds)
