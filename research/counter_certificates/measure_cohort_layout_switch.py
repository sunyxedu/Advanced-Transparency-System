"""Charge verified native conversions, saved historical words and the online/offline decision tariff together."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from cochange_archive_storage import directory,locator
from cochange_merkle_map import EMPTY,Session
from cohort_layout_switch import AdaptiveDirectory,Shadow,flat_step
from measure_cohort_original_layout import original_changes
from measure_run_source_controls import large_source,source_manifest
from measure_sampled_cohort_layouts import batches


def tariffs(frames,bits,unit):
    shadow = Shadow()
    tasks = []
    for rows,bit in zip(frames,bits,strict=True):
        prices,D,touched,births = shadow.classify(rows,bit)
        shadow.advance(touched,births,bit)
        fee = unit*(1<<(max(1,D)-1).bit_length())
        tasks.append((prices,fee))
    previous = (0,float('inf'))
    steps = []
    for prices,fee in tasks:
        costs,parents = [],[]
        for mode in (0,1):
            cost,p = min((v+fee*(j!=mode),j) for j,v in enumerate(previous))
            costs.append(cost+prices[mode])
            parents.append(p)
        previous = costs
        steps.append(parents)
    value,last = min((v,j) for j,v in enumerate(previous))
    schedule = []
    for choices in reversed(steps):
        schedule.append(last)
        last = choices[last]
    return tasks,list(reversed(schedule)),value


def lean_flat(frames):
    store = {}
    heads = [EMPTY]
    created = opened = 0
    start = process_time()
    for rows in frames:
        source = Session(store=store)
        h,_ = flat_step(source,heads[-1],EMPTY,rows)
        verifier = Session(proof=source.emitted)
        assert flat_step(verifier,heads[-1],EMPTY,rows)==(h,EMPTY)
        verifier.finish()
        heads.append(h)
        created += source.creations
        opened += len(source.emitted)
    secs = process_time()-start
    return dict(flat_cpu=secs,created=created,opened=opened,archive=directory(heads,store,grouped=False)['bytes'])


def run(frames,p,seed=3):
    rng=Random(seed)
    bits = [int(rng.random()<p) for _ in frames]
    tasks,offline,minimum = tariffs(frames,bits,8)
    report = {}
    for name,modes in [('selected',None),('flat',[0]*len(frames)),('sampled',[1]*len(frames)),('offline-tariff',offline)]:
        model = AdaptiveDirectory()
        charge = created = opened = changes = grouped = 0
        mode = 0
        start = process_time()
        seen = []
        for e,(rows,bit) in enumerate(zip(frames,bits)):
            _,work = model.append(rows,bit,force=None if modes is None else modes[e])
            now = model.state.mode
            values,fee = tasks[e]
            assert work['prices']==values
            charge += values[now]+fee*(now!=mode)
            changes += now!=mode
            grouped += now
            created += work['created']
            opened += work['opened']
            mode = now
            seen.append(mode)
        secs = process_time()-start
        if name=='offline-tariff':
            assert abs(minimum-charge)<1e-6
        if name=='selected':
            assert abs(model.selector.charge-charge)<1e-6
            assert charge<=3*(model.selector.optimum_by_band+min(model.selector.work))+1e-6
        cost = directory(model.versions,model.store,grouped=True)
        hints = locator(model.locator,len(frames))['bytes'] if grouped else 0
        report[name] = dict(tariff=charge,created=created,opened=opened,mode_changes=changes,grouped_epochs=grouped,
                            directory_bytes=cost['bytes'],historical_hint_bytes=hints,cpu_seconds=secs,
                            choices=sha256(bytes(seen)).hexdigest())
    report['lean_flat'] = lean_flat(frames)
    assert report['lean_flat']['created']==report['flat']['created']
    return dict(epochs=len(frames),sample_probability=p,seed=seed,offline_tariff=minimum,methods=report)


if __name__=='__main__':
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('case',choices=('noisy','go'));p.add_argument('out',type=Path)
    args=p.parse_args()
    if args.case=='go':
        source = large_source()
        frames = [rows for _,_,rows in original_changes(source_manifest(source))]
        probability = 1/8
    else:
        frames,_,_ = batches(32,16,8,5)
        probability = 1/5
    data = run(frames,probability)
    args.out.mkdir(parents=True,exist_ok=True)
    (args.out/(args.case+'-switch.json')).write_text(json.dumps(data,indent=2)+'\n')
    print(args.case,{k:(v['created'],v.get('mode_changes'),v.get('grouped_epochs')) for k,v in data['methods'].items()},flush=True)
