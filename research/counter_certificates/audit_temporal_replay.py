"""Verify measured cohorts and produce a compact machine-readable account of cold native replay."""

from hashlib import sha256
import json
from pathlib import Path
from statistics import median
import subprocess

from bench_temporal_native_source import ROOT


def load(path):return json.loads(path.read_bytes())


def timings(path):
    runs=load(path);out={}
    assert runs and len({(v['input_bytes'],v['answers'],v['returned']) for v in runs})==1
    methods=set(v['mode'] for v in runs)
    for m in sorted(methods):
        group=[v for v in runs if v['mode']==m]
        assert len(group)>=3
        t=[v['wall_seconds'] for v in group]
        out[m]=dict(trials=len(group),wall_seconds=median(t),wall_range=[min(t),max(t)],
                    total_cpu_seconds=median(v['process_tree_cpu_seconds'] for v in group),
                    tree_pss_mib=median(v['measured_tree_pss_peak_kib'] for v in group)/1024,
                    receiver_hwm_mib=median(v['receiver_peak_kib'] for v in group)/1024)
    v=next(r for r in runs if r['mode']=='covered')
    cost=v['cost']
    assert cost['output_occurrences']+cost['residual_occurrences']==cost['occurrences']
    return dict(modes=out,wire=v['input_bytes'],asks=v['answers'],outputs=v['returned'],cost=cost,
                artifact_sha256=sha256(path.read_bytes()).hexdigest())


def audit():
    original=load(ROOT/'large-bg-independent.json');edges=load(ROOT/'edge-tests.json')
    assert original['allpins']['native_fork_inputs']==26273 and original['allpins']['native_header_inputs']==3620
    assert edges['counter']['encodings']==18
    sources=[*ROOT.glob('large-*-pinned-timings.json'),*ROOT.glob('*-nativecodec-timings.json'),*ROOT.glob('*-final-timings.json')]
    result={p.name:timings(p) for p in sorted(sources)}
    for case,postings in [('go144',77),('sabre464',765)]:
        for v in load(ROOT/(case+'-covered.json'))['counts'].values():
            assert v['occurrences']==v['output_occurrences']==postings and v['residual_occurrences']==v['spill_file_bytes']==0
    proofs={}
    for name in ('small-final-sha','small-final-private','small-final-cache','final-large-sha','final-large-private',
                 'final-large-cache','final-large-matrix','final-large-dense','lattice-go','lattice-sabre','lattice-dense','sixtyfour'):
        a=load(ROOT/(name+'-built.json'));b=load(ROOT/(name+'-checked.json'))
        assert a['input_bytes']==b['input_bytes'] and a['returned']==b['returned']
        proofs[name]=dict(wire=b['input_bytes'],advice=b['cost']['advice_bytes'],residual=b['cost']['residual_occurrences'],
                          plan=a['cost']['reorder_streams'],builder_seconds=a['wall_seconds'],checked_seconds=b['wall_seconds'])
    assert proofs['lattice-go']['advice']==proofs['final-large-private']['advice'] and proofs['lattice-dense']['advice']==0
    standalone={v.name:load(v)['checked_response'] for v in ROOT.glob('isolated-*.json')}
    assert len(standalone)>=13
    files=['recordwise.json','permutations.json','edge-tests.json','go-kernel.json','sabre-kernel.json',
           'large-bg-independent.json','set-controls.json']
    other={v:sha256((ROOT/v).read_bytes()).hexdigest() for v in files}
    return dict(native=original,benchmarks=result,proofs=proofs,detached=standalone,checked_files=other,
                set_comparison=load(ROOT/'set-controls.json'),stateful_counter=edges['counter']['registered_policy'],
                timing_revision_large='d1c04042',timing_revision_small='b6c4097',timing_revision_final='2379ac5',
                code_revision=subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
                measurement_note='Rotated fresh processes in fixed CPU sets. Sampled descendant PSS every 50ms. '
                                 'Receiver HWM is separate. Golden answer comparison follows the timed reader.')


if __name__=='__main__':
    report=audit()
    (ROOT/'evidence.json').write_text(json.dumps(report,sort_keys=True,indent=2)+'\n')
    print(len(report['benchmarks']),len(report['detached']),len(report['proofs']))
