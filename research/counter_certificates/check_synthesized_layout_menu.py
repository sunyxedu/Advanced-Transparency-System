"""Verify synthesized source catalogues at every batch size and on complete original key queries."""

import argparse
from itertools import combinations
import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory
from types import SimpleNamespace

from alphabetic_layout_menu import Catalogue, check as check_catalogue_entry, item
import alphabetic_source as service
from check_alphabetic_large import source_oracle
from check_alphabetic_menu_large import sha_meter,warm
import check_scaled_go_trace as scaled
import check_shared_window_service as control
from ct_cold_disclosure import TreeHash
from compact_layout_menu import active_ranges
from compatible_graft_layouts import barrier_runs,interval_conflict
from ct_semantic_index import verified_journal
from monotone_graph import Reader
from rank_page_cover import Directory
from weighted_group_dictionary import branch
import external_prefix_caps as caps
from scaled_go_direct_source import original
import shared_window_codec as codec
from shared_window_service import read_questions
from synthesized_layout_menu import Grammar,compile_menu
import weighted_occurrence_profile as tariff


def original_source(case,root):
    if case=='large':
        raw,tree,labels,_,views,_,_=scaled.build(root/'go-scaled-direct-2026-11-22',save=False)
        s=SimpleNamespace(raw=raw,labels=labels,views={'ordinary':list(views.values())},trust=original()[0])
    else:
        s=control.open128(case)
        views=dict(enumerate(s.views['ordinary']))
        tree=s.tree
    ends=[state.size for state in s.views['ordinary'][1:]]
    archive=service.Publisher(s)
    facts,anchors=source_oracle(s.trust,s.raw,s.labels,ends)
    assert archive.directory.root()==anchors[0]
    heights,base=tariff.key_histories(archive.roots,facts)
    assert heights==[3*archive.heights[k]+3 for k in archive.keys]
    population=sum(node.ref.count for node in archive.roots.values())
    return s,archive,heights,tariff.positive_parts(base),population,views,tree


def certify_every_k(cat,heights,base,population):
    nt=len(cat.prices)
    for i in range(len(cat.ids)):
        proof=cat.opening(i)
        check_catalogue_entry(cat.tree.root(),len(cat.ids),proof,cat.at(i).root)
    profiles=[]
    for i in range(len(cat.ids)):
        x=tariff.positive_parts(tariff.outer(heights,cat.at(i)))
        profiles.append([v+(base[j] if j<len(base) else 0) for j,v in enumerate((x+[0]*nt)[:nt])])
    lower=[p+(base[j] if j<len(base) else 0) for j,p in enumerate(cat.prices)]
    for k in range(1,population+1):
        i=cat.select(k,base)
        assert min(x+k*j for j,x in enumerate(profiles[i]))==min(x+k*j for j,x in enumerate(lower))


def replay_witness(leaves,wire):
    """Run the unchanged ASinput3 catalogue subrelation directly from native entry hashes."""
    r=Reader(wire)
    cells=[(i,1,h) for i,h in enumerate(leaves)]
    for _ in range(r.number(4)):
        left,right=r.number(4),r.number(4)
        assert max(left,right)<len(cells)
        start,n,a=cells[left]
        next_start,m,b=cells[right]
        assert start+n==next_start
        cells.append((start,n+m,branch(n,a,m,b)))
    cat=Directory(TreeHash,True)
    count=r.number(4)
    assert count>0
    for _ in range(count):
        start,n,h=cells[r.number(4)]
        assert (start,n)==(0,len(leaves))
        cat.append_leaf(item(h))
    r.done()
    return cat.root()


def global_lower(heights,base,prices,population,report):
    intervals=active_ranges(base,prices,population)
    forced=report['thresholds_with_forced_batch']
    for j in report['clique']:
        k=forced[str(j)]
        assert [t for t,(lo,hi) in enumerate(intervals) if lo<=k<=hi]==[j]
    for a,b,x,y in report['source_intervals']:
        assert (x,y) in set(barrier_runs(heights,(a,b)))
        assert interval_conflict(tuple(heights[x:y]),tuple(sorted((a,b))))
    assert len(report['source_intervals'])==len(report['clique'])*(len(report['clique'])-1)//2
    return len(report['clique'])


def source_replay(case,solver,out):
    temp=Path('tmp')
    s,archive,heights,base,n,views,tree=original_source(case,temp)
    old=archive.menu
    baseline=Catalogue([node.root for node in old.nodes[:len(heights)]],heights,base=base,positions=n)
    new,report=compile_menu(old,heights,base,n,solver,out/(case+'.rules'))
    certify_every_k(new,heights,base,n)
    before=len(baseline.ids)
    assert before==report['original_cover']
    report.update(actual_checked_occurrences=n,original_size=archive.size,original_rfc_root=archive.raw.hex(),
                  original_compact_joins=len(baseline.joins),old_witness_bytes=len(baseline.witness()),
                  verified_k_tariffs=n,
                  old_native_directory_and_catalogue_blocks=2*len(baseline.joins)+3*before-2,
                  new_native_directory_and_catalogue_blocks=2*len(new.joins)+3*len(new.ids)-2)
    (out/(case+'-witness.bin')).write_bytes(new.witness())
    archive.__dict__['menu']=new
    compact=temp/'alphabetic-source-2026-11-22'/'compact'
    proof=json.loads((compact/('conflict-'+case+'.json')).read_bytes())
    report['all_alphabetic_shapes_lower']=global_lower(heights,base,new.prices,n,proof)
    leaves=[node.root for node in old.nodes[:len(heights)]]
    for label,cat in (('old',baseline),('new',new)):
        with sha_meter() as charged:
            checked=replay_witness(leaves,cat.witness())
        assert checked==cat.tree.root() and charged['blocks']==report[label+'_native_directory_and_catalogue_blocks']
        report[label+'_catalogue_source_replay']=charged
    if case!='large':
        certified=[(bytes.fromhex(s.images[k]),verified_journal(s.host,s.images[k],s.receipts[k]))
                   for k in ('ordinary','grouped')]
        proposed,expected=archive.job(certified,menu=True)
        same_input=proposed==(compact/case/'input').read_bytes()
        native=verified_journal(s.host,(compact/'alphabetic_source.id').read_text().strip(),compact/case/'receipt')
        assert same_input and expected==native
        report.update(byte_identical_issued_witness=same_input,unchanged_guest_receipt_checked=True,
                      verified_signed_head_size=s.sources['ordinary'][2],source_input_bytes=len(proposed))
    else:
        basepath=temp/'go-scaled-direct-2026-11-22'
        legacy=json.loads((temp/'alphabetic-source-2026-11-22'/'compact-large'/'summary.json').read_bytes())
        cover=max(views)
        reports={}
        for name,old_prices in legacy[str(cover)]['queries'].items():
            queries=read_questions(codec.decode((basepath/name/'request').read_bytes()))
            expected=caps.decode((basepath/name/'golden').read_bytes())
            current=warm(archive,views,cover,tree,s.raw,queries,expected)
            a=[v for k,v in old_prices.items() if k.isdecimal()]
            b=[v for k,v in current.items() if k.isdecimal()]
            reports[name]=dict(original_questions=len(queries),candidate_replays=len(b),
                               old_min={key:min(v[key] for v in a) for key in ('response','blocks','if_all_roots_cached')},
                               new_min={key:min(v[key] for v in b) for key in ('response','blocks','if_all_roots_cached')})
        report['real_warm_workloads']=reports
    (out/(case+'-certified.json')).write_text(json.dumps(report,sort_keys=True)+'\n')
    return report


def tiny(solver,out):
    rng=Random(14237)
    checked=feasible=infeasible=0
    for trial in range(31):
        n=5 if trial==0 else rng.randrange(3,8)
        h=[6,3,3,3,6] if trial==0 else [3+3*rng.randrange(5) for _ in range(n)]
        cat=Catalogue([TreeHash.leaf(bytes([i])) for i in range(n)],h)
        grammar=Grammar(cat,h)
        path=out/'check.rules'
        grammar.save(path,cat.prices)
        choices={}
        def options(i):
            if i<n:
                return [(h[i],())]
            if i not in choices:
                rows=[]
                for a,b in grammar.rules[i]:
                    for x,l in options(a):
                        for y,r in options(b):
                            level=max(x,y)+2
                            rows.append((level,(*l,*r,level)))
                choices[i]=rows
            return choices[i]
        roots=options(len(grammar.rules)-1)
        tests=[tuple(sorted(rng.sample(range(len(cat.prices)),rng.randrange(1,5)))) for _ in range(25)]
        tests.extend(combinations(sorted(set(rng.sample(range(len(cat.prices)),5))),2))
        if trial==0:
            tests.extend(combinations(range(len(cat.prices)),2))
        lines=[' '.join(map(str,[0,sum(cat.prices[t] for t in ts),len(ts),*ts])) for ts in tests]
        run=subprocess.run([str(solver),str(path)],input='\n'.join(lines)+'\n',capture_output=True,text=True,check=True)
        for ts,line in zip(tests,run.stdout.splitlines(),strict=True):
            actual=min(sum(min(2,max(0,x-t)) for x in nodes for t in ts) for _,nodes in roots)
            assert int(line)==actual
            if actual==sum(cat.prices[t] for t in ts):
                feasible+=1
            else:
                infeasible+=1
            checked+=1
    assert feasible and infeasible
    return dict(instances=31,exact_restricted_prices=checked,compatible=feasible,incompatible=infeasible)


if __name__=='__main__':
    cli=argparse.ArgumentParser(description=__doc__)
    cli.add_argument('case',choices=('small','sabre','go','large'))
    cli.add_argument('--output',type=Path,default=Path('tmp/synthesized-layout-menu-2026-11-22'))
    args=cli.parse_args()
    args.output.mkdir(parents=True,exist_ok=True)
    with TemporaryDirectory() as work:
        executable=Path(work)/'solver'
        source=Path(__file__).resolve().parent/'layout_synthesis'/'solver.cpp'
        subprocess.run(['c++','-std=c++17','-O3',str(source),'-o',str(executable)],check=True)
        result=tiny(executable,args.output) if args.case=='small' else source_replay(args.case,executable,args.output)
    print(json.dumps(result,sort_keys=True))
