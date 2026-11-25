"""Prepare real signed catalogue operands and time a separate native Go SHA verifier."""

import argparse
from collections import defaultdict
from contextlib import ExitStack
from hashlib import sha256
import json
import os
from pathlib import Path
import statistics
import subprocess
from tempfile import TemporaryDirectory
from time import process_time,perf_counter

from bench_split_native_service import opened
from catalog_splice_storage import Archive
from check_catalog_splice_source import OUT as ORIGINAL,collect
from ct_cold_disclosure import TreeHash
from ct_semantic_index import varint
from external_prefix_caps import encode,decode
from grouped_catalog_control import avl_runs
from issued_catalog_splice import verify as verify_issued
from next_catalog_splice import causal
from ordered_catalog_receipt import _encode,digest
from ordered_catalog_splice import coarsest,assemble,leaf
from packed_digit_runs import require
from rank_page_batches import Ed25519
from single_catalog_splice import verify as verify_single
from vindex_external_audit import SourceValues


OUT=Path('tmp/independent-go-catalogues-2026-11-25')
HERE=Path(__file__).resolve().parent


def build_kernel():
    OUT.mkdir(parents=True,exist_ok=True)
    src=(HERE/'catalog_native_verify.go.in').read_bytes()
    alg=(HERE/'catalog_native_algorithms.go.in').read_bytes()
    go=Path.home()/'go/pkg/mod/golang.org/toolchain@v0.0.1-go1.26.0.linux-amd64/bin/go'
    with TemporaryDirectory(dir=OUT) as tmp:
        temp=Path(tmp).resolve()
        (temp/'main.go').write_bytes(src)
        (temp/'layout.go').write_bytes(alg)
        subprocess.run([go,'build','-trimpath','-buildvcs=false','-o',temp/'kernel',temp/'main.go',temp/'layout.go'],check=True,
                       env=dict(os.environ,GOWORK='off',GOTOOLCHAIN='local',GOPROXY='off'))
        os.replace(temp/'kernel',OUT/'kernel')
    (OUT/'build.json').write_text(json.dumps(dict(source_sha256=sha256(src).hexdigest(),algorithms_sha256=sha256(alg).hexdigest(),binary_sha256=sha256((OUT/'kernel').read_bytes()).hexdigest(),
                go=subprocess.check_output([go,'version'],text=True).strip()),indent=2)+'\n')


def framed(b):
    return varint(len(b))+b


def digest_set(root):
    out=set()
    todo=[root]
    while todo:
        v=todo.pop()
        out.add(v.head.digest)
        if v.head.n>1:
            todo.extend((v.right,v.left))
    return out


def old_cut(roots,allowed):
    stops=set()
    for root in roots:
        todo=[root]
        while todo:
            v=todo.pop()
            if v.head.digest in allowed:
                stops.add(v)
            else:
                require(v.head.n>1,'output dropped an immutable original leaf')
                todo.extend((v.right,v.left))
    return _encode(roots,stops),{v.head.digest for v in stops}


def execution_cut(roots,opened):
    stops=set()
    stack=list(roots)
    while stack:
        node=stack.pop()
        if node.head.digest not in opened:
            stops.add(node)
        else:
            require(node.head.n>1,'attempted to open an original leaf')
            stack.extend((node.right,node.left))
    return _encode(roots,stops)


def shape(root,stops):
    buf=bytearray();n=0;leaves=0
    todo=[root]
    while todo:
        v=todo.pop()
        inside=v.head.digest not in stops
        if n%8==0:
            buf.append(0)
        buf[-1]|=int(inside)<<(n%8)
        n+=1
        if inside:
            require(v.head.n>1,'different sorted data at a layout leaf')
            todo.extend((v.right,v.left))
        else:
            leaves+=1
    require(leaves==len(stops) and n==2*leaves-1,'wrong shared-piece multiplicity')
    return varint(n)+buf


def sample(candidates,limit):
    require(limit>0 and candidates,'no eligible genuine input pair')
    return [candidates[i] for i in sorted({(len(candidates)-1)*k//max(1,limit-1) for k in range(limit)})]


def prepare(case,limit):
    output=OUT/case
    output.mkdir(exist_ok=True,parents=True)
    source_timer=perf_counter();rows,raw,dates,labels,checked,policy,evidence=collect(case)
    require(all(set(a)==set(b) for a,b in zip(labels,checked,strict=True)),'unapproved original labels')
    prefix=[0]
    allrows=[]
    for p,keys in enumerate(checked):
        h=TreeHash.leaf(rows[p]);allrows.extend(leaf(k,p,h) for k in sorted(set(keys)));prefix.append(len(allrows))
    stats=dict(source_seconds=perf_counter()-source_timer,raw_bytes=sum(map(len,rows)),raw_records=len(rows),
               normalized=len(allrows),original_issuances=len(dates),original_evidence=evidence)
    specs=[];data=ORIGINAL/case
    for mode,pairs in [('published-avl',True),('single-splice',False)]:
        trust=decode((data/(mode+'.trust')).read_bytes())
        actual,table=decode((data/(mode+'.audit')).read_bytes())
        require(actual==trust and list(trust[:3])==[case.encode(),mode.encode(),policy] and len(dates)==len(table),'different original authority')
        old_n=0;old=[];enrolled=[];a=Ed25519()
        start=process_time()
        for t,((msg,sig),proof) in zip(dates,table,strict=True):
            tag,c,m,pol,epoch,raw_pin,n,pins=decode(msg)
            require(a.verify(trust[-1],msg,sig) and [c,m,pol]==list(trust[:3]) and tag==b'CAT-local-release-01'
                    and t==epoch and n==prefix[t] and raw.at(t).root==raw_pin,'unbound empirical old head')
            got,_=(verify_issued if pairs else verify_single)(old_n,old,allrows[old_n:n],proof,mode,claimed=pins)
            require(got==pins,'native verified previous history differs')
            enrolled.append((msg,sig,n,pins,t));old_n,old=n,pins
        stats[mode+'_enrollment_cpu_seconds']=process_time()-start
        identity=sha256(encode([trust[:3],[z[0] for z in enrolled]])).digest()
        with ExitStack() as st:
            src=opened(st,SourceValues(data,existing=True))
            bank=opened(st,Archive(data/'common',data/(mode+'.rows'),identity,raw_digest=lambda p:src.subroot(p,1)))
            candidates=[i for i,z in enumerate(enrolled) if len(z[3])>=2] if pairs else [i for i in range(1,len(enrolled)) if 0<enrolled[i-1][2]<enrolled[i][2]]
            chosen=sample(candidates,limit)
            if not pairs:
                largest=max(candidates,key=lambda i:enrolled[i][2]-enrolled[i-1][2])
                if largest not in chosen:
                    chosen[len(chosen)//2]=largest
                    chosen=sorted(chosen)
            stats[mode+'_sampled_epochs']=chosen
            facts=[]
            stats[mode+'_inputs']=facts
            for e in chosen:
                msg,sig,n,pins,t=enrolled[e]
                base='pair' if pairs else 'signed-delta'
                oldraw=b'';auth=b''
                target_lookup={}
                if pairs:
                    roots=bank.query().peaks(n)
                    require([digest(v) for v in roots]==pins,'different mmap source history')
                    left,right=roots[:2]
                    roots=[left,right]
                    facts.append(dict(epoch=e,raw=t,normalized=n,left=left.head.n,right=right.head.n))
                    results={};times={}
                    for method,fn in [('min-height',lambda:assemble([v for _,v in coarsest(left,right)])),
                                      ('alphabetic-pairs',lambda:causal(left,right)[0]),
                                      ('avl-join',lambda:avl_runs(left,right))]:
                        now=process_time();results[method]=fn();times[method]=process_time()-now
                    for k,v in times.items():
                        stats['reference_python_planner_seconds_'+k]=stats.get('reference_python_planner_seconds_'+k,0)+v
                    prefix_bytes=b'CATGoV01\0'+framed(msg)+sig+varint(0)+varint(1)
                    for layout,result in results.items():
                        target_lookup[layout]=digest_set(result)
                    common=set.intersection(*target_lookup.values())
                    early,rotated=set(),set()
                    coarsest(left,right,on_split=lambda v:early.add(v.head.digest))
                    avl_runs(left,right,lambda v:rotated.add(v.head.digest))
                    accesses={'min-height':early,'alphabetic-pairs':early,'avl-join':rotated}
                else:
                    before,old_sig,start,prior,lo=enrolled[e-1]
                    facts.append(dict(epoch=e,old_raw=lo,raw=t,old_normalized=start,normalized=n,
                                      fresh_occurrences=n-start,new_raw_rows=t-lo))
                    roots=bank.query().peaks(start);targets=bank.query().peaks(n)
                    require([digest(v) for v in roots]==prior and [digest(v) for v in targets]==pins,'genuine signed transition differs')
                    results={'signed-target':targets[0]};target_lookup={'signed-target':digest_set(targets[0])}
                    pos=0;peaks=[]
                    for j in reversed(range(lo.bit_length())):
                        if (lo>>j)&1:
                            peaks.append(raw.at(lo).subroot(pos,1<<j));pos+=1<<j
                    projection=varint(n-start)+b''.join(framed(v.head.lo[0])+varint(v.head.lo[1]) for v in allrows[start:n])
                    auth=sha256(projection).digest()
                    oldraw=varint(len(peaks))+b''.join(peaks)+varint(t-lo)+b''.join(framed(b) for b in rows[lo:t])+framed(projection)
                    prefix_bytes=b'CATGoV01\1'+framed(before)+old_sig+framed(msg)+sig+oldraw
                    fresh={v.head.digest for v in allrows[start:n]}
                for layout,result in results.items():
                    for control in (('own','common') if pairs else ('own',)):
                        permitted=common if control=='common' else target_lookup[layout]
                        cut,stops=old_cut(roots,permitted)
                        shape_bytes=shape(result,stops if pairs else (stops|fresh))
                        name=f'{base}-{layout}-{control}-{e}.wire'
                        (output/name).write_bytes(prefix_bytes+framed(cut)+shape_bytes)
                        specs.append(dict(Path=name,Case=case,Origin=mode,Public=trust[-1].hex(),Policy=policy.hex(),Target=digest(result).hex(),
                                          OldRaw=t if pairs else lo,OldN=n if pairs else start,NewRaw=0 if pairs else t,NewN=0 if pairs else n,
                                          Auth=auth.hex(),Arm=f'{base}/{layout}/{control}',Epoch=e,Pair=pairs))
                    if pairs:
                        for control,exposures in [('own',accesses[layout]),('common',early|rotated)]:
                            native_cut=execution_cut(roots,exposures)
                            tag={'min-height':2,'alphabetic-pairs':3,'avl-join':4}[layout]
                            name=f'planner-{layout}-{control}-{e}.wire'
                            (output/name).write_bytes(prefix_bytes[:8]+bytes([tag])+prefix_bytes[9:]+framed(native_cut))
                            specs.append(dict(Path=name,Case=case,Origin=mode,Public=trust[-1].hex(),Policy=policy.hex(),
                                Target=digest(result).hex(),Auth='',Arm=f'planner/{layout}/{control}',Epoch=e,Pair=True,
                                OldRaw=t,OldN=n,NewRaw=0,NewN=0))
    (output/'manifest.json').write_text(json.dumps(specs,indent=2)+'\n')
    (output/'enrollment.json').write_text(json.dumps(stats,indent=2)+'\n')
    return output


def summarize(path,results,core):
    by=defaultdict(list)
    for row in results:
        by[row['Group']].append(row)
    report={}
    for name,rows in by.items():
        ob=rows[0]['Observations']
        counts={k:sum(z[k] for z in ob) for k in ob[0] if not k.endswith('NS') and k not in ('PeakStack','OutputHeight')}
        for z in rows[1:]:
            for metric,value in counts.items():
                require(sum(x[metric] for x in z['Observations'])==value,'nonrepeatable native work')
        report[name]=dict(**counts,runs=len(rows),samples=len(ob),cpu_ms=statistics.median(r['CPU'] for r in rows)/1e6,
                wall_ms=statistics.median(r['Wall'] for r in rows)/1e6,alloc_bytes=statistics.median(r['Alloc'] for r in rows),
                max_expression_stack=max(x['PeakStack'] for x in ob),heights=[x['OutputHeight'] for x in ob],
                stage_median_ms={k:statistics.median(sum(x[k] for x in r['Observations']) for r in rows)/1e6 for k in ob[0] if k.endswith('NS')})
    (path/'runs.json').write_text(json.dumps(results,separators=(',',':'))+'\n')
    (path/'summary.json').write_text(json.dumps(dict(core=core,arms=report),indent=2)+'\n')
    print(path.name,{k:(v['OldHeaders'],v['NewJoins'],round(v['cpu_ms'],3)) for k,v in report.items()},flush=True)


if __name__=='__main__':
    p=argparse.ArgumentParser();p.add_argument('case',nargs='?',choices=('sabre464','sabre','go49152'));p.add_argument('--prepare',action='store_true');p.add_argument('--build',action='store_true')
    p.add_argument('--rounds',type=int,default=9);p.add_argument('--samples',type=int,default=7);p.add_argument('--core',type=int,default=min(os.sched_getaffinity(0)))
    p.add_argument('--prepare-only',action='store_true')
    a=p.parse_args();os.sched_setaffinity(0,{a.core})
    if a.build:
        build_kernel()
        if a.case is None:
            raise SystemExit(0)
    require(a.case is not None,'missing original sample')
    where=prepare(a.case,a.samples) if a.prepare or a.prepare_only else OUT/a.case
    if a.prepare_only:
        raise SystemExit(0)
    kernel=OUT/'kernel'
    results=subprocess.check_output([kernel.resolve(),(where/'manifest.json').resolve(),str(a.rounds)])
    summarize(where,[json.loads(line) for line in results.splitlines()],a.core)
