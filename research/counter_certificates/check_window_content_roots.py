"""Compare shared portable answer roots and ordinary raw answer enumeration under the original issuers."""

from hashlib import sha256
import json
from pathlib import Path
from random import Random
from resource import RUSAGE_CHILDREN, getrusage
from time import perf_counter, process_time
from unittest.mock import patch

from check_ct_certified_service import policy
from check_matched_vindex_pages import save_report
from check_signed_projection import load
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from nested_postings import atom, join
import nested_postings
from packed_digit_runs import require
import shared_window_codec as codec
import shared_window_service as service
from window_content_roots import AllEndingRanges, content_roots, native_ranges
from shared_window_outputs import compile_windows


BASE = Path('tmp/shared-window-service-2026-11-22')
OUT = Path('tmp/portable-window-answers-2026-11-25')


def direct(xs, a, b, combine=join):
    if a == b:
        return None
    if a+1 == b:
        return xs[a]
    cut = a+(1 << ((b-a-1).bit_length()-1))
    return combine(direct(xs,a,cut,combine),direct(xs,cut,b,combine))


def model():
    rng = Random(15432)
    for n in range(1,45):
        leaves = [atom(2*i,sha256(bytes([i])).digest()) for i in range(n)]
        all_spans = [(a,b) for a in range(n+1) for b in range(a,n+1)]
        target = dict((s,direct(leaves,*s)) for s in all_spans)
        stream = AllEndingRanges()
        for i,v in enumerate(leaves,1):
            answers = stream.append(v)
            require(answers == [target[i-m,i] for m in range(i+1)], 'wrong chronological reference')
        for ss in (all_spans,rng.choices(all_spans,k=n),[(0,n)]):
            terms = set()
            def visit(a,b):
                if b-a >= 2 and (a,b) not in terms:
                    terms.add((a,b))
                    m = a+(1 << ((b-a-1).bit_length()-1))
                    visit(a,m)
                    visit(m,b)
            for a,b in ss:
                visit(a,b)
            got,cost = native_ranges(leaves,ss)
            require(all(got[s] == target[s] for s in ss) and
                    cost['perfect_joins']+cost['ragged_joins'] == len(terms),
                    'sparse schedule disagrees with independent native expression oracle')
    c = service.Coverage([(3,5,[(4,b'row')])])
    try:
        compile_windows({b'k':c},[[0,9,b'',b'k',2,6,False,b'']])
    except ValueError:
        pass
    else:
        raise ValueError('uncovered raw window accepted by shared slices')
    print('44 exhaustive raw-capacity ranges and all sampled exact hash schedules passed',flush=True)


def evidence(case,kind,workloads):
    lookup = Path('tmp/horizon-projection-2026-11-21')
    folder = BASE/case/kind
    trust = Trust(*load(lookup/(case+'128'),'trust'))
    name = 'final-binary_issuances.id' if kind == 'ordinary' else 'final-registered_rows.id'
    image = (lookup/name).read_text().strip()
    host = Path('tmp/ct-semantic-vm-2026-11-18/target/release/ct-semantic-host')
    sumdb = Path('tmp/monotone-graph-2026-11-21/go-note/check')
    context = (folder/'context.cbor').read_bytes()
    start,wall = process_time(),perf_counter()
    prior = getrusage(RUSAGE_CHILDREN)
    source = service.original_source(kind,trust,image,host,sumdb,context)
    child = getrusage(RUSAGE_CHILDREN)
    result = dict(source_wire_bytes=len(context),issuer_image=image,signed_raw_size=source[2],
                  source_process_cpu=process_time()-start, source_wall=perf_counter()-wall,
                  source_child_cpu=child.ru_utime+child.ru_stime-prior.ru_utime-prior.ru_stime,cohorts={})
    for job in workloads:
        at = folder/job
        questions = service.read_questions(codec.decode((at/'request').read_bytes()))
        wire = (at/'full-key').read_bytes()
        packet = codec.decode(wire)
        truth = caps.decode((at/'golden').read_bytes())
        t = process_time()
        old = service.verify(kind,source,questions,packet)
        old_cpu = process_time()-t
        t = process_time()
        batch = service.verify(kind,source,questions,packet,factor_answers=True)
        compact_cpu = process_time()-t
        require(len(batch) == len(old) == len(questions) == len(truth), 'wrong complete request set')
        t = process_time()
        roots,work = content_roots(batch)
        content_cpu = process_time()-t
        paid = {}
        def remember(a,b):
            result = join(a,b)
            paid[a,b] = result
            return result
        # Extra control only. These hash inputs and results have already been authenticated by the same reader.
        with patch.object(nested_postings,'join',remember):
            paid_batch = service.verify(kind,source,questions,packet,factor_answers=True)
        again,paid_work = content_roots(paid_batch,known_joins=paid)
        require(again == roots,'retained source digests changed portable content')
        direct_fresh = 0
        def saved_join(a,b):
            nonlocal direct_fresh
            if (a,b) in paid:
                return paid[a,b]
            direct_fresh += 1
            return join(a,b)
        native = {}
        raw_work, repeated_raw = 0,0
        answer_digest = sha256()
        for q,material,golden,sl,ref,span in zip(questions,old,truth,batch,roots,batch.spans,strict=True):
            require(tuple(sl) == material and sha256(caps.encode(material)).digest() == golden, 'wrong original raw response')
            raw_work += len(material)
            repeated_raw += sum(len(raw) for _,raw in material)
            if span not in native:
                leaves = [atom(p,TreeHash.leaf(raw)) for p,raw in material]
                native[span] = direct(leaves,0,len(leaves),saved_join)
            require(native[span] == ref, 'noncanonical raw-content result identity')
            answer_digest.update(b'\0' if ref is None else b'\1'+ref.encode())
        selected = {span for span in batch.spans if span[1] < span[2]}
        result['cohorts'][job] = dict(requests=len(questions), indexed_occurrences=sum(map(len,batch.columns.values())),
                distinct_raw=len(batch.payloads), unique_body_bytes=sum(map(len,batch.payloads.values())),
                raw_answer_incidence=raw_work,materialized_body_bytes=repeated_raw,distinct_nonempty=len(selected),
                direct_deduplicated_joins=sum(b-a-1 for _,a,b in selected),native_schedule=dict(work),
                paid_original_join_pairs=len(paid),direct_fresh_with_paid=direct_fresh,
                joint_fresh_with_paid=work['perfect_joins']+work['ragged_joins']-paid_work['reused_original_joins'],
                response_root_fingerprint=answer_digest.hexdigest(), flat_golden_sha256=sha256((at/'golden').read_bytes()).hexdigest(),
                body_wire_bytes=len(wire), measured_cpu=dict(original=old_cpu,factored=compact_cpu,content_roots=content_cpu))
        if job == 'one':
            bad = [v[:] for v in questions]
            bad[0][7] = bytes([bad[0][7][0]^1])+bad[0][7][1:]
            try:
                service.verify(kind,source,bad,packet,factor_answers=True)
            except ValueError:
                pass
            else:
                raise ValueError('different original historical pin accepted')
            additional = {}
            for mode in ('literal-per-request','raw-policy-replay'):
                path = at/mode
                data = codec.decode(path.read_bytes())
                if mode == 'raw-policy-replay':
                    wasm = Path('tmp/typed-belt-argument-2026-11-18/ct-golden.wasm') if case == 'sabre' else host.parents[2]/'sumdb.wasm'
                    with policy(host.parents[2]/'reader-policy',wasm,trust.policy) as mapper:
                        checked = service.verify(kind,source,questions,data,project=mapper,factor_answers=True)
                else:
                    checked = service.verify(kind,source,questions,data,factor_answers=True)
                require([tuple(v) for v in checked] == old, 'another normal source mode changed the complete response')
                additional[mode] = len(path.read_bytes())
            result['other_original_modes'] = additional
    save_report(OUT/(case+'-'+kind+'.json'),result)
    return result


if __name__ == '__main__':
    import argparse
    opt = argparse.ArgumentParser()
    opt.add_argument('case',nargs='?',choices=['go','sabre'])
    opt.add_argument('--kind',choices=['ordinary','grouped'],default='ordinary')
    args = opt.parse_args()
    if args.case is None:
        model()
    else:
        evidence(args.case,args.kind,['one','sparse-32','sparse-256','disjoint-key-windows','dense'])
