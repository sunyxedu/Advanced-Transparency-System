"""Compare shared portable answer roots and ordinary raw answer enumeration under the original issuers."""

from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import process_time

from check_matched_vindex_pages import save_report
from check_signed_projection import load
from ct_cold_disclosure import TreeHash
from detached_graph_read import Trust
import external_prefix_caps as caps
from nested_postings import atom, join
from packed_digit_runs import require
import shared_window_codec as codec
import shared_window_service as service
from window_content_roots import AllEndingRanges, content_roots, native_ranges


BASE = Path('tmp/shared-window-service-2026-11-22')
OUT = Path('tmp/portable-window-answers-2026-11-25')


def direct(xs, a, b):
    if a == b:
        return None
    if a+1 == b:
        return xs[a]
    cut = a+(1 << ((b-a-1).bit_length()-1))
    return join(direct(xs,a,cut),direct(xs,cut,b))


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
    start = process_time()
    source = service.original_source(kind,trust,image,host,sumdb,context)
    result = dict(source_wire_bytes=len(context),issuer_image=image,signed_raw_size=source[2],
                  source_process_cpu=process_time()-start, cohorts={})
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
        native = {}
        raw_work, repeated_raw = 0,0
        answer_digest = sha256()
        for q,material,golden,sl,ref,span in zip(questions,old,truth,batch,roots,batch.spans,strict=True):
            require(tuple(sl) == material and sha256(caps.encode(material)).digest() == golden, 'wrong original raw response')
            raw_work += len(material)
            repeated_raw += sum(len(raw) for _,raw in material)
            if span not in native:
                leaves = [atom(p,TreeHash.leaf(raw)) for p,raw in material]
                native[span] = direct(leaves,0,len(leaves))
            require(native[span] == ref, 'noncanonical raw-content result identity')
            answer_digest.update(b'\0' if ref is None else b'\1'+ref.encode())
        selected = {span for span in batch.spans if span[1] < span[2]}
        result['cohorts'][job] = dict(requests=len(questions), indexed_occurrences=sum(map(len,batch.columns.values())),
                distinct_raw=len(batch.payloads), unique_body_bytes=sum(map(len,batch.payloads.values())),
                raw_answer_incidence=raw_work,materialized_body_bytes=repeated_raw,distinct_nonempty=len(selected),
                direct_deduplicated_joins=sum(b-a-1 for _,a,b in selected),native_schedule=dict(work),
                response_root_fingerprint=answer_digest.hexdigest(), flat_golden_sha256=sha256((at/'golden').read_bytes()).hexdigest(),
                body_wire_bytes=len(wire), measured_cpu=dict(original=old_cpu,factored=compact_cpu,content_roots=content_cpu))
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
