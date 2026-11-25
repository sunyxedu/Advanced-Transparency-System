"""Verify the capped-work publisher on real old roots and directly compare its complete retained histories."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path

from bench_one_level_publishers import LOCAL,inputs
from bench_posting_block_catalog import PRIOR,windows
from catalog_splice_storage import IssuedWriter,Writer
from check_carry_splice_source import archive_input,compress
from check_matched_vindex_pages import save_report
from external_prefix_caps import decode,encode
from local_cap_catalog_epoch import publish,verify
from ordered_catalog_receipt import digest
from packed_digit_runs import require


OUT = Path('tmp/bounded-macro-publisher-2026-11-25')


def check(case,budget):
    leaves,schedule,arms = inputs(case)
    old,pins,accepted = [],[],[]
    full,issued = Writer(leaves),IssuedWriter(leaves)
    work = Counter()
    original = arms['local-cap1']
    start = matching = 0
    for (t,n),(_,raw,_,reference) in zip(schedule,original,strict=True):
        fresh = leaves[start:n]
        old,packet,cost = publish(old,fresh,closed=full.catalogue,split_budget=budget)
        claim = [digest(v) for v in old]
        pins,checked = verify(start,pins,fresh,packet,claimed=claim)
        require(all(cost[k] == v for k,v in checked.items()),'different native update work at the cold old root')
        matching += pins == reference
        accepted.append([t,raw,n,pins])
        issued.issue(n,old)
        start = n
        work.update(cost)
        work['separately_compressed_epoch_proof'] += len(compress(packet)[0])
    identity = sha256(encode([b'ATS-limited-macro-v1',budget,case,accepted])).digest()
    out = OUT/str(budget)/case
    out.mkdir(parents=True,exist_ok=True)
    full.write(out/'full.rows',identity)
    issued.write(out/'issued.rows',identity)
    (out/'authorized.cbor').write_bytes(encode(accepted))
    source = LOCAL/case
    require(decode((source/'authorized.cbor').read_bytes()) == original,'changed exact comparison')
    control = json.loads((source/'report.json').read_bytes())
    other_windows = json.loads((source/'matched-held.json').read_bytes())
    if accepted == original:
        require(len(issued.a) == control['issued_nodes'],'different closure for the same issued roots')
        if not work['budget_fallbacks']:
            require(len(full.a) == control['full_nodes'],'different native histories without a budget fallback')
        query = other_windows['arms']['local-cap1']
    else:
        posts,_ = archive_input(PRIOR/case)
        counts = Counter({k:len(posts[k]) for k in sorted(posts,key=lambda k:(posts[k][0],k))})
        result = windows(PRIOR/case,out/'issued.rows',identity,accepted,None,posts,counts,'macro',controls=())
        require(result['answers'] == other_windows['answers'],'different records under two height-capped layouts')
        query = result['arms']['macro']
    report = dict(case=case,split_budget=budget,occurrences=len(leaves),epochs=len(schedule),matching_roots=matching,
                  full_nodes=len(full.a),issued_nodes=len(issued.a),full_bytes=(out/'full.rows').stat().st_size,
                  issued_bytes=(out/'issued.rows').stat().st_size,work=dict(work),held_queries=query,
                  queries_reused_after_byte_identical_issued_roots=(accepted == original),
                  exact_control={k:control[k] for k in ('full_nodes','issued_nodes','full_bytes','issued_bytes')})
    save_report(out/'report.json',report)
    print(case,budget,matching,len(schedule),work['budget_fallbacks'],report['issued_nodes'],report['issued_bytes'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--budget',type=int,default=8)
    cli.add_argument('cases',nargs='+')
    args = cli.parse_args()
    for case in args.cases:
        check(case,args.budget)
