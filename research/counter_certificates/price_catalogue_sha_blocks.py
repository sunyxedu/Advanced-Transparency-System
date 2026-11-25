"""Price application SHA-256 preimage bytes and padding blocks in both true ordered-catalogue guests."""

import argparse
from collections import Counter,defaultdict
from pathlib import Path

from catalog_splice_epoch import untouched
from check_matched_vindex_pages import save_report
from carry_cut_splice_input import input_for
from ct_semantic_index import varint
from issued_catalog_splice import publish
from ordered_catalog_receipt import _decode,digest
from ordered_catalog_splice import coord_bytes,leaf
from packed_digit_runs import require
from rfc_source_batch import aligned_widths


class Meter:
    def __init__(self):
        self.table = {}

    def add(self, label, length, calls=1):
        row = self.table.setdefault(label,Counter())
        row.update(calls=calls,bytes=length*calls,blocks=((length+9+63)//64)*calls)

    def node(self,v,body):
        h = v.head
        size = len(b'ATS-sort-head-v1\0')+len(varint(h.n))+len(varint(h.height))+len(coord_bytes(h.lo))+32
        if h.n > 1:
            size += len(coord_bytes(h.hi))
        self.add('catalogue_header',size)
        if body:
            self.add('catalogue_children',len(b'ATS-sort-children-v1\0')+64)

    def totals(self):
        result = Counter()
        for row in self.table.values():
            result.update(row)
        return dict(result)


def run(case,end):
    d = input_for(case,end)
    by_position = defaultdict(list)
    for key,ps in d.names.items():
        for p in ps:
            by_position[p].append(key)
    raw_hashes = {}
    todo = list(d.history[-1])
    while todo:
        v = todo.pop()
        if v.head.n == 1:
            p = v.head.lo[1]
            require(raw_hashes.setdefault(p,v.head.body) == v.head.body,'inconsistent original leaf across keys')
        else:
            todo.extend((v.left,v.right))
    full,cut = Meter(),Meter()
    for m in (full,cut):
        m.add('source_genesis',len(b'CPCHAIN0'))
        m.add('parent_journal_id',len(d.prior))
    for k in d.names:
        cut.add('source_named_route',8+len(k))
    old = []
    n = p = 0
    cached_tiles = []
    stages = []
    for stage,heads in zip(d.stages,d.history,strict=True):
        stop = stage['end']
        group_counts = Counter()
        fresh = []
        mapped = 0
        for i in range(p,stop):
            ks = sorted(by_position.get(i,()))
            group_counts.update(ks)
            if ks:
                mapped += 1
                fresh.extend(leaf(k,i,raw_hashes[i]) for k in ks)
        for k in group_counts:
            full.add('source_named_route',8+len(k))
        full.add('source_posting_atom',48,len(fresh))
        cut.add('source_posting_atom',48,mapped)
        widths = list(aligned_widths(p,stop))
        full.add('raw_inside_frame_tiles',65,sum(w-1 for w in widths))
        carries = 0
        for width in widths:
            while cached_tiles and cached_tiles[-1] == width:
                width += cached_tiles.pop()
                carries += 1
            cached_tiles.append(width)
        for m in (full,cut):
            m.add('raw_carry',65,carries)
            m.add('raw_checkpoint_fold',65,len(cached_tiles)-1)
            m.add('source_posting_join',120,len(fresh)-len(group_counts))
            m.add('source_tile_statement',12+32*len(widths))
            m.add('source_group_statement',12+sum(73 if v == 1 else 89 for v in group_counts.values()))
            m.add('source_manifest_chain',8+32+124)
        keep = untouched(n,len(fresh))
        before = [m.totals() for m in (full,cut)]
        rebuilt,packet,info = publish(old,fresh)
        require([digest(v) for v in rebuilt] == [digest(v) for v in heads], 'unrelated priced authenticated root')
        todo = list(heads[keep:])
        while todo:
            v = todo.pop()
            full.node(v,v.head.n > 1)
            if v.head.n > 1:
                todo.extend((v.left,v.right))
        for v in fresh:
            cut.node(v,False)
        partial = _decode([digest(v) for v in old[keep:]],packet) if old[keep:] else []
        reused = {digest(v) for _,row in partial for v in row}
        todo = [r for r,_ in partial]
        while todo:
            v = todo.pop()
            opened = v.left is not None
            cut.node(v,opened)
            if opened:
                todo.extend((v.left,v.right))
        todo = list(rebuilt[keep:])
        while todo:
            v = todo.pop()
            if digest(v) in reused or v.head.n == 1:
                continue
            cut.node(v,True)
            todo.extend((v.left,v.right))
        changes = [dict(Counter(m.totals())-Counter(prev)) for m,prev in zip((full,cut),before,strict=True)]
        full_work = 3*sum(v.head.n for v in heads[keep:])-2*len(heads[keep:])
        cut_work = len(fresh)+2*info['joins']+3*info['old_pieces']-2*info['old_touched']
        require(changes[0].get('calls',0) == full_work and changes[1].get('calls',0) == cut_work,
                'directory-only hash budget differs from the executed guest paths')
        stages.append(dict(size=stop,catalogue_full=changes[0],catalogue_cut=changes[1]))
        p,n,old = stop,n+len(fresh),rebuilt
    result = dict(case=case,end=end,scope='application SHA only; proof-system verifier and prover are independently priced',
                  full=full.totals(),cut=cut.totals(),full_categories=full.table,cut_categories=cut.table,stages=stages)
    dest = Path('tmp/ordered-catalog-splice-2026-11-25')/f'{case}{end}-guest-hashes.json'
    save_report(dest,result)
    print(case,end,result['full'],result['cut'],flush=True)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('case',choices=('go','sabre'))
    cli.add_argument('end',type=int)
    args = cli.parse_args()
    run(args.case,args.end)
