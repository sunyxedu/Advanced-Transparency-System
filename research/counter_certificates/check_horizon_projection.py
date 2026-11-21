"""Compare every projected original cell with independently retained native snapshots."""

import json

import causal_graph_log as graph
from causal_graph_receipt import Certificate
from check_causal_graph_log import fixture, reject
from horizon_projection import View, allocated, last_cut, legacy_opening
import monotone_graph as merkle


def capture(p, tree, raw, labels, frames, cuts):
    archive = graph.Archive(p, tree, [])
    snapshots, halves, original = [], [], []

    def save():
        index = len(archive.cuts)-1
        proof = archive.graph.opening([p.at(2, index)])
        assert last_cut(p, archive.graph.root, index, proof) == archive.cuts[index]
        snapshots.append(archive.graph.cells.copy())
        halves.append(archive.graph.nodes[2])
        original.append(proof)

    save()
    for frame, end in zip(frames, cuts, strict=True):
        start = len(archive.records)
        archive.records.extend(raw[start:end])
        archive.append(frame, labels[start:end])
        save()
    return archive, snapshots, halves, original


def exact(p, archive, snapshots, halves, originals):
    opened = earlier_spends = same_frame = 0
    addresses = list(range(p.layout.width))
    for index, (cut, cells, left, native) in enumerate(zip(archive.cuts, snapshots, halves, originals, strict=True)):
        root = archive.roots[index]
        assert legacy_opening(p, archive.graph, index, root, cut, left) == native
        certificate = Certificate(p.scope, root, index, cut)
        view = View(p, archive.graph.root, certificate)
        needed = [addr for addr in addresses if allocated(p, index, cut, addr)]
        result = view.cells(addresses, archive.graph.opening(needed))
        assert result == {addr:cells.get(addr) for addr in addresses}
        for addr, value in result.items():
            if value is not None and addr < p.stride:
                item = graph.Resource.parse(value)
                earlier_spends += value != archive.graph.cells[addr]
                same_frame += bool(item.spender) and item.death == item.row.born
        opened += len(result)
        if index < len(archive.cuts)-1:
            newer = archive.graph.opening([p.at(2, index)])
            assert merkle.read(p.layout, archive.graph.root, [p.at(2, index)], newer)[p.at(2,index)] == cut.wire()
            reject(lambda: last_cut(p, archive.graph.root, index, newer))
        reject(lambda: legacy_opening(p, archive.graph, index, root, cut, bytes(32)))
        empty = p.at(3, 0)
        assert view.cells([empty], None) == {empty:None}
        reject(lambda: view.cells([empty], b'unused'))
    return dict(cell_positions=opened, rewind_spends=earlier_spends, same_frame_spent_rows=same_frame,
                verified_native_cut_openings=len(originals))


def main():
    p, tree, raw, labels, frames, cuts, _ = fixture()
    archive, snapshots, halves, native = capture(p, tree, raw, labels, frames, cuts)
    result = exact(p, archive, snapshots, halves, native)
    assert result['rewind_spends'] > 0 and result['same_frame_spent_rows'] > 0
    return result


if __name__ == '__main__':
    print(json.dumps(main()))
