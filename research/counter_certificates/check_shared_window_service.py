"""Reconstruct genuine prior 128-record services and exercise shared historical query evidence."""

from bisect import bisect_right
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace

import binary_historical_control as binary
from check_causal_graph_log import original
from check_signed_projection import load
import checkpoint_service as service
import compact_checkpoint_query as compact
from ct_balance_log import route
from detached_graph_read import Trust
import external_prefix_caps as caps
import group_boundary_log as groups
from packed_digit_runs import require
import registered_rows as registered
from shared_issuance_cover import Catalogue


@dataclass
class Original128:
    graph: Path
    host: Path
    notes: Path
    trust: object
    signature: list
    tree: object
    raw: tuple
    labels: list
    ordinary: object
    grouped: object
    sources: dict
    receipts: dict
    images: dict
    catalogues: dict
    views: dict
    requests: dict

    def postings(self, key, index=None):
        """Verified ordinary native directory path and positive materialized posting roots at one real issuance."""
        if index is None:
            index = self.sources["ordinary"][1].index
        state = self.views["ordinary"][index]
        arch = self.ordinary
        packet = arch.query(index,state.size,key,0,0,False)
        path = caps.decode(packet)[3]
        refs = compact.directory_roots(service.profile(),4,route(key),state.mapping,path)
        clock, versions = arch.versions.get(route(key), ((), ()))
        j = bisect_right(clock,state.size)-1
        head = versions[j] if j >= 0 else None
        nodes = [head.history] if head else []
        require(tuple(n.ref for n in nodes) == tuple(refs), "ordinary directory and chronological material differ")
        return path, nodes


def open128(case, *, temporary=Path("tmp")):
    require(case in ("sabre","go"), "unknown original workload")
    old = temporary/"horizon-projection-2026-11-21"
    source_inputs = temporary/"checkpoint-boundaries-2026-11-19"
    graph = old/(case+"128")
    abi = temporary/"ct-semantic-vm-2026-11-18"
    host = abi/"target/release/ct-semantic-host"
    notes = temporary/"monotone-graph-2026-11-21/go-note/check"
    is_ct = case == "sabre"
    trust = Trust(*load(graph,"trust"))
    cuts = [8,16,56,128] if is_ct else [16,20,128]
    args = SimpleNamespace(corpus=source_inputs/("sabre128.json" if is_ct else "go49152.json"), verifier=(
        Path(__file__).resolve().parent/"ct_public_prefix.py" if is_ct else notes), ct_log="sabre" if is_ct else None,
        reader=abi/"reader-policy", wasm=(temporary/"typed-belt-argument-2026-11-18/ct-golden.wasm" if is_ct else abi/"sumdb.wasm"),
        image=temporary/"streaming-source-2026-11-19"/("ct-fork" if is_ct else "go-fork")/"source.id",
        prefix_receipt=temporary/"recursive-source-2026-11-20"/("source-"+case)/str(len(cuts))/"source.receipt",
        receipt_host=host, cuts=cuts, bits=trust.bits, receipts=None, paused=None)
    p, tree, raw, names, frames, ends, _ = original(args)
    require(p.scope == trust.rules().scope, "different independently authenticated original policy or raw program")
    signature = load(graph,"signed-head")
    certified = {"ordinary":graph/"final-control/ordinary.receipt", "grouped":graph/"group-joint"/f"0-{len(cuts)}.receipt"}
    images = {"ordinary":(old/"final-binary_issuances.id").read_text().strip(),
              "grouped":(old/"final-registered_rows.id").read_text().strip()}
    sources = {"ordinary":binary.verify_source(trust,images["ordinary"],[certified["ordinary"]],host,signature,notes),
               "grouped":registered.verify_source(trust,images["grouped"],[certified["grouped"]],host,signature,notes,
                                                   grouped=True,joint_births=True)}
    require(sources["ordinary"][2:] == sources["grouped"][2:], "different signed original source")
    ordinary = binary.Archive(p,trust,tree,raw)
    raw = tuple(raw[:cuts[-1]])
    grouped = groups.Archive(p,tree,raw,joint_births=True)
    first = 0
    for frame,end in zip(frames,ends,strict=True):
        ordinary.append(frame,raw[first:end],names[first:end])
        grouped.append(frame,names[first:end])
        first = end
    grouped.release_through(grouped.states[-1].index)
    bundles = {"ordinary":load(graph/"ordinary","views"), "grouped":load(graph/"group-joint","views")}
    views = {"ordinary":[binary.at(sources["ordinary"],*v) for v in bundles["ordinary"]],
             "grouped":[registered.at(sources["grouped"],*v) for v in bundles["grouped"]]}
    for i, (b,g) in enumerate(zip(views["ordinary"],views["grouped"],strict=True)):
        require(b == ordinary.states[i].state and g.root == grouped.states[i].root and
                (g.cut.size,g.cut.raw,g.cut.continuation) == (b.size,b.raw,ordinary.states[i].vm),
                "publisher differs from actually proved source release")
    catalogues = {name:Catalogue(sources[name],mat) for name,mat in bundles.items()}
    requests = {"ordinary":load(graph/"ordinary","requests"), "grouped":load(graph/"group-packed","requests")}
    return Original128(graph,host,notes,trust,signature,tree,raw,names,ordinary,grouped,sources,certified,images,
                       catalogues,views,requests)
