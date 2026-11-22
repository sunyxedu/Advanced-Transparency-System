"""Reconstruct genuine prior 128-record services and exercise shared historical query evidence."""

from bisect import bisect_right
import argparse
from copy import deepcopy
from dataclasses import dataclass
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from types import SimpleNamespace

import binary_historical_control as binary
from check_causal_graph_log import original
from check_ct_certified_service import policy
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
import shared_window_codec as transport
import shared_window_plan as planner
import shared_window_service as sessions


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
    reader: Path
    wasm: Path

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
                       catalogues,views,requests,args.reader,args.wasm)


def workloads(data, case):
    base = data.requests["ordinary"]
    order = list(range(len(base)))
    Random(381078).shuffle(order)
    selected = {"one": sorted(order[:1]), "sparse-32": sorted(order[:32]), "sparse-256": sorted(order[:256]),
                "dense": list(range(len(base)))}
    keys = sorted({r[3] for r in base})
    by_count = sorted(keys,key=lambda k:(-sum(k in group for group in data.labels),k))
    focus = [by_count[0],by_count[len(by_count)//2],by_count[-1]]
    result = {name:(ids,None) for name,ids in selected.items()}
    qs = []
    for p in (2,8,19,39,68,99,121,128):
        i = next(j for j,s in enumerate(data.views["ordinary"]) if s.size>=p)
        for key in focus:
            for latest in (False,True):
                qs.append([i,p,data.tree.at(p).root,key,max(0,p-2),p,latest,None])
    result["disjoint-key-windows"] = (None,qs)
    return result


def wanted(data,requests):
    positions = {}
    for i,names in enumerate(data.labels):
        for key in set(names):
            positions.setdefault(key,[]).append(i)
    result = []
    for _,_,_,key,lo,hi,latest,_ in requests:
        hits = [(i,data.raw[i]) for i in positions.get(key,()) if lo<=i<hi]
        result.append(tuple(hits[-1:] if latest else hits))
    return result


def question_wire(requests):
    return sessions.pack_questions(requests)


def invalid_controls(data, kind, out):
    source = data.sources[kind]
    views = data.views[kind]
    index = source[1].index
    size,root,aux = sessions.release(kind,views[index])
    archive = data.ordinary if kind=="ordinary" else data.grouped
    producer = sessions.Prover(kind,source,archive,views,data.catalogues[kind],data.tree,data.raw,data.labels)
    key = max(producer.positions,key=lambda k:len(producer.positions[k]))
    pin = size - 1
    q = [index,pin,data.tree.at(pin).root,key,0,pin,True,aux]
    result = producer.hits(key,0,pin,True)
    require(result and result[0]>0,"expected a historical latest with a nontrivial excluded prefix")
    packet = producer.produce([q],{key:[producer.band(index,key,0,pin,True)]})
    require(sessions.verify(kind,source,[q],packet) == wanted(data,[q]),"good latest native proof failed")
    checks = []
    def reject(label,job):
        try:
            job()
        except ValueError:
            checks.append(label)
        else:
            raise AssertionError("unexpected accepting shared raw query: "+label)
    def verify(query,body):
        wire, _ = transport.encode(body)
        return sessions.verify(kind,source,[query],transport.decode(wire))
    for label,field,val in (("latest-as-complete",6,False),("false-original-raw-pin",2,bytes(32)),
                             ("false-issued-source-root",7,bytes(32))):
        wrong=q.copy();wrong[field]=val
        reject(label,lambda:verify(wrong,packet))
    for label,field,val in (("missing-band",3,[[]]),("extra-issued-proof",1,packet[1]+b"x")):
        wrong=deepcopy(packet);wrong[field]=val
        reject(label,lambda:verify(q,wrong))
    original = data.raw[result[0]]
    def corrupt(value):
        if type(value) is list:
            return [corrupt(v) for v in value]
        return b"different source record" if type(value) is bytes and value == original else value
    changed = corrupt(packet)
    require(changed != packet,"genuine exposed raw record is missing")
    reject("altered-native-payload",lambda:verify(q,changed))
    encoded = question_wire([q])
    encoded[-1][0][2] += 1
    reject("unknown-shared-key",lambda:sessions.read_questions(transport.decode(transport.encode(encoded)[0])))
    reject("cyclic-transport",lambda:transport.restore(caps.encode([[[-1]],-1]),3))
    dest = out/kind
    dest.mkdir(parents=True,exist_ok=True)
    (dest/"rejections.json").write_text(json.dumps(checks,indent=2)+"\n")
    return checks


def band_costs(packet):
    return dict(bands=sum(map(len,packet[3])), directories=len(packet[1]), raw_attachment=len(caps.encode(packet[2])))


def comparison(data, case, kind, workload, ids, extra, output, *, dense_legacy=True):
    archive = data.ordinary if kind=="ordinary" else data.grouped
    cert = data.sources[kind]
    views = data.views[kind]
    prover = sessions.Prover(kind,cert,archive,views,data.catalogues[kind],data.tree,data.raw,data.labels)
    if ids is None:
        q = [[*r[:-1],sessions.release(kind,views[r[0]])[2]] for r in extra]
    else:
        q = [data.requests[kind][i] for i in ids]
    truth = wanted(data,q)
    golden = [sha256(caps.encode(answer)).digest() for answer in truth]
    if ids is not None:
        old_answers = load(data.graph,"answers")
        require(golden == [old_answers[i] for i in ids],"different original WASM output")
    req,req_options = transport.encode(question_wire(q))
    require(sessions.read_questions(transport.decode(req)) == q,"different detached request stream")
    context = caps.encode([data.receipts[kind].read_bytes(),data.signature])
    source = sessions.original_source(kind,data.trust,data.images[kind],data.host,data.notes,context)
    require(source[1:] == cert[1:],"independent receipt produced different state")
    plans, evals = planner.plan(prover,q)
    evidence = {name:prover.produce(q,plan) for name,plan in plans.items()}
    evidence["raw-policy-replay"] = prover.replay(q)
    if dense_legacy or workload!="dense":
        if ids is not None:
            folder,key = ("ordinary","best") if kind=="ordinary" else ("group-packed","packets")
            all_packets = load(data.graph/folder,key)
            wire = [caps.decode(all_packets[i]) for i in ids]
        else:
            wire = [caps.decode(archive.best(i,n,k,lo,hi,last) if kind=="ordinary" else
                                groups.query(archive,i,n,k,lo,hi,last)) for i,n,_,k,lo,hi,last,_ in q]
        evidence["literal-per-request"] = prover.individual(q, wire)
    sizes = {}
    directory = output/case/kind/workload
    directory.mkdir(parents=True,exist_ok=True)
    (output/case/kind/"context.cbor").write_bytes(context)
    (directory/"request").write_bytes(req)
    (directory/"golden").write_bytes(caps.encode(golden))
    # Check the actual decoded byte stream before comparing its cold-session costs.
    cached = {}
    for name, packet in evidence.items():
        if name!="literal-per-request":
            identity = sha256(caps.encode(packet)).digest()
        else:
            identity = None
        if identity is not None and identity in cached:
            sizes[name] = dict(sizes[cached[identity]], duplicate_of=cached[identity])
            continue
        payload, options = transport.encode(packet)
        if name == "raw-policy-replay":
            with policy(data.reader,data.wasm,data.trust.policy) as project:
                checked = sessions.verify(kind,source,q,transport.decode(payload),project=project)
        else:
            checked = sessions.verify(kind,source,q,transport.decode(payload))
        require(checked == truth, "wrong historical raw answer from batched evidence")
        sizes[name] = dict(transport_options=options, wire_bytes=len(payload), cold_response=len(context)+len(payload),
                           cold_round_trip=len(context)+len(payload)+len(req))
        if name not in ("literal-per-request","raw-policy-replay"):
            sizes[name].update(band_costs(packet))
        if name == "raw-policy-replay":
            sizes[name].update(original_records=len(packet[3]), original_bytes=sum(map(len,packet[3])),
                               additional_wasm_bytes_if_missing=data.wasm.stat().st_size)
        (directory/name).write_bytes(payload)
        if identity is not None:
            cached[identity] = name
    selected = min((k for k in sizes if k!="raw-policy-replay"),key=lambda k:sizes[k]["wire_bytes"])
    unique = {i for answer in truth for i,_ in answer}
    record_bytes = sum(len(data.raw[i]) for i in unique)
    result = dict(kind=kind,workload=workload,requests=len(q),keys=len({r[3] for r in q}),pins=len({r[1] for r in q}),
                  original_issuances=len({r[0] for r in q}),answered_rows=sum(map(len,truth)),
                  returned_bytes=sum(len(v) for a in truth for _,v in a),unique_returned_positions=len(unique),
                  unique_returned_bytes=record_bytes,raw_request_wire=len(req),request_options=req_options,
                  source_receipt_bytes=data.receipts[kind].stat().st_size,signed_attachment_bytes=len(caps.encode(data.signature)),
                  actual_context_bytes=len(context),signed_tree_size=source[2],semantic_prefix=128,
                  priced_candidates=evals,selected=selected,alternatives=sizes)
    (directory/"summary.json").write_text(json.dumps(result,indent=2)+"\n")
    return result


def detached(case, kind, directory, workloads):
    """The query verifier receives approved configuration and wires. It does not open a producer archive."""
    tmp = Path("tmp")
    archived = tmp/"horizon-projection-2026-11-21"
    trust = Trust(*load(archived/(case+"128"),"trust"))
    image = (archived/("final-binary_issuances.id" if kind=="ordinary" else "final-registered_rows.id")).read_text().strip()
    abi = tmp/"ct-semantic-vm-2026-11-18"
    host = abi/"target/release/ct-semantic-host"
    ctx = (directory/"context.cbor").read_bytes()
    sumdb = tmp/"monotone-graph-2026-11-21/go-note/check"
    wasm = tmp/"typed-belt-argument-2026-11-18/ct-golden.wasm" if case=="sabre" else abi/"sumdb.wasm"
    for name in workloads:
        folder = directory/name
        q = sessions.read_questions(transport.decode((folder/"request").read_bytes()))
        source = sessions.original_source(kind,trust,image,host,sumdb,ctx)
        expected = caps.decode((folder/"golden").read_bytes())
        record = json.loads((folder/"summary.json").read_bytes())
        verified = []
        for strategy, metrics in record["alternatives"].items():
            if "duplicate_of" in metrics:
                require(metrics["duplicate_of"] in verified, "unproved duplicate query session")
                verified.append(strategy)
                continue
            packet = (folder/strategy).read_bytes()
            require(len(packet) == metrics["wire_bytes"] and len(ctx)+len(packet) == metrics["cold_response"],
                    "incorrect declared cold wire bytes")
            body = transport.decode(packet)
            if strategy == "raw-policy-replay":
                with policy(abi/"reader-policy",wasm,trust.policy) as project:
                    answers = sessions.verify(kind,source,q,body,project=project)
            else:
                answers = sessions.verify(kind,source,q,body)
            require([sha256(caps.encode(v)).digest() for v in answers] == expected, "different original answer transcript")
            verified.append(strategy)
        if (folder/"assets.json").exists():
            import shared_window_assets as assets
            tariff=json.loads((folder/"assets.json").read_bytes())
            exact_wire=(folder/"asset-menu-exact").read_bytes()
            native_wire=(folder/"asset-menu-native").read_bytes()
            blob=transport.decode(exact_wire)
            native=assets.decode(blob,len({r[3] for r in q}))
            require(len(blob)==tariff["minimum"] and native==transport.decode(native_wire)
                    and len(ctx)+min(len(exact_wire),len(native_wire))==tariff["smallest_cold"],
                    "different optimized native session file or byte accounting")
            results=sessions.verify(kind,source,q,native)
            require([sha256(caps.encode(v)).digest() for v in results]==expected,"different optimized raw response")
            verified.append("global-asset-menu")
        (folder/"detached.json").write_text(json.dumps(dict(requests=len(q),signed_size=source[2],verified=verified))+"\n")


def report(folder):
    tested={}
    for case in ("sabre","go"):
        tested[case]={}
        for kind in ("ordinary","grouped"):
            root=folder/case/kind
            choices={}
            for path in sorted(root.glob("*/summary.json")):
                info=json.loads(path.read_bytes())
                trace=json.loads((path.parent/"detached.json").read_bytes())
                require(trace["requests"]==info["requests"] and set(info["alternatives"])<=set(trace["verified"]),
                        "an original query method is not independently verified")
                selected=info["selected"]
                sizes=info["alternatives"]
                joint=json.loads((path.parent/"assets.json").read_bytes())
                require("global-asset-menu" in trace["verified"],"missing joint menu validation")
                choices[path.parent.name]=dict(requests=info["requests"],request_wire=info["raw_request_wire"],
                    records_returned_once=info["unique_returned_positions"],returned_unique_bytes=info["unique_returned_bytes"],
                    ordinary_output_work_bytes=info["returned_bytes"],signed_head=info["signed_tree_size"],
                    receipt=info["source_receipt_bytes"],context=info["actual_context_bytes"],
                    shared_individual=sizes["literal-per-request"]["cold_response"],band_policy=selected,
                    band=sizes[selected]["cold_response"],global_assets=joint["smallest_cold"],
                    exact_native_asset_objective=joint["minimum"],asset_closure_calls=joint["closure_solves"],
                    raw_policy_replay=sizes["raw-policy-replay"]["cold_response"],
                    raw_policy_optional_module=sizes["raw-policy-replay"]["additional_wasm_bytes_if_missing"])
            tested[case][kind]=choices
    (folder/"signed-comparison.json").write_text(json.dumps(tested,indent=2)+"\n")


def price_assets(data, case, kind, workload, ids, extra, out):
    import shared_window_assets as assets
    views=data.views[kind]
    prover=sessions.Prover(kind,data.sources[kind],data.ordinary if kind=="ordinary" else data.grouped,
                           views,data.catalogues[kind],data.tree,data.raw,data.labels)
    q = ([[*r[:-1],sessions.release(kind,views[r[0]])[2]] for r in extra] if ids is None else
         [data.requests[kind][i] for i in ids])
    folder=out/case/kind/workload
    request=sessions.read_questions(transport.decode((folder/"request").read_bytes()))
    require(request==q,"different archived request set")
    expected=caps.decode((folder/"golden").read_bytes())
    context=(folder.parent/"context.cbor").read_bytes()
    source=sessions.original_source(kind,data.trust,data.images[kind],data.host,data.notes,context)
    plans,_=planner.plan(prover,q)
    blob,info=assets.choose(prover,q,plans)
    (folder/"asset-menu").write_bytes(blob)
    native=assets.decode(blob,len({r[3] for r in q}))
    packed,options=transport.encode(native)
    (folder/"asset-menu-native").write_bytes(packed)
    actual=sessions.verify(kind,source,q,transport.decode(packed))
    require([sha256(caps.encode(v)).digest() for v in actual]==expected,"different jointly priced answer")
    encoded,blob_options=transport.encode(blob)
    require(transport.decode(encoded)==blob,"different losslessly encoded asset plan")
    (folder/"asset-menu-exact").write_bytes(encoded)
    info.update(context_bytes=len(context),traversals=len(q),transport_options=options,
                transmitted_native=len(packed),transmitted_fixed=len(encoded),fixed_transport_options=blob_options,
                smallest_cold=len(context)+min(len(packed),len(encoded)))
    (folder/"assets.json").write_text(json.dumps(info,indent=2)+"\n")
    print(case,kind,workload,info["minimum"],info["smallest_cold"],info["closure_solves"],flush=True)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("case",choices=("sabre","go"))
    cli.add_argument("kind",choices=("ordinary","grouped"))
    cli.add_argument("output",type=Path)
    cli.add_argument("--workload",action="append",choices=("one","sparse-32","sparse-256","dense","disjoint-key-windows"))
    cli.add_argument("--skip-dense-legacy",action="store_true")
    cli.add_argument("--negative",action="store_true")
    cli.add_argument("--detached",action="store_true")
    cli.add_argument("--assets",action="store_true")
    cli.add_argument("--report",action="store_true")
    a = cli.parse_args()
    if a.report:
        report(a.output)
        return
    if a.detached:
        detached(a.case,a.kind,a.output/a.case/a.kind,
                 a.workload or ("one","sparse-32","sparse-256","disjoint-key-windows","dense"))
        return
    data = open128(a.case)
    if a.negative:
        print(a.case,a.kind,invalid_controls(data,a.kind,a.output/a.case))
        return
    samples = workloads(data,a.case)
    for name in a.workload or samples:
        if a.assets:
            price_assets(data,a.case,a.kind,name,*samples[name],a.output)
            continue
        result = comparison(data,a.case,a.kind,name,*samples[name],a.output,dense_legacy=not a.skip_dense_legacy)
        print(a.case,a.kind,name,result["selected"],result["alternatives"][result["selected"]]["cold_response"],flush=True)


if __name__ == "__main__":
    main()
