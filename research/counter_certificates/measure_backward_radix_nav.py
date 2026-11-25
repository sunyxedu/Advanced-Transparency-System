"""Price seekable private helpers against the same historical names, native proofs and raw rows."""

import argparse
from bisect import bisect_left
from collections import defaultdict
from dataclasses import replace
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from time import perf_counter, process_time

from backward_radix_nav import FrozenNavigation, Navigation
from backward_radix_nav_literal import Literal, write as write_literal
from backward_radix_nav_wire import bytes_for
from backward_radix_service import Archive, read_window
from ct_cold_disclosure import TreeHash
from external_prefix_caps import encode
from laminar_rank_log import frontier, hashes
from rank_page_cover import Directory
from vindex_history import verify_raw_records


def signed_source(case, size):
    from backward_radix_source import AREA, bind, prepare, stock_journal
    job = prepare(case, size)
    receipt = AREA / (case + str(size)) / "receipt"
    statement = job.expected
    if receipt.exists():
        statement = stock_journal(receipt)
        if statement != job.expected:
            raise ValueError("genuine source program did not issue the reconstructed history")
    registered = bind(statement, job.original.trust, job.original.signed, job.original.notes)
    return (job.records, job.original.names, job.dates, job.cuts,
            dict(original_signed_size=registered, verified_new_receipt=receipt.exists(),
                 expected_journal_sha256=sha256(statement).hexdigest(),
                 receipt_bytes=receipt.stat().st_size if receipt.exists() else None))


def public_source(case, size, width):
    from check_named_prefix_patricia import inputs, calendar
    rows, labels, _, sample, _, _ = inputs(case, size)
    by_key = defaultdict(list)
    for i, names in enumerate(labels):
        for name in set(names):
            by_key[name].append(i)
    return (rows, by_key, calendar(case, size, width), None,
            dict(original_signed_size=sample.signed_size, verified_new_receipt=False,
                 basis="validated public raw prefix and existing Wasm mapped locally for this calendar"))


def histories(rows, positions, dates, cuts):
    raw = Directory(TreeHash, True)
    for data in rows:
        raw.append_leaf(TreeHash.leaf(data))
    arc = Archive(profile=1, capture=True)
    by_epoch = [defaultdict(list) for _ in dates]
    for name, ps in positions.items():
        for p in ps:
            e = bisect_left(dates, p + 1)
            if e < len(dates):
                by_epoch[e][name].append(p)
    for e, (date, group) in enumerate(zip(dates, by_epoch, strict=True), 1):
        published = arc.publish(date, group)
        if cuts is not None:
            cut = cuts[e]
            assert (published.seq, published.slots, published.root, raw.at(date).root) == (
                cut.seq, cut.slots, cut.last, cut.raw)
    # Price the same two digest planes in all arms, including a terminal hop.
    if hasattr(arc.bank[0],"columns"):
        arc.bank = [replace(row,columns=None) for row in arc.bank]
    arc.navigation_pins = ([(cut.seq,cut.last) for cut in cuts] if cuts is not None else
                           [(seq,arc.bank[seq-1].root) for seq in arc.cuts])
    return arc, raw


def questions(positions, dates):
    names = sorted(positions)
    active = sorted(names, key=lambda k: (-len(positions[k]), k))[0]
    rng = Random(9162)
    answers = []
    for e, end in enumerate([0, *dates]):
        for name in [active, b"backward-never-present.invalid", *[rng.choice(names) for _ in range(6)]]:
            for latest, span in [(True, end), (False, min(end, 7))]:
                lo = end - span
                actual = positions.get(name, ())
                selected = list(actual[bisect_left(actual,lo):bisect_left(actual,end)])
                if latest:
                    selected = selected[-1:]
                answers.append((e, end, name, lo, end, latest, selected))
    return answers


def test_reader(arc, raw, rows, queries, lookup):
    answers = sha256()
    wire = sha256()
    byte_count = count = hops = 0
    start, cpu = perf_counter(), process_time()
    for epoch, end, key, lo, hi, latest, gold in queries:
        seq,root = arc.navigation_pins[epoch]
        assert seq == arc.cuts[epoch]
        response = arc.window(epoch,key,lo,hi,latest,lookup)
        returned = list(read_window(seq,root,end,key,lo,hi,latest,1,response))
        raw_head = raw.at(end)
        members = tuple(rows[p] for p in returned)
        side = frontier(raw_head, returned)
        actual = verify_raw_records(end,raw_head.root,tuple(returned),members,hashes(side))
        assert gold == returned
        answers.update(encode(actual))
        packet = encode([response, members, side])
        wire.update(packet)
        byte_count += len(packet)
        count += len(returned)
        hops += len(response[0][2])
    return dict(queries=len(queries), raw_returns=count, row_hops=hops,
                answer_sha256=answers.hexdigest(), encoded_proof_sha256=wire.hexdigest(),
                encoded_proof_bytes=byte_count, seconds=perf_counter()-start, cpu=process_time()-cpu)


def experiment(case, size, directory, public_width, refresh_wavelet=False):
    if public_width is None:
        rows, positions, dates, cuts, authority = signed_source(case, size)
    else:
        rows, positions, dates, cuts, authority = public_source(case,size,public_width)
    directory.mkdir(parents=True, exist_ok=True)
    arc, raw = histories(rows,positions,dates,cuts)
    targets = questions(positions, dates)
    bank = arc.bank
    results = dict(case=case,size=size,epochs=dates, normalized_state_writes=len(bank),
                   registered_slots=bank[-1].slots,row_digest_bytes=32*len(bank),
                   common_row_slot_and_capacity_bytes=2*bytes_for(bank[-1].slots)*len(bank),
                   comparing_private_address_plane=True, authority=authority,methods={})
    capture = lambda row: arc.tables[row.seq-1]
    gold = test_reader(arc,raw,rows,targets,capture)
    results["original_capture"] = gold
    path = directory / "literal.nav"
    if refresh_wavelet:
        previous = json.loads((directory / "summary.json").read_text())
        assert previous["original_capture"]["encoded_proof_sha256"] == gold["encoded_proof_sha256"]
        results["methods"] = previous["methods"]
        report = None
    else:
        report = write_literal(path,bank,1,capture)
    relative = None
    for label in (["wavelet"] if refresh_wavelet else ["literal","absolute","relative","wavelet"]):
        if refresh_wavelet:
            path = directory / "wavelet.nav"
            report = results["methods"][label]["storage"]
            assert path.stat().st_size == report["file_bytes"]
        elif label != "literal":
            if label == "wavelet":
                nav = relative
            else:
                start = perf_counter()
                nav = Navigation(profile=1, absolute=label == "absolute")
                for row in bank:
                    nav.append(row.slot)
                elapsed = perf_counter() - start
                if label == "relative":
                    relative = nav
            path = directory / (label + ".nav")
            start = perf_counter()
            report = nav.write(path,format="wavelet" if label=="wavelet" else "postings")
            report.update(append_seconds=elapsed, write_seconds=perf_counter()-start)
            del nav
        arms = {}
        for mode, indexed in [("pread", False), ("mmap", True)]:
            start = perf_counter()
            reader = (Literal(path,mode) if label == "literal" else
                      FrozenNavigation.open(path,access=mode,indexed=indexed))
            with reader:
                startup = perf_counter() - start
                result = test_reader(arc,raw,rows,targets,reader.lookup)
                for field in ("raw_returns","encoded_proof_bytes","encoded_proof_sha256","answer_sha256"):
                    assert result[field] == gold[field]
                arms[mode] = dict(startup_seconds=startup, requests=result, **reader.stats())
        results["methods"][label] = dict(storage=report, readers=arms)
    candidates = ["relative"]
    if results["methods"]["wavelet"]["storage"]["within_jump_budget"]:
        candidates.append("wavelet")
    results["selected_linear_navigation"] = min(candidates,key=lambda name:results["methods"][name]["storage"]["file_bytes"])
    (directory / "summary.json").write_text(json.dumps(results,indent=2)+"\n")
    print(case,size,len(bank),[(name,x["storage"]["file_bytes"]) for name,x in results["methods"].items()],
          gold["queries"],gold["raw_returns"],authority,flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("case", choices=("go","sabre","argon"))
    parser.add_argument("size", type=int)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--public-width", type=int,
                        help="replay the full public Wasm sample with this alternate release cadence")
    parser.add_argument("--refresh-wavelet", action="store_true", help="retest the previously saved wavelet archive")
    args = parser.parse_args()
    experiment(args.case,args.size,args.directory,args.public_width,args.refresh_wavelet)
