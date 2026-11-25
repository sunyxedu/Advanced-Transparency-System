"""Generate complete old signed-name window transcripts from disk-resident digest and slot planes."""

import argparse
import gc
import json
from pathlib import Path
from time import perf_counter
import tracemalloc

from backward_radix_nav import FrozenNavigation
from backward_radix_nav_bank import RowBank, write
from measure_backward_radix_nav import histories, public_source, questions, signed_source, test_reader


def index_memory(path, indexed, access):
    gc.collect()
    tracemalloc.start()
    begin = perf_counter()
    with FrozenNavigation.open(path,indexed=indexed,access=access) as nav:
        memory, peak = tracemalloc.get_traced_memory()
        elapsed = perf_counter() - begin
        stats = nav.stats()
    tracemalloc.stop()
    return dict(live_python_bytes=memory,peak_python_bytes=peak,seconds_with_tracing=elapsed,**stats)


def check(case,size,directory,width,sample):
    src = signed_source(case,size) if width is None else public_source(case,size,width)
    rows, positions, dates, cuts, authority = src
    arc, raw = histories(rows,positions,dates,cuts)
    targets = questions(positions,dates)
    if sample and len(targets)>sample:
        targets = [targets[i*(len(targets)-1)//(sample-1)] for i in range(sample)]
    control = test_reader(arc,raw,rows,targets,lambda row:arc.tables[row.seq-1])
    digest_path = directory/"row-digests"
    write(digest_path,arc.bank)
    # The publication oracle, complete cell tables and reference row coordinates
    # are unavailable during every test below. Semantic payloads and raw evidence
    # are common, independently authenticated parts of the existing service.
    arc.bank = None
    arc.tables = None
    arc.writer.tables.clear()
    arc.writer.last = None
    result = dict(source=authority,common_digest_file_bytes=digest_path.stat().st_size,
                  common_semantic_payload_and_raw_evidence_additional=True,reference=control,methods={})
    for method in ("absolute","relative","wavelet"):
        path = directory/(method+".nav")
        modes = {}
        for access, indexed in (("pread",False),("mmap",True)):
            mem = index_memory(path,indexed,access)
            with FrozenNavigation.open(path,indexed=indexed,access=access) as nav:
                with RowBank(digest_path,nav,access=access) as archive:
                    arc.bank = archive
                    report = test_reader(arc,raw,rows,targets,nav.lookup)
                    for k in ("raw_returns","encoded_proof_bytes","answer_sha256","encoded_proof_sha256"):
                        assert report[k] == control[k]
                    modes[access] = dict(heap_at_open=mem,served=report,digests=archive.stats(),navigation=nav.stats())
                    if targets[0][0] == 0:
                        read_word = archive._word
                        archive._word = lambda i: bytes(32) if i == archive.count else read_word(i)
                        try:
                            test_reader(arc,raw,rows,targets[:1],nav.lookup)
                        except ValueError:
                            modes[access]["corrupt_genesis_body_rejected"] = True
                        else:
                            raise AssertionError("bad historical body under the same issued head")
                        finally:
                            archive._word = read_word
            arc.bank = None
        result["methods"][method] = modes
    (directory/"bank.json").write_text(json.dumps(result,indent=2)+"\n")
    print(case,size,control["queries"],control["raw_returns"],digest_path.stat().st_size,
          result["methods"]["wavelet"]["mmap"]["heap_at_open"]["live_python_bytes"],flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("case",choices=("go","sabre","argon"))
    p.add_argument("size",type=int)
    p.add_argument("directory",type=Path)
    p.add_argument("--public-width",type=int)
    p.add_argument("--sample",type=int,default=128)
    a = p.parse_args()
    if a.sample == 1:
        p.error("choose zero for all or at least two distinct endpoints")
    check(a.case,a.size,a.directory,a.public_width,a.sample)
