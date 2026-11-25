"""Convert the certified general word set to direct runs and check every saved native digest."""

import argparse
from hashlib import sha256
import json
import os

from bench_native_block_price import OUT, problem
from check_matched_vindex_pages import save_report
from check_vindex_lifetime_cache import RAW
from packed_digit_runs import require
import raw_native_fringe_store as runs
from raw_rfc_lifetime_store import Store


def export(case, guard, core):
    os.sched_setaffinity(0, {core})
    dates, _, _, _, _, plan, _, jobs, _, paid, _, _, _, _, _, _ = problem(case, False, True)
    folder = OUT / case / f"all-words-guard-{guard}"
    old = folder / "words.cache"
    certificate = json.loads((folder / "certificate.json").read_bytes())
    require(certificate["attained"] and sha256(old.read_bytes()).hexdigest() == certificate["saved_word_file_sha256"],
            "stored native placement differs from its original certificate")
    native = Store(RAW / case, old, dates, plan.roots)
    try:
        words = {node for node in range(len(plan.values)) if native.keep.at(node)[0]}
    finally:
        native.close()
    require(len(words) == certificate["selected"] and jobs.cost(paid | words) == int(certificate["cost"]),
            "physical words do not attain the certified expected work")
    layout = runs.write(folder, plan, words)
    reader = runs.Store(RAW / case, folder, dates, plan.roots)
    try:
        for node in words:
            require(reader.value(plan._first[node], plan.span_size(node)) == plan.values[node],
                    "wrong original physical hash at the saved address")
        require(reader.work["word_reads"] == len(words) and
                not reader.work["join_hashes"] and not reader.work["leaf_hashes"],
                "the run index did not reopen every certified word directly")
    finally:
        reader.close()
    save_report(folder / "direct.json", layout)
    print(case, guard, len(words), layout["fringe_words"], "native words validated", flush=True)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("case")
    p.add_argument("--guard", type=int, default=2)
    p.add_argument("--core", type=int, required=True)
    a = p.parse_args()
    export(a.case, a.guard, a.core)
