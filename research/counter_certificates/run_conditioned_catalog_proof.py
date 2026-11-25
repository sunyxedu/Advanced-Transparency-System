"""Run the one matched Sabre464 proof only after the previous stock proof was independently checked."""

import argparse
import fcntl
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys
from time import sleep

from build_ordered_catalog_cut_source import AREA
from check_ordered_catalog_source import AREA as ORIGINAL, HOST, ID
from ct_semantic_index import verified_journal
from packed_digit_runs import require


HERE = Path(__file__).resolve().parent


def run(wait):
    old = ORIGINAL/"sabre464"
    out = AREA/"sabre464"
    with (out/"sequence.lock").open("a") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX)
        # stock.verified is written by the original, separate host verify. verified.json
        # is the original multi-query receipt audit. A manual independent re-verification
        # may write the very same verified journal to stock.reverified instead.
        while True:
            complete = (old/"receipt").exists() and (
                (old/"stock.reverified").exists() or
                ((old/"stock.verified").exists() and (old/"verified.json").exists()))
            if complete: break
            require(wait, "original stock verification has not finished")
            sleep(10)
        gold = (old/"expected").read_bytes()
        original = verified_journal(HOST,ID.read_text().strip(),old/"receipt")
        marker = old/("stock.reverified" if (old/"stock.reverified").exists() else "stock.verified")
        require(original == gold == marker.read_bytes() == (out/"expected").read_bytes() == (out/"cut.journal").read_bytes(),
                "different old source, raw heads, CARRY chain or issued catalogue roots")
        (out/"original-reverified.json").write_text(json.dumps(dict(
            image=ID.read_text().strip(),certificate_sha256=sha256((old/"receipt").read_bytes()).hexdigest(),
            journal_sha256=sha256(original).hexdigest(),marker=str(marker)),indent=2)+"\n")
        prior_configuration = json.loads((old/"resource-configuration.json").read_bytes())
        pool = prior_configuration["hard_cpu_ids"]
        threads = prior_configuration["RAYON_NUM_THREADS"]
        require(threads == 10 and len(set(pool)) == threads,"unexpected original 10-core proof control")
        subprocess.run(["taskset","--cpu-list",",".join(map(str,pool)),sys.executable,
                        HERE/"check_ordered_catalog_cut_source.py","prove","sabre","464","--threads",str(threads)],
                       check=True)
        subprocess.run([sys.executable,HERE/"check_cut_catalog_crossover.py"],check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--wait",action="store_true")
    run(parser.parse_args().wait)
