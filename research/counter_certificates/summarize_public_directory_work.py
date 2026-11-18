"""Join paired cycle and CBOR observations after checking corpus, cut and result alignment."""

import argparse
import json
from math import ceil
from pathlib import Path
from statistics import median


def stats(values):
    values = sorted(values)
    return dict(count=len(values),total=sum(values),median=median(values),p95=values[ceil(.95*len(values))-1],
                p99=values[ceil(.99*len(values))-1],maximum=values[-1])


def summarize(reference,others):
    base = json.loads(reference.read_bytes())
    results = {}
    for path in [reference,*others]:
        row = json.loads(path.read_bytes())
        name = row.get("protocol","merkle")
        assert name not in results
        for field in ("corpus","root","cuts","window","warm_block","records","distinct_keys"):
            assert row[field] == base[field]
        totals = {}
        for r,b in zip(row["measurements"],base["measurements"],strict=True):
            assert (r["position"],r["keys"]) == (b["position"],b["keys"])
        for label,pairs in (
            ("all",list(zip(row["measurements"],base["measurements"],strict=True))),
            ("keyed",[(r,b) for r,b in zip(row["measurements"],base["measurements"]) if b["keys"]]),
            ("without_keys",[(r,b) for r,b in zip(row["measurements"],base["measurements"]) if not b["keys"]]),
            ("root_closures",[(r,b) for r,b in zip(row["measurements"],base["measurements"]) if r.get("root_closure")]),
        ):
            if pairs:
                totals[label] = dict(cycles=stats([r["cycles"] for r,_ in pairs]),
                                     witness=stats([r["witness_bytes"] for r,_ in pairs]),
                                     fewer_cycles=sum(r["cycles"]<b["cycles"] for r,b in pairs))
        for r,b in zip(row["packets"],base["packets"],strict=True):
            assert (r["pin"],r["latest"],r["returned"]) == (b["pin"],b["latest"],b["returned"])
        nontrivial = [r for r in row["packets"] if r["pin"]>0]
        totals["empty_packet"] = stats([r["bytes"] for r in nontrivial if not r["returned"]])
        totals["latest_packet"] = stats([r["bytes"] for r in nontrivial if r["latest"]])
        results[name] = totals
    return dict(corpus=base["corpus"],root=base["root"],cuts=base["cuts"],window=base["window"],
                warm_block=base["warm_block"],records=base["records"],distinct_keys=base["distinct_keys"],
                reference="merkle",profiles=results)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("reference",type=Path)
    p.add_argument("output",type=Path)
    p.add_argument("others",type=Path,nargs="+")
    a=p.parse_args()
    a.output.write_text(json.dumps(summarize(a.reference,a.others),indent=2)+"\n")
