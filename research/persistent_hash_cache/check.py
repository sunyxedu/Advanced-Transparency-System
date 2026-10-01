"""Run exact caching diagnostics; optionally retain counts and source fingerprints."""

import argparse
import hashlib
import json
import platform
import unittest
from pathlib import Path

import test_model
from model import optimal_layer_reads


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_model)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    examples = []
    for height in (16, 32, 64, 128, 256, 512, 1024, 4096):
        budget = height * height
        bands = next(d for d in range(1, height + 1)
                     if 2 * optimal_layer_reads(height, d) - height <= budget)
        reads = optimal_layer_reads(height, bands)
        examples.append({"height_log2_leaves": height,
                         "reads_plus_hashes_budget": budget,
                         "minimum_cached_layers": bands - 1,
                         "terminal_reads": reads,
                         "recomputed_parent_hashes": reads - height})
    evidence = {
        "kind": "exact-finite-model-checks",
        "scope": ["fixed binary tree and fixed proper-internal cache subset",
                  "SHA-256 old-root membership paths versus independent byte oracle",
                  "contracted-tree terminal and parent-hash counts",
                  "integer forms of maximum and average cache-depth inequalities",
                  "balanced-layer optimum and fresh-update version retention"],
        "not_validated": ["adaptive cache layouts", "all historical proof algorithms",
                          "general authenticated-data-structure lower bounds",
                          "succinct or native implementation", "complete log protocol",
                          "cryptographic security level", "performance", "novelty"],
        "version_lookup": "binary-search comparisons counted separately from digest reads",
        "python": platform.python_version(),
        "tests": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "counts": test_model.COUNTS,
        "exact_layer_cost_examples_not_timings": examples,
        "sources_sha256": {
            name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
            for name in ("model.py", "test_model.py", "check.py")
        },
    }
    if args.evidence:
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
