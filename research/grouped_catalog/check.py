"""Run exact model checks and optionally record reproducible evidence."""

import argparse
import hashlib
import json
import platform
import unittest
from pathlib import Path

import test_model


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    suite = unittest.defaultTestLoader.loadTestsFromModule(test_model)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    evidence = {
        "kind": "exact-model-correctness",
        "scope": "group sharing, historical group selection, native leaf evaluation",
        "not_validated": ["packed archive implementation", "worst-case publication",
                          "complete protocol security", "performance", "novelty"],
        "python": platform.python_version(),
        "tests": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "counts": test_model.COUNTS,
        "sources_sha256": {
            name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
            for name in ["model.py", "test_model.py", "check.py"]
        },
    }
    if args.evidence:
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
