"""Run delayed-forest geometry checks without performance experiments."""

import argparse
import hashlib
import json
import platform
import unittest
from pathlib import Path

import test_delayed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    result = unittest.TextTestRunner(verbosity=2).run(
        unittest.defaultTestLoader.loadTestsFromModule(test_delayed))
    evidence = {
        "kind": "delayed-forest-exact-geometry",
        "scope": "fractional readiness, negative-prefix obligations, extension refinement and linear-job quotas",
        "not_validated": ["resumable native builders", "actual work constants", "arena growth",
                          "complete protocol security", "performance", "novelty"],
        "python": platform.python_version(),
        "tests": result.testsRun,
        "failures": len(result.failures),
        "errors": len(result.errors),
        "counts": test_delayed.COUNTS,
        "sources_sha256": {
            name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest()
            for name in ("delayed.py", "test_delayed.py", "check_delayed.py")
        },
    }
    if args.evidence:
        args.evidence.write_text(json.dumps(evidence, indent=2) + "\n")
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
