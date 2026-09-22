"""Keep the last outer input outside the prefix MMB.

This changes the root topology, not the delayed source schedule. The
underlying mixed-radix source and unbuffered topology remain frozen.
"""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location('buffered_hybrid', HERE.parent/'hybrid_radix/model.py')
base = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = base
spec.loader.exec_module(base)

Profile = base.Profile


def outer_bag(nodes, mode, flat_limit, buffered):
    if not buffered or len(nodes) == 1:
        return base.bag(nodes, mode, flat_limit)
    return base.join((base.bag(nodes[:-1], mode, flat_limit), nodes[-1]))


def root(n, profile, mode='nested', flat_limit=0, buffered=True):
    ranges = [base.bag(group, mode, flat_limit) for group in base.partition(base.peaks(n, profile))]
    return outer_bag(ranges, mode, flat_limit, buffered)


def common_cut(m, n, profile, flat_limit=0, buffered=True):
    old, new = root(m, profile, flat_limit=flat_limit, buffered=buffered), root(n, profile, flat_limit=flat_limit, buffered=buffered)
    return old, new, base.common_cut(old, new)
