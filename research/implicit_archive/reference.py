"""Load frozen comparators without changing their import paths on disk."""
import importlib.util
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


sized = load('implicit_archive_sized_reference', HERE.parent/'prefix_sizes/model.py')
topology = sized.topology
previous = sys.modules.get('model')
sys.modules['model'] = topology
try:
    stream = load('implicit_archive_stream_reference', HERE.parent/'radix_four/stream.py')
finally:
    if previous is None:
        del sys.modules['model']
    else:
        sys.modules['model'] = previous
