"""Verify an actual signed-prefix inclusion needs the newly retained non-perfect native operand."""

from pathlib import Path
from shutil import copyfile
from tempfile import TemporaryDirectory

from bench_native_block_price import OUT
from check_backward_radix_frame import refuses
from check_vindex_lifetime_cache import RAW
from ct_cold_disclosure import TreeHash
from external_prefix_caps import decode
from raw_native_fringe_store import HEADER, COORDINATE, Store
from rfc_catalog_query import inclusion_path, verify_inclusion


def run(case):
    dates, roots, _ = decode((OUT / case / "causal-competition" / "origin").read_bytes())
    good = OUT / case / "unrestricted-bounds" / "exchanged"
    with TemporaryDirectory() as tmp:
        folder = Path(tmp)
        (folder / "raw-runs").hardlink_to(good / "raw-runs")
        file = folder / "raw-suffix"
        copyfile(good / "raw-suffix", file)
        original = Store(RAW / case, folder, dates, roots)
        try:
            (start, span), location = next(iter(original.offsets.items()))
            e = dates.index(start + span)
            item = TreeHash.leaf(original.raw.row(start - 1))
            path = inclusion_path(original.cut(e), start - 1)
            verify_inclusion(dates[e], start - 1, item, roots[e], path)
        finally:
            original.close()
        with file.open("r+b") as writer:
            writer.seek(location)
            byte = writer.read(1)[0]
            writer.seek(location)
            writer.write(bytes([byte ^ 1]))
        altered = Store(RAW / case, folder, dates, roots)
        try:
            wrong = inclusion_path(altered.cut(e), start - 1)
            assert path != wrong
            refuses(verify_inclusion, dates[e], start - 1, item, roots[e], wrong)
        finally:
            altered.close()
        with file.open("r+b") as writer:
            writer.seek(HEADER.size)
            writer.write(COORDINATE.pack(0, span))
        refuses(Store, RAW / case, folder, dates, roots)
    print(case, "original inclusion restored; altered native hash and malformed address rejected")


if __name__ == "__main__":
    import sys
    run(sys.argv[1])
