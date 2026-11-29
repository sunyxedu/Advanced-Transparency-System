"""Open the same historical posting windows through selected and dense original files."""

from bisect import bisect_left
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory

from backward_radix_store import Common
from bench_all_key_window_archive import AREA
from check_version_page_service import load
from rank_page_cover import split_size
from selected_posting_store import write
from vindex_history import verify_positions


def check():
    source = AREA/"sabre8192"/"cut-all-keys"
    _, dates, _, _, posts, _, _ = load("sabre")
    ordered = sorted(posts)
    rng = Random(353331)
    asks = []
    terms = set()
    with Common(source, mapped=False) as oracle, TemporaryDirectory() as tmp:
        destination = Path(tmp)
        for f in source.iterdir():
            if f.is_file() and f.name not in ("post-perfect", "post-select"):
                (destination/f.name).hardlink_to(f)
        choices = [*rng.sample(range(len(ordered)), 60),
                   *sorted(range(len(ordered)), key=lambda i:len(posts[ordered[i]]))[-12:]]
        for i in choices:
            seq = posts[ordered[i]]
            slot = i + 1
            for cutoff in dates[::13]:
                count = bisect_left(seq, cutoff)
                if not count:
                    continue
                lo, hi = sorted(rng.choices(range(cutoff + 1), k=2))
                latest = rng.choice((False, True))
                page = oracle.page(slot, count, lo, hi, latest)
                root = oracle.post_root(slot, 0, count)
                asks.append((slot, count, cutoff, lo, hi, latest, root, page))
                stack = [(0, count)]
                while stack:
                    a, w = stack.pop()
                    if rng.randrange(8) == 0:
                        terms.add((slot, a, w))
                    if w > 1:
                        k = split_size(w)
                        stack.extend(((a, k), (a+k, w-k)))

        assert any((w & (w-1)) and a > 0 for _, a, w in terms)
        for selected in (set(), terms):
            write(destination, oracle, selected)
            with Common(destination, mapped=False) as restored:
                for slot, count, cutoff, lo, hi, latest, root, page in asks:
                    restored.begin_query()
                    assert restored.post_root(slot, 0, count) == root
                    proof = restored.page(slot, count, lo, hi, latest)
                    assert proof == page
                    seq = posts[ordered[slot-1]]
                    hits = seq[bisect_left(seq, lo):bisect_left(seq, hi)]
                    assert tuple(verify_positions(root, 0, cutoff, lo, hi, latest, proof)) == tuple(hits[-1:] if latest else hits)
    print(len(asks), "historical guarded windows reopened under empty and selected posting files;", len(terms), "stored words")


if __name__ == "__main__":
    check()
