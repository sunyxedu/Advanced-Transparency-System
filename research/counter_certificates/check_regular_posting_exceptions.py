"""Check regular POST, the identical-kernel control, positive exceptions and direct empty fallback."""

from contextlib import ExitStack
from functools import lru_cache
from pathlib import Path
from random import Random
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import patch

from backward_radix_store import Common, write_source_files
from ct_cold_disclosure import TreeHash
from rank_page_cover import split_size
from regular_posting_exceptions import FILENAME, Store, extra_size, write
from selected_posting_store import write as write_selected
from vindex_history import verify_positions


def count_calls(fn):
    with patch.object(TreeHash, 'join', wraps=TreeHash.join) as joins, patch.object(TreeHash, 'leaf', wraps=TreeHash.leaf) as leaves:
        value = fn()
        return value, joins.call_count + leaves.call_count


def check():
    rng = Random(72718)
    rows = [bytes([i % 7]) for i in range(150)]
    evens = tuple(range(0, len(rows), 2))
    posts = ((), tuple(range(len(rows))), (), evens, evens)
    cases = checked = 0
    for grain in (1, 8, 64, 256):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            dest = root / 'archive'
            dest.mkdir()
            write_source_files(root, rows, posts, [b'test'], grain=grain)
            for f in Common.filenames:
                (dest / f).hardlink_to(root / f)
            with Common(root) as stock:
                assert not hasattr(stock, 'post_backend')
                labels = set()
                asks = []
                for slot in range(1, len(posts)):
                    positions = posts[slot]
                    if not positions:
                        continue
                    for n in (1, 5, 13, 32, 69, len(positions)):
                        stack = [(0, n)]
                        while stack:
                            start, w = stack.pop()
                            if (slot != len(posts) - 1 and (w & (w - 1) or w < grain)
                                    and (rng.randrange(4) == 0 or start == 0)):
                                labels.add((slot, start, w))
                            if w > 1:
                                k = split_size(w)
                                stack.extend(((start, k), (start + k, w - k)))
                        cutoff = positions[n - 1] + 1
                        for low, high in ((0, 0), (0, cutoff), tuple(sorted(rng.choices(range(cutoff + 1), k=2)))):
                            for latest in (False, True):
                                asks.append((slot, n, cutoff, low, high, latest))

                total = len(stock.positions)
                assert any(w & (w - 1) and a > 0 for _, a, w in labels)
                assert not (dest / FILENAME).exists() and write(dest, stock, []) == 0
                with Common(dest, mapped=False) as fallback:
                    assert not hasattr(fallback, 'post_backend') and set(fallback.files) == set(stock.files)
                    assert count_calls(lambda: fallback.post_root(1, 0, 69)) == count_calls(lambda: stock.post_root(1, 0, 69))
                used = write(dest, stock, labels)
                assert used == (dest / FILENAME).stat().st_size == extra_size(total, len(labels))
                for mapped in (False, True):
                    with ExitStack() as stack:
                        restored = stack.enter_context(Common(dest, mapped=mapped))
                        control = stack.enter_context(Common(root, mapped=mapped))
                        same_kernel = Store.baseline(control)
                        stack.callback(same_kernel.close)
                        control.post_root = lru_cache(maxsize=256)(same_kernel.root)
                        assert same_kernel.file is None and not same_kernel.words
                        assert set(restored.files) == set(stock.files) | {FILENAME}
                        routed = stack.enter_context(Common(dest, mapped=mapped))
                        selected = routed.post_backend.exception_slots()
                        assert selected == {slot for slot, _, _ in labels} == {1, 3}
                        assert routed.post_backend.enable_slot_routing() == selected
                        matching = stack.enter_context(Common(root, mapped=mapped))
                        empty_kernel = Store.baseline(matching)
                        stack.callback(empty_kernel.close)
                        assert not empty_kernel.exception_slots()
                        assert empty_kernel.enable_slot_routing(slots=selected) == selected
                        for invalid_slots in ((), {0, *selected}, {1, 3, 7}):
                            with TestCase().assertRaises(ValueError):
                                routed.post_backend.enable_slot_routing(slots=invalid_slots)
                        for slot, n, cutoff, low, high, latest in asks:
                            for reader in (control, stock, restored, routed, matching):
                                reader.begin_query()
                            before, original_calls = count_calls(lambda: stock.post_root(slot, 0, n))
                            assert count_calls(lambda: control.post_root(slot, 0, n)) == (before, original_calls)
                            result, actual_calls = count_calls(lambda: restored.post_root(slot, 0, n))
                            assert result == before and actual_calls <= original_calls
                            assert count_calls(lambda: matching.post_root(slot, 0, n)) == (before, original_calls)
                            assert count_calls(lambda: routed.post_root(slot, 0, n)) == (before, actual_calls)
                            if (slot, 0, n) in labels:
                                assert actual_calls == 0
                            page = restored.page(slot, n, low, high, latest)
                            assert page == control.page(slot, n, low, high, latest) == stock.page(slot, n, low, high, latest)
                            assert page == routed.page(slot, n, low, high, latest) == matching.page(slot, n, low, high, latest)
                            hits = [v for v in posts[slot][:n] if low <= v < high]
                            assert tuple(verify_positions(before, 0, cutoff, low, high, latest, page)) == tuple(hits[-1:] if latest else hits)
                            checked += 1
                        with patch.object(routed, '_post_root', wraps=routed._post_root) as regular_call, \
                                patch.object(routed.post_backend, 'root', wraps=routed.post_backend.root) as extra_call:
                            routed.post_backend.enable_slot_routing()
                            routed.post_root(4, 0, 13)
                            routed.post_root(3, 0, 13)
                            routed.post_root(3, 0, 13)
                            regular_call.assert_called_once_with(4, 0, 13)
                            extra_call.assert_called_once_with(3, 0, 13)

                leaf = next(iter(labels))
                snapshot = (dest / FILENAME).read_bytes()
                invalids = [[leaf, leaf], [(0, 0, 1)], [(1, 0, len(rows) + 1)], [(1, 1, 2)]]
                if grain <= len(rows):
                    invalids.append([(1, 0, grain)])
                for invalid in invalids:
                    with TestCase().assertRaises(ValueError):
                        write(dest, stock, invalid)
                    assert (dest / FILENAME).read_bytes() == snapshot
                (dest / FILENAME).write_bytes(b'wrong-id' + snapshot[8:])
                with TestCase().assertRaises(ValueError):
                    Common(dest)
                (dest / FILENAME).write_bytes(snapshot)
                write_selected(dest, stock, [])
                with TestCase().assertRaises(ValueError):
                    Common(dest)
                (dest / 'post-select').unlink()
                assert write(dest, stock, ()) == 0 and not (dest / FILENAME).exists()
                with Common(dest) as fallback:
                    assert not hasattr(fallback, 'post_backend')
                    assert fallback.post_root(1, 0, 69) == stock.post_root(1, 0, 69)
                cases += 1
    print(cases, 'stock grains,', checked, 'historical guarded proofs and equal-kernel controls')


if __name__ == '__main__':
    check()
