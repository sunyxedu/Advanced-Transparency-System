"""Compare identical current-head and historical gap queries with different publication deadlines."""

import argparse
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from time import process_time

from block_lifetime_archive import Reader, pack_archive
from block_lifetime_directory import Publisher, answer
from check_four_slot_workloads import load
import external_prefix_caps as wire
from packed_digit_runs import require
from insured_lifetime_directory import Insured

AREA = Path('tmp/block-lifetime-2026-11-23')


def packet(proof):
    row, path = proof
    return wire.encode([row.key, row.head, row.following,
                        [[int(right), ref.count, ref.digest] for right, ref in path]])


def workload(frames):
    rng = Random(3611)
    keys = sorted({k for f in frames for k in f})
    hot = Counter(k for f in frames for k in f).most_common(1)[0][0]
    missing = sha256(b'permanently missing test route').digest()
    require(missing not in keys, 'fixture miss is present')
    result = []
    state = {}
    for frame in [{}, *frames]:
        state.update(frame)
        queries = (hot, rng.choice(list(frame)) if frame else hot, rng.choice(keys), missing)
        result.append([(k, state.get(k)) for k in queries])
    return result


def run(frames, points, width, insured=False, method="sqrt", catalogue=False):
    start = process_time()
    pub = Insured(width, method=method) if insured else Publisher(width, method=method)
    for f in frames:
        pub.append(f)
    pub.flush()
    build = process_time() - start
    start = process_time()
    archive = pack_archive(pub,catalogue=catalogue)
    save = process_time() - start
    start = process_time()
    read = Reader(archive)
    load_time = process_time() - start
    sizes = []
    path_lengths = []
    start = process_time()
    for t, qs in enumerate(points):
        root = pub.roots[t]
        require(read.root(t) == root, 'mismatched held root')
        for k, truth in qs:
            proof = read.open(t, k)
            require(answer(root, k, proof) == truth, 'wrong original terminal or absent gap')
            path_lengths.append(len(proof[1]))
            sizes.append(len(packet(proof)))
    elapsed = process_time() - start
    return dict(accepted=sum(d[3] for d in pub.decisions) if insured else None,
                scheduled=len(pub.decisions) if insured else None, joins=pub.joins, boundary_joins=pub.joins - pub.top_joins - pub.local_joins, inside_joins=pub.local_joins,
                top_joins=pub.top_joins, archive_bytes=len(archive), checked=len(sizes),
                bytes_per_proof=sum(sizes)/len(sizes), max_siblings=max(path_lengths),
                archive_sha256=sha256(archive).hexdigest(), publish_seconds=build,
                pack_seconds=save, open_archive_seconds=load_time, query_seconds=elapsed)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('case', choices=('go', 'sabre', 'argon'))
    parser.add_argument('--repeats', type=int, default=3)
    parser.add_argument('--insured', action='store_true')
    parser.add_argument('--method', choices=('sqrt','alon','dyadic','linear','linear-density'), default='sqrt')
    parser.add_argument('--catalogue',action='store_true')
    parser.add_argument('--widths',nargs='+',type=int)
    args = parser.parse_args()
    dates, edits, _, origin = load(args.case, 0 if args.case == 'go' else 32)
    frames = [{k.to_bytes(32, 'big'): h.posting for _, k, h in f} for f in edits]
    points = workload(frames)
    out = dict(original=origin, releases=len(dates), changes=sum(map(len, frames)), measurements={})
    AREA.mkdir(parents=True, exist_ok=True)
    for w in dict.fromkeys(args.widths or [1, 4, 16, 64, len(frames)]):
        trials = [run(frames, points, w, args.insured, args.method, args.catalogue) for _ in range(args.repeats)]
        result = dict(trials[0])
        for k in result:
            if k.endswith('seconds'):
                result[k] = median(trial[k] for trial in trials)
            else:
                require(all(trial[k] == result[k] for trial in trials), 'non-reproducible archive or proof')
        out['measurements'][w] = result
        print(args.case, w, result['joins'], result['archive_bytes'], round(result['publish_seconds'], 4),
              round(result['bytes_per_proof'], 1), flush=True)
    out['median_repetitions'] = args.repeats
    out['method'] = args.method
    suffix = '' if args.method == 'sqrt' else '-' + args.method
    if args.catalogue:
        suffix += '-catalogue'
    (AREA / (args.case + ('-insured' if args.insured else '') + suffix + '.json')).write_text(json.dumps(out, indent=2) + '\n')


if __name__ == '__main__':
    main()
