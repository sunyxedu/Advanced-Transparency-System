"""Unify storage roles and report the measured tradeoffs of original-grammar archive readers."""

import json

from check_matched_vindex_pages import CASES, DATED, MODES, OUT, PAGED, PAGES
from packed_digit_runs import require


def storage(mode, files, common, original):
    """Physical bytes for the complete service, counting the aliased native perfect hashes once."""
    if mode in MODES:
        sizes = original['maps'][mode]
        meta = original['calendar_common' if mode == 'calendar' else 'common']
        roots = sizes.get('extreme', 0) + meta.get('root_ids', 0)
        site = sum(meta.get(k, 0) for k in ('branch_sites', 'bits', 'leaf_sites'))
        headers = meta['header'] + sizes['header']
        directory = sum(sizes.values()) - sizes['header'] - sizes.get('extreme', 0) + site
        tickets = sum(meta.values()) - meta['header'] - meta.get('root_ids', 0) - site
        require(roots + headers + directory + tickets == files[mode] +
                files['calendar-common' if mode == 'calendar' else 'common'], 'packed file size mismatch')
    else:
        roots = files['roots']
        headers = 0
        directory = files['nodes' if 'nodes' in files else 'pages']
        tickets = files['values']
    parts = dict(directory=directory, roots=roots, format_headers=headers, posting_tickets=tickets,
                 key_text=common['keys'], posting_positions=common['positions'], posting_perfect=common['perfect'],
                 raw_records=common['raw.frames'], raw_offsets=common['raw.offsets'], raw_perfect=common['raw.perfect'])
    total = sum(parts.values())
    point = (directory + roots + headers + tickets + common['keys'] +
             (common['perfect'] if mode in MODES else 0))
    require(total == sum(files.values()) + sum(common[k] for k in
            ('positions', 'perfect', 'raw.frames', 'raw.offsets', 'raw.perfect') if k not in files),
            'full files and physical roles disagree')
    return dict(by_role=parts, full_service=total, point_files=point)


def case_summary(case):
    raw = json.loads((OUT / (case + '.json')).read_text())
    original = json.loads((DATED / CASES[case] / 'storage.json').read_text())
    page_path = PAGES / (case + '-4096-1024-256') / 'report.json'
    parent = json.loads(page_path.read_text())['layouts']
    common = raw['shared_files']
    modes = {}
    overhead = None
    for mode, rec in raw['physical'].items():
        counts = rec['heldout']
        directory = counts['blocks_directory']
        extra = counts['transaction_blocks'] - directory
        non_directory = {role.removeprefix('blocks_'): count for role, count in counts.items()
                         if role.startswith('blocks_') and role != 'blocks_directory'}
        billed = storage(mode, rec['files'], common, original)
        modes[mode] = dict(directory=directory, all_blocks=counts['transaction_blocks'], other_only=extra,
                           roles=non_directory, overlap=sum(non_directory.values()) - extra,
                           bytes=billed, **rec.get('unmetered_median', {}))
        if mode in PAGED:
            require(directory == parent[mode]['heldout']['aligned_page_blocks'], 'page baseline diverged')
            require(extra == sum(non_directory.values()), 'native page files should be disjoint')
            if overhead is None:
                overhead = non_directory
            require(overhead == non_directory, 'shared original key, value, and root pages differ')
    all_page_controls = {}
    for mode, rec in parent.items():
        disk = rec['archive']
        native = rec['heldout']['aligned_page_blocks']
        # All these readers share the same 20-byte root header, fixed-width per-epoch pointer
        # and the original key/value file offsets. The independently metered layouts
        # above reproduce their shared terminal and root block sets.
        all_page_controls[mode] = dict(directory=native, all_blocks=native+sum(overhead.values()),
                                       full_service=disk['bytes']+disk['root_index']+sum(common.values()))
        if mode in PAGED:
            require(all_page_controls[mode]['all_blocks'] == modes[mode]['all_blocks'] and
                    all_page_controls[mode]['full_service'] == modes[mode]['bytes']['full_service'],
                    'reconstructed page control differs from its measured physical files')
    return dict(dates=len(raw['calendar']), transactions=raw['transactions'], queries=raw['queries'],
                query_sha256=raw['query_sha256'], response_sha256=raw['response_sha256'],
                genuine_service=raw['genuine_service'], methods=modes,
                existing_page_controls=all_page_controls, page_shared_types=overhead)


if __name__ == '__main__':
    report = {case: case_summary(case) for case in CASES}
    (OUT / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    for name, row in report.items():
        print(name, row['transactions'], row['queries'])
        for mode, r in row['methods'].items():
            timing = round(r['cpu'], 3) if 'cpu' in r else None
            print(mode, r['directory'], r['all_blocks'], r['bytes']['full_service'], timing)
