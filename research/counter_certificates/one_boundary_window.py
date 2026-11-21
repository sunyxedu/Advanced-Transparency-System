"""Recover a complete original key window from one genuine right boundary or live gap row."""

from ct_cold_disclosure import TreeHash
from packed_digit_runs import require
from vindex_history import digest, uint


GAP, LIVE, SUCCESSOR = range(3)


def make(key, low, high, latest, live, left, right, rank_rows, positions, records, get_row):
    if live.key != key:
        return live.ordinal, GAP, None, []
    count = live.count
    mode = LIVE if right == count else SUCCESSOR
    address = live.ordinal if mode == LIVE else rank_rows[right]
    if latest:
        first = right-1 if right and positions[right-1] >= low else right
    else:
        first = left
    values = [[pos, records[pos]] for pos in positions[first:right]]
    if mode == LIVE and (latest or not values):
        return address, mode, None, values
    if latest and values:
        hint = get_row(rank_rows[first-1]).chain if first else None
    elif first:
        prior = get_row(rank_rows[first-1])
        hint = [prior.last, prior.leaf, get_row(rank_rows[first-2]).chain if first > 1 else None]
    else:
        hint = None
    return address, mode, hint, values


def check(p, row, death, view_size, key, low, high, latest, mode, hint, values):
    require(uint(low) and uint(high) and low <= high <= view_size and type(latest) is bool and type(mode) is int
            and mode in (GAP, LIVE, SUCCESSOR) and type(values) is list and row.born <= view_size,
            'incorrect single-boundary scope')
    if mode in (GAP,LIVE):
        require(death is None or death > view_size, 'the claimed terminal row has expired')
    if mode == GAP:
        require((row.key is None or row.key < key) and (row.successor is None or key < row.successor)
                and hint is None and not values, 'incorrect key gap')
        return ()
    require(row.key == key and row.count > 0 and row.last < view_size, 'incorrect original key anchor')
    if mode == LIVE:
        require(row.last < high, 'live terminal is beyond the query')
        if latest or not values:
            require(hint is None, 'unexpected terminal boundary advice')
            if row.last < low:
                require(not values, 'terminal position precedes the query')
                return ()
            require(latest and len(values) == 1 and type(values[0]) is list and len(values[0]) == 2,
                    'missing original terminal occurrence')
            pos, data = values[0]
            require(uint(pos) and pos == row.last and type(data) is bytes and TreeHash.leaf(data) == row.leaf,
                    'incorrect latest raw leaf')
            return ((pos, data),)
        upper = row.count
    else:
        require(row.last >= high, 'successor falls inside the query')
        upper = row.count-1

    require(len(values) <= upper and (not latest or len(values) <= 1), 'too many original occurrences')
    left = upper-len(values)
    prior, chain, answer = extend(p,key,left,hint,values,low,high,latest)
    if mode == SUCCESSOR:
        require(prior < row.last, 'incorrect successor order')
        chain = p.event(key,row.count,row.last,row.leaf,chain)[3]
    else:
        require(prior == row.last, 'wrong final original position')
    require(chain == row.chain, 'original preimage or returned history differs from the authenticated boundary')
    return tuple(answer)


def extend(p,key,left,hint,values,low,high,latest):
    """Recover the authenticated starting boundary and hash each supplied consecutive original record."""
    if not left:
        require(hint is None, 'noncanonical beginning of a key history')
        prior, chain = -1, p.start(key)
    elif latest and values:
        require(digest(hint), 'missing preceding chain for latest')
        prior, chain = -1, hint
    else:
        require(type(hint) is list and len(hint) == 3 and uint(hint[0]) and hint[0] < low and digest(hint[1])
                and (hint[2] is None if left == 1 else digest(hint[2])), 'incorrect left boundary preimage')
        prior = hint[0]
        chain = p.event(key,left,prior,hint[1],p.start(key) if left == 1 else hint[2])[3]
    answer = []
    for rank, item in enumerate(values,left+1):
        require(type(item) is list and len(item) == 2 and uint(item[0]) and low <= item[0] < high and prior < item[0]
                and type(item[1]) is bytes, 'incorrect returned original record')
        prior, data = item
        chain = p.event(key,rank,prior,TreeHash.leaf(data),chain)[3]
        answer.append((prior,data))
    return prior, chain, answer
