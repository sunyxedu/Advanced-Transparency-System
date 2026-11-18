"""Check delayed native nodes and execute every upper-path fold before it is needed."""

from hashlib import sha256

from check_vindex_history import rejected
from ct_cold_disclosure import TreeHash
from local_position_tape import Archive, Jump, ascend, covering_height, live, promotion, verify
from position_calendar import Calendar
from rank_page_cover import Directory


def check_calendar(lower, maximum):
    # A step initializes a link, evaluates one ordered hash, or stores the result.
    costs = [height - lower + 2 for height in range(lower + 2, maximum + 1)]
    calendar = Calendar(lower, costs)
    tape, eager = Archive(), Directory(TreeHash, True)
    scratch, completed = {}, {}
    steps = links = checks = 0
    for tick in range(1, 3 * (1 << maximum) // 2):
        value = sha256(tick.to_bytes(4, "big")).digest()
        tape.append(value)
        eager.append_leaf(value)
        work = calendar.at(tick)
        if work is not None:
            steps += 1
            h, p, block = work.height, work.peak, work.block
            width = 1 << h
            end = (p + 1) * width
            assert end + width // 4 <= tick < end + width // 2
            index = (p << h) + (block << lower)
            if work.step == 0:
                children = tape.layers[h - 1]
                claim = Jump(lower, h, block, tape.layers[lower][index >> lower],
                             TreeHash.join(children[2*p], children[2*p+1]))
                assert h not in scratch and (h, p, block) not in completed
                scratch[h] = (claim, claim.bottom, 0)
            else:
                claim, node, done = scratch.pop(h)
                assert claim.block == block and work.step == done + 1
                if done == h - lower:
                    assert node == claim.top
                    completed[h, p, block] = claim
                    links += 1
                else:
                    k = lower + done
                    sibling = tape.layers[k][(index >> k) ^ 1]
                    scratch[h] = (claim, ascend(node, index >> k, [sibling]), done + 1)
        merge = promotion(tick)
        if merge is not None:
            h, p = merge
            assert tape.layers[h][p] == eager.layers[h][p]
            if h >= lower + 2:
                for block in range(1 << (h - lower)):
                    index = (p << h) + (block << lower) + block % (1 << lower)
                    opening, claim = tape.open_cached(index, lower)
                    assert claim == completed[h, p, block]
                    verify(tape.state, index, eager.layers[0][index], opening,
                           verify_jump=lambda statement: compare(statement, claim.encode()))
                    direct, upper_path = tape.prepare_jump(lower, h, p, block)
                    assert direct == claim and ascend(direct.bottom, block, upper_path) == direct.top
                    checks += 1
        for index in (0, tick - 1, (tick * 31 // 37) % tick):
            h = covering_height(tick, index)
            assert live(tick, h, index >> h)
    assert links >= checks > 0
    return dict(ticks=tick, highest=maximum, bottom=lower, steps=steps, links=links,
                reused_at_release=checks, scheduled_per_tick=1)


def compare(actual, expected):
    assert actual == expected


if __name__ == "__main__":
    rejected(Calendar, 3, [2])
    assert Calendar(0, []).at(1) is None
    for sizes in ((6, 9), (8, 15)):
        print(check_calendar(*sizes))
