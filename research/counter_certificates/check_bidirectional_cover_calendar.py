"""Check snapshot choices against every prior/later/independent serving choice on small calendars."""

from itertools import combinations, accumulate
from random import Random

from bidirectional_cover_calendar import Calendar, Read, Session, raw_sessions


def direct(model, sites, reads=None):
    fees = sum(model.fees[z] for z in sites)
    matched = []
    for q in model.reads if reads is None else reads:
        options = [(model.forward[q.needed], 'genesis')]
        if q.fallback is not None:
            options.append((q.fallback, 'fallback'))
        for c in sites:
            if c <= q.needed:
                options.append((model.forward[q.needed] - model.forward[c], 'earlier'))
            elif c <= q.arrival:
                options.append((model.backward[c] - model.backward[q.needed], 'later'))
        value, mode = min(options)
        matched.append((value * q.weight, mode))
    return fees + sum(v for v, _ in matched), matched


def check():
    rng = Random(617683)
    families = schedules = gaps = 0
    for n in range(9):
        for trial in range(35):
            a = list(accumulate((rng.randrange(7) for _ in range(n)), initial=0))
            b = list(accumulate((rng.randrange(5) for _ in range(n)), initial=0))
            fees = [0] + [rng.randrange(5) for _ in range(n)]
            reads = []
            for j in range(18):
                h = rng.randrange(n+1)
                t = rng.randrange(h,n+1)
                reads.append(Read(h,t,rng.randrange(4), None if rng.randrange(2) else rng.randrange(20)))
            model = Calendar(a,b,reads,fees)
            answers = model.frontier(n)
            costs = {}
            for k in range(n + 1):
                for sites in combinations(range(1,n+1), k):
                    v, _ = direct(model, sites)
                    assert model.price(sites).total == v
                    costs[k] = min(costs.get(k, v), v)
                    schedules += 1
                assert answers[k].total == costs[k] == direct(model, answers[k].sites)[0]
            for l in range(n + 1):
                for r in range(l + 1,n+2):
                    inner = [q for q in reads if l < q.needed < r]
                    available = tuple(i for i in (l, r) if 1 <= i <= n)
                    v,_ = direct(model, available, inner)
                    assert model.gap(l,r) == v - sum(fees[i] for i in available)
                    gaps += 1
                    if l+1 < r < n+1:
                        assert model.gap(l,r)+model.gap(l+1,r+1) <= model.gap(l,r+1)+model.gap(l+1,r)
            families += 1

    # Same number of sites and less index-rebuild volume than powers of two.
    # At a live concentrated endpoint the next geometric cover does not yet exist.
    n = 128
    scale = list(range(n+1))
    requests = [Read(95,95,100), Read(27,64,100), Read(33,40,100,4)]
    comparison = Calendar(scale,[0]*(n+1),requests,scale)
    geometric = (1,2,4,8,16,32,64,128)
    adaptive = (1,2,4,8,16,32,64,95)
    assert sum(adaptive) < sum(geometric)
    assert direct(comparison,geometric)[0] == 3455
    assert direct(comparison,adaptive)[0] == 322
    shared=0
    for n in range(8):
        for _ in range(20):
            mass=[rng.randrange(8) for _ in range(n)]
            prefix=list(accumulate(mass,initial=0))
            sessions=[]
            for j in range(9):
                t=rng.randrange(n+1)
                spans=tuple(tuple(sorted((rng.randrange(t+1),rng.randrange(t+1)))) for _ in range(rng.randrange(7)))
                sessions.append(Session(t,spans,rng.randrange(1,4),None if j%3==0 else rng.randrange(18)))
            model=raw_sessions(prefix,sessions)
            best=model.frontier(n)
            for k in range(n+1):
                costs=[]
                for sites in combinations(range(1,n+1),k):
                    exact=0
                    for session in sessions:
                        previous=max((x for x in sites if x<=session.arrival),default=0)
                        touched={x for a,b in session.windows for x in range(max(a,previous),b)}
                        charge=sum(mass[x] for x in touched)
                        if session.fallback is not None:
                            charge=min(charge,session.fallback)
                        exact+=charge*session.weight
                    assert model.price(sites).excess==exact
                    costs.append(exact)
                    shared+=1
                assert best[k].total==min(costs)
    print(dict(families=families,schedules=schedules,gaps=gaps,session_schedules=shared,geometric=3455,mixed=322))


if __name__ == '__main__':
    check()
