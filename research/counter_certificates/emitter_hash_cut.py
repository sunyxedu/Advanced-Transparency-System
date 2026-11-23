"""Choose original leaf or native per-key group digests once for a shared emitting-row incidence graph."""

from dataclasses import dataclass

from rank_integer_flow import SparseClosure


@dataclass(frozen=True)
class Feed:
    positions: tuple
    groups: tuple
    cost: int


def optimize(groups,*,known=(),leaf_prices=None,group_prices=None,rebuild_prices=None,group_activation=0):
    """A fixed-charge whole-group/leaf cut, including a separate no-group alternative.

    Supplying a group dispenses with all its original hash inputs. Otherwise every
    incident original leaf must be available, and the receiver pays its rebuild price.
    """
    groups={k:tuple(ps) for k,ps in groups.items()}
    keys=sorted(groups)
    known=set(known)
    universe=sorted({p for ps in groups.values() for p in ps})
    if any(not ps or any(type(p) is not int or p<0 for p in ps) or
           any(a>=b for a,b in zip(ps,ps[1:])) for ps in groups.values()):
        raise ValueError('invalid canonical chronological group')
    lp={p:0 if p in known else 1 if leaf_prices is None else leaf_prices[p] for p in universe}
    gp={k:1 if group_prices is None else group_prices[k] for k in keys}
    rp={k:0 if rebuild_prices is None else rebuild_prices[k] for k in keys}
    if any(type(v) is not int or v<0 for v in (*lp.values(),*gp.values(),*rp.values(),group_activation)):
        raise ValueError('negative source/receiver tariff')
    network=SparseClosure()
    pos={p:network.node(lp[p]) for p in universe if p not in known}
    active={k:network.node(rp[k]-gp[k]) for k in keys}
    for k,ps in groups.items():
        network.arcs.extend((active[k],pos[p]) for p in ps if p in pos)
    value,chosen=network.solve(())
    supplied=tuple(k for k in keys if not chosen[active[k]])
    received=tuple(p for p in pos if chosen[pos[p]])
    cost=sum(gp.values())+value+(group_activation if supplied else 0)
    raw=Feed(tuple(pos),(),sum(lp.values())+sum(rp.values()))
    cut=Feed(received,supplied,cost)
    return min((raw,cut),key=lambda f:(f.cost,len(f.groups),len(f.positions)))


def check():
    from itertools import product
    from random import Random
    rng=Random(72851);tested=0
    for _ in range(450):
        n=rng.randrange(1,8);m=rng.randrange(1,7)
        groups={k:tuple(sorted(rng.sample(range(n),rng.randint(1,n)))) for k in range(m)}
        known=set(rng.sample(range(n),rng.randrange(n+1)))
        pc={p:rng.randrange(5) for p in range(n)}
        gc={k:rng.randrange(7) for k in groups};rc={k:rng.randrange(6) for k in groups}
        activation=rng.randrange(9)
        f=optimize(groups,known=known,leaf_prices=pc,group_prices=gc,rebuild_prices=rc,group_activation=activation)
        costs=[]
        for flags in product((False,True),repeat=m):
            raw={p for k,ps in groups.items() if not flags[k] for p in ps}-known
            costs.append(sum(pc[p] for p in raw)+sum(gc[k] if flag else rc[k] for k,flag in enumerate(flags))+
                         (activation if any(flags) else 0))
        assert f.cost==min(costs)
        assert all(k in f.groups or all(p in known or p in f.positions for p in ps) for k,ps in groups.items())
        tested+=1
    for m in (4,32,256):
        stars={0:tuple(range(1,m+1)),**{k:(0,) for k in range(1,m+1)}}
        f=optimize(stars)
        assert len(stars)==m+1 and f.positions==(0,) and f.groups==(0,) and f.cost==2
    return tested


if __name__=='__main__':
    print(check())
