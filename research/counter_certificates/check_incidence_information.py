"""Exact finite rounding checks and cold old-root work on prescribed publication schedules."""

import argparse
from collections import Counter
from fractions import Fraction
from functools import lru_cache
from hashlib import sha256
from itertools import combinations_with_replacement,product
from math import e,log2,prod
from random import Random

from bench_incidence_directory import OUT,information
from check_matched_vindex_pages import save_report
from incidence_directory import GENESIS,Publisher,check_update
from packed_digit_runs import require


@lru_cache(maxsize=None)
def rounded(x):
    fraction = [i for i,a in enumerate(x) if 0<a<1]
    if not fraction:
        return {tuple(i for i,a in enumerate(x) if a):Fraction(1)}
    i,j = fraction[:2]
    up = min(1-x[i],x[j])
    down = min(x[i],1-x[j])
    outputs = Counter()
    for step,probability in ((up,down/(up+down)),(-down,up/(up+down))):
        y = list(x)
        y[i]+=step
        y[j]-=step
        for group,p in rounded(tuple(y)).items():
            outputs[group] += probability*p
    return dict(outputs)


def marginals():
    trials = supports = 0
    for d in range(2,9):
        for digits in combinations_with_replacement(range(5),d):
            x = tuple(Fraction(i,4) for i in digits)
            k = sum(x)
            if k.denominator != 1 or k == 0:
                continue
            outputs = rounded(x)
            require(sum(outputs.values()) == 1 and all(len(s) == k for s in outputs),'wrong integral row size')
            for i,a in enumerate(x):
                require(sum(p for s,p in outputs.items() if i in s) == a,'lost a prescribed marginal')
            for s,p in outputs.items():
                require(p <= prod(x[i] for i in s),'violated negative cylinder inequality')
            entropy = -sum(float(p)*log2(float(p)) for p in outputs.values())
            lower = -sum(float(a)*log2(float(a)) for a in x if a)
            require(entropy+1e-10 >= lower,'cold cut information lower failed')
            trials += 1
            supports += len(outputs)
    return dict(margin_vectors=trials,exact_outcomes=supports)


def sequence(b,kind):
    hot = 1 << b
    d = hot*hot
    all_keys = list(range(d))
    if kind in ('spaced','contiguous'):
        active = tuple(range(0,d,hot)) if kind == 'spaced' else tuple(range(hot))
        return [all_keys,*[active]*hot]
    if kind == 'partitions':
        rng = Random(8128)
        batches = [all_keys[:]]
        for _ in range(3):
            rng.shuffle(all_keys)
            batches.extend(all_keys[i:i+hot] for i in range(0,d,hot))
        return batches
    raise ValueError('unknown incidence schedule')


def topology(xs,weight):
    """An offline alphabetic Shannon-style control with all frequencies supplied initially."""
    end = 0
    stack,boundaries,up = [],[],{}
    current = len(xs)
    def link():
        nonlocal current
        b,a = stack.pop(),stack.pop()
        up[a] = up[b] = current
        stack.append(current)
        current += 1
    last = None
    for x in xs:
        w = 1 << (weight[x].bit_length()-1)
        first = (end+w-1)//w*w
        if last is not None:
            split = (last^first).bit_length()
            while boundaries and boundaries[-1] < split:
                link()
                boundaries.pop()
            boundaries.append(split)
        stack.append(x)
        last,end = first,first+w
    while len(stack)>1:
        link()
    return up


def oracle(batches):
    g = Counter(x for batch in batches for x in batch)
    up = topology(sorted(g),g)
    total = 0
    for batch in batches:
        touched = set()
        for x in batch:
            while x in up:
                x = up[x]
                if x in touched:
                    break
                touched.add(x)
        total += len(touched)
    return total


def case(b,kind):
    scopes = sequence(b,kind)
    d = 1 << (2*b)
    names = [format(x,f'0{2*b}b').encode() for x in range(d)]
    p = 0
    frames = []
    counts = Counter()
    online = 0.
    for batch in scopes:
        frame = []
        size = len(batch)
        end = p+size
        for x in sorted(batch):
            body = sha256(p.to_bytes(8,'big')).digest()
            frame.append((names[x],[(p,body)]))
            online += max(0.,log2(end/(size*(counts[x]+1))))
            counts[x] += 1
            p += 1
        frames.append(frame)
    metric = information(frames)
    require(online <= p*(metric['epoch_key_information']+2*log2(e))+1e-9,'online clipping or factorial charge exceeded')
    results = {}
    for mode in ('fixed','frequency'):
        owner,pin = Publisher(mode),GENESIS
        cost = Counter()
        steps = []
        for frame in frames:
            snap,wire,work = owner.append(frame)
            pin,checked = check_update(pin,frame,mode,wire,claimed=snap.pin)
            require(checked == work,'cold counter mismatch')
            cost.update(work)
            steps.append(work['bank_hash_joins'])
        if mode == 'fixed' and kind == 'spaced':
            h = 1 << b
            require(steps[1:] == [2*(h-1+h*b)]*h,'perfect old bank failed its exact spread-set lower')
        if mode == 'frequency':
            require(cost['bank_hash_joins'] <= 32*p+6*online and cost['spine_hashes'] <= 6*p+2*online,
                    'finite online directory accounting failed')
        results[mode] = dict(cost)
    return dict(log_keys=2*b,family=kind,incidences=p,information=metric,online_positive_sum=online,
                native=results,oracle_sorted_outer_changes=oracle(scopes))


def unique_margins(d):
    counts = [d//i for i in range(1,d+1)]
    total = sum(counts)
    # Row lengths form a Ferrers shape equal to the conjugate column vector.
    require([sum(v >= i for v in counts) for i in range(1,min(d,128)+1)] == counts[:min(d,128)],
            'incorrect hyperbolic Ferrers family')
    information = log2(total)-2*sum(n*log2(n) for n in counts)/total
    return dict(keys=d,incidences=total,information=information,number_of_matrices_with_these_ordered_margins=1)


if __name__ == '__main__':
    cli = argparse.ArgumentParser()
    cli.add_argument('--powers',nargs='+',type=int,default=[2,3,4,5,6,7])
    a = cli.parse_args()
    report = dict(lower=marginals(),ferrers=[unique_margins(1 << j) for j in (4,8,12,16)],fixtures=[])
    for b,kind in product(a.powers,('spaced','contiguous','partitions')):
        r = case(b,kind)
        report['fixtures'].append(r)
        save_report(OUT/'synthetic-information.json',report)
        print(b,kind,round(r['information']['epoch_key_information'],3),
              *(r['native'][mode]['bank_hash_joins'] for mode in ('frequency','fixed')),flush=True)
