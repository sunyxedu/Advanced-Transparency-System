"""Minimize the exact field bits of a nested rank code at a fixed number of positive witnesses."""

from collections import deque

from packed_digit_runs import require


def best_widths(word, levels, *, counts=None):
    """Optimize the uniform average bound, or the literal uncompressed bits over named training streams."""
    require(type(word) is int and type(levels) is int and 1 <= levels <= word, 'invalid mixed-rank width budget')
    if counts is None:
        mass = [1 << (word-a) for a in range(word)]
    else:
        counts = tuple(counts)
        require(all(type(m) is int and 0 <= m < 1 << word for m in counts), 'invalid prefix training count')
        mass = [sum(m >> a for m in counts) for a in range(word)]
    previous = [0]+[None]*word
    choices = []
    for level in range(1, levels+1):
        current = [None]*(word+1)
        split = [None]*(word+1)
        hull = deque()
        for b in range(level,word+1):
            a = b-1
            if previous[a] is not None:
                slope = mass[a]
                intercept = previous[a]-a*slope
                if hull and hull[-1][0]==slope and hull[-1][1]>intercept:
                    hull.pop()
                if not hull or hull[-1][0]!=slope:
                    while len(hull)>1:
                        m0,c0,_=hull[-2]
                        m1,c1,_=hull[-1]
                        if (c1-c0)*(m1-slope)<(intercept-c1)*(m0-m1):
                            break
                        hull.pop()
                    hull.append((slope,intercept,a))
            while len(hull)>1 and hull[1][0]*b+hull[1][1]<hull[0][0]*b+hull[0][1]:
                hull.popleft()
            slope,intercept,at=hull[0]
            current[b]=slope*b+intercept
            split[b]=at
        previous=current;choices.append(split)
    widths=[];b=word
    for split in reversed(choices):
        a=split[b];widths.append((a,b-a));b=a
    return list(reversed(widths)),previous[word]
