"""Independent all-prefix posting shapes and old-to-new packed-slot cut checks."""

from hashlib import sha256
from itertools import combinations

from incidence_merkle import BANK,POST,EMPTY,Node,append_post,array_patch,array_path,digest,interval_cut,join,nth,opaque,post_leaf,post_parts,post_split,read_path
from packed_digit_runs import require
from rank_page_cover import split_size


def tree(rows,cut,tag):
    if not rows:
        return None
    if len(rows) == 1:
        return rows[0]
    k = cut(len(rows))
    return join(tag,tree(rows[:k],cut,tag),tree(rows[k:],cut,tag))


def main():
    items = [(i*2,sha256(bytes([i])).digest()) for i in range(70)]
    posts = [post_leaf(*row) for row in items]
    roots = [tree(posts[:i],post_split,POST) for i in range(len(posts)+1)]
    transitions = windows = arrays = 0
    for n in range(len(items)):
        for stop in range(n+1,len(items)+1):
            pieces = post_parts(roots[n],n,stop-n)
            old = [opaque(v.digest) for v in pieces]
            result,_ = append_post(n,digest(roots[n]),items[n:stop],old)
            require(result.digest == roots[stop].digest,'wrong cold posting append')
            transitions += 1
        if n:
            for a,b in combinations(range(n+1),2):
                _,row,side = interval_cut(roots[n],n,a,b)
                got,_,_ = interval_cut(None,n,a,b,row,side)
                require(row == items[a:b] and got.digest == roots[n].digest,'wrong original rank window')
                windows += 1
    rows = [Node(sha256(b'v'+bytes([i])).digest()) for i in range(40)]
    for n in range(12):
        root = tree(rows[:n],split_size,BANK)
        for m in range(12):
            for mask in range(1 << min(n,m)):
                touched = {i for i in range(min(n,m)) if mask >> i & 1}|set(range(min(n,m),max(n,m)))
                if not touched:
                    continue
                before = {i:rows[i] for i in touched if i<n}
                after = {i:rows[i+15] for i in touched if i<m}
                old,new,sides,_ = array_patch(n,m,before,after,root=root)
                check,received,_,_ = array_patch(n,m,before,after,proof=sides)
                gold = tree([after.get(i,rows[i]) for i in range(m)],split_size,BANK)
                require(digest(check) == digest(old) == digest(root) and digest(received) == digest(new) == digest(gold),
                        'wrong old-root packed update')
                if m:
                    i = m//2
                    val,path = array_path(new,m,i)
                    require(nth(new,m,i) is val and read_path(m,i,val,path) == new.digest,'wrong compact slot lookup')
                arrays += 1
    print(transitions,'posting advances,',windows,'windows,',arrays,'packed transitions')


if __name__ == '__main__':
    main()
