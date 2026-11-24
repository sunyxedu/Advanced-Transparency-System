"""A certified linear-programming bound for every choice of historical literals at one extra fork."""

import argparse
from pathlib import Path

import numpy as np
from scipy.optimize import linprog
from scipy.sparse import csr_matrix

from check_matched_vindex_pages import CASES, save_report
from check_vindex_dated_storage import LARGE, OLD
from external_prefix_caps import decode, encode
from packed_digit_runs import require
from vindex_dated_plan import NativePlan


def model(history):
    j = history.branch_rows
    public = {i-1 for i in history.root_ids if 0 < i <= j}
    needed = {u for p in history.pairs for u in p if u < j}-public
    require(len({history.hashes[u] for u in needed}) == len(needed), 'nonunique native input requires a shared variable')
    upper = np.asarray([int(i in needed) for i in range(j)]+[1]*j,dtype=np.int64)
    want = upper.copy()
    want[j:] = 0
    row, col, data, limits = [], [], [], []
    def put(terms, rhs):
        i = len(limits)
        for k,v in terms:
            row.append(i)
            col.append(k)
            data.append(v)
        limits.append(rhs)
    for i,(a,b) in enumerate(history.pairs):
        for child in sorted({a,b}):
            if child < j and i in needed and child in needed:
                put(((i,1),(child,1)),1)
        for inside,other in ((a,b),(b,a)):
            terms = [(j+i,-1)]
            if inside < j:
                terms.append((j+inside,1))
            if other < j and other in needed:
                terms.append((other,1))
            put(terms,0)
    A = csr_matrix((data,(row,col)),shape=(len(limits),2*j),dtype=np.int64)
    return A,np.asarray(limits,dtype=np.int64),upper,want


def verify_certificate(history, witness):
    identity, scale, packed = witness
    A,rhs,upper,want = model(history)
    require(identity == history.identity and type(scale) is int and 0 < scale <= 1 << 24 and
            type(packed) is bytes and len(packed) == 4*A.shape[0], 'invalid native dual certificate')
    y = np.frombuffer(packed,dtype='>u4').astype(np.int64)
    # Check the range before using fixed-width integer dot products, including the aggregate correction.
    limit = (1 << 62)-1
    require((int(y.max(initial=0))+scale)*(A.nnz+len(want)+len(rhs)) < limit, 'oversized dual coefficients')
    coverage = A.T @ y
    repair = np.maximum(scale*want-coverage,0)
    require(bool(np.all(coverage+repair >= scale*want)), 'incorrect native dual repair')
    cap = int(rhs @ y + upper @ repair)
    n = int(want.sum())
    return dict(lower=n-cap//scale, needed=n, upper_missing_numerator=cap, units=scale,
                supplied_rows=len(rhs), nonzero_dual_rows=int(np.count_nonzero(y)),
                upper_bound_repairs=int(np.count_nonzero(repair)), correction_price=int(upper @ repair))


def calculate(history, seconds=45, scale=65536, method='highs'):
    A,rhs,upper,want = model(history)
    solution = linprog(-want, A_ub=A, b_ub=rhs, bounds=np.column_stack((np.zeros_like(upper),upper)),
                       method=method, options={'time_limit':seconds})
    if solution.ineqlin.marginals is None:
        return dict(status=int(solution.status),message=solution.message), None
    y = np.rint(np.maximum(-solution.ineqlin.marginals,0)*scale)
    require(bool(np.all(np.isfinite(y))) and bool(np.all(y < 1 << 32)), 'invalid proposed native dual prices')
    witness = [history.identity,scale,y.astype('>u4').tobytes()]
    report = verify_certificate(history,witness)
    report.update(status=int(solution.status),message=solution.message,method=method)
    return report,witness


if __name__ == '__main__':
    p = argparse.ArgumentParser()
    p.add_argument('case',choices=CASES)
    p.add_argument('--seconds',type=float,default=45)
    p.add_argument('--method',choices=('highs','highs-ipm','highs-ds'),default='highs')
    p.add_argument('--verify',action='store_true')
    args = p.parse_args()
    h = NativePlan(LARGE if args.case == 'go' else OLD/CASES[args.case]/'dated')
    out = Path('tmp/bounded-native-parent-2026-11-24')/args.case
    out.mkdir(parents=True, exist_ok=True)
    path = out/'one-join.dual'
    if args.verify:
        print(verify_certificate(h,decode(path.read_bytes())))
    else:
        report,witness = calculate(h,args.seconds,method=args.method)
        if witness is not None:
            path.write_bytes(encode(witness))
        save_report(out/'one-join-dual.json',report)
        print(report,flush=True)
