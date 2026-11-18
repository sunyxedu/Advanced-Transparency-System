"""Check serial-bucket injectivity on legal clock edges and the module equation independently."""

from collections import Counter
from itertools import product
from random import Random

from check_compact_balance import append_head
from check_swept_balance import append, recover
from serial_module_hash import Layout, Matrix
from swept_balance_archive import Directory


def check_serial_buckets():
    # One slot suffices; distinct slots have disjoint integer coordinates.
    # Fixing the initial serial to zero loses no modular clock pattern.
    edges = list(product(range(8),range(2),range(2)))
    checked = equal = 0
    for m in range(4):
        for sequence in product(edges,repeat=m):
            counts = [1]+[0]*7
            values = [0]*8
            formal = Counter({(0,0):1})
            for old,before,after in sequence:
                new = (old+1)%8
                counts[old] -= 1
                counts[new] += 1
                values[old] -= before
                values[new] += after
                formal[old,before] -= 1
                formal[new,after] += 1
            # If a final token can give zero serial-bucket difference, it is unique.
            if counts.count(1) == 1 and counts.count(0) == 7:
                end = counts.index(1)
                value = values[end]
                if value in (0,1) and all(not n for i,n in enumerate(values) if i!=end):
                    formal[end,value] -= 1
                    assert all(n == 0 for n in formal.values())
                    equal += 1
            checked += 1
    return checked,equal


def check_matrix(matrix):
    rng = Random(32)
    for count in (1,3,6*matrix.arity):
        coeffs = Counter()
        actual = matrix.zero
        for i in range(count):
            j,c = rng.randrange(matrix.arity),rng.randrange(4*matrix.arity)
            msg = rng.randbytes(19)
            sign = rng.choice((-1,1))
            bank,pos,indices = matrix.coordinates(j,c,msg)
            for index in indices:
                coeffs[bank,index,pos] += sign
            token = matrix.token_for(j,c,msg)
            actual = (matrix.add if sign == 1 else matrix.subtract)(actual,token)
        # Direct multiplication in Z[X]/(X^v+1), evaluated on the extracted integers.
        expected = [0]*(matrix.rank*matrix.degree)
        for (bank,col,pos),coef in coeffs.items():
            polynomial = matrix.column(bank,col)
            for row in range(matrix.rank):
                start = row*matrix.degree
                for i in range(matrix.degree):
                    wraps,out = divmod(i+pos,matrix.degree)
                    expected[start+out] += (-1 if wraps else 1)*coef*polynomial[start+i]
        assert matrix.word.pack(*(v&65535 for v in expected)) == actual
        assert sum(v*v for v in coeffs.values()) <= count*count*257


def check_log():
    matrix = Matrix.sample(4,32,2)
    check_matrix(matrix)
    # Reconstruct the public setup from bytes as an independent verifier would.
    verifier = Layout(6,2,Matrix(4,32,2,matrix.setup))
    assert verifier.group.fingerprint == matrix.fingerprint
    directory = Directory(Layout(6,2,matrix))
    rng,heads,events,stats = Random(923),{},[],Counter()
    for n in range(1,46):
        key = rng.choice((0,1,32,rng.randrange(64)))
        head = append_head(heads.get(key),key,n)
        events.append(append(directory,key,head))
        heads[key] = head
        if n in (7,9,17,32,45):
            for q in (0,1,key,63):
                proof = directory.open(q)
                assert verifier.open(directory.root,q,proof) == heads.get(q)
                recover(verifier,directory.root,q,proof,events,stats)
    print("setup bytes",len(matrix.setup),"element bytes",matrix.word.size,
          "coefficient norm bound",matrix.norm_bound,"extracted local intervals",stats["intervals"])


if __name__ == "__main__":
    print("edge sequences and exact bucket equalities",check_serial_buckets())
    check_log()
