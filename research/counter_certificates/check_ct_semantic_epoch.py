"""Check batched Patricia state changes against a full independent trie and the public replay program."""

import argparse
from collections import Counter
import json
from pathlib import Path
from random import Random
import subprocess
from tempfile import TemporaryDirectory

from check_vindex_ct_signed import corpus
from ct_semantic_epoch import Archive, Branch, GENESIS, State, peaks, put32, sealed
from ct_cold_disclosure import TreeHash
from ct_semantic_index import MAPPER, Patricia, SourceIndex, bit


def local_statement(records,names):
    anchor=SourceIndex(records,names).anchor()
    return b'CTVX0001'+MAPPER+anchor.size.to_bytes(8,'big')+anchor.raw+anchor.native+anchor.payload


def expected(records,labels):
    reference=SourceIndex(records,labels)
    root=reference.anchor()
    values={key:sealed(len(positions),reference.trees[key][1].root()) for key,positions in reference.positions.items()}
    return State(len(records),root.raw,root.native,Patricia(values).root)


def trial(binary, work, batches):
    archive=Archive()
    history,names=[],[]
    totals=Counter()
    statement=work/'local.journal'
    for j,(records,labels) in enumerate(batches):
        source=local_statement(records,labels)
        statement.write_bytes(source)
        before=expected(history,names)
        tape,old,after,metrics=archive.prepare(records,labels,source)
        history.extend(records)
        names.extend(labels)
        assert old==before and after==expected(history,names)
        journal=b'CTSTEP02'+MAPPER+old.encode()+after.encode()
        assert subprocess.check_output([binary,statement],input=tape)==journal
        for other in (tape[:-1],tape+b'\0',tape[:16]+bytes(x^1 for x in tape[16:48])+tape[48:]):
            assert subprocess.run([binary,statement],input=other,capture_output=True).returncode!=0
            totals['rejections']+=1
        totals.update(metrics)
        totals['epochs']+=1
    return totals


def hidden_prefix(binary,work):
    # The old root is genuine. The left child is opaque and its containing
    # prefix also contains the proposed insertion. Neither order may work.
    archive=Archive()
    archive.prepare([b'a0',b'a1',b'z'],[[b'a0'],[b'a1'],[b'z']])
    root=archive.map
    assert isinstance(root,Branch) and isinstance(root.left,Branch) and root.right.key==b'z'
    records,labels=[b'new'],[[b'a2']]
    source=local_statement(records,labels)
    journal=work/'hidden.journal'
    journal.write_bytes(source)
    tape=bytearray(b'CTVW0002'+archive.state.encode()+source+b''.join(peaks(archive.raw)))
    tape.extend(TreeHash.leaf(records[0]))
    put32(tape,1)
    put32(tape,2)
    tape.extend(b'a2')
    put32(tape,1)
    put32(tape,0)
    put32(tape,2)
    tape.append(0)
    tape.extend(b''.join(root.left.roots))
    put32(tape,root.split)
    tape.append(1)
    put32(tape,1)
    tape.extend(b'z'+root.right.count.to_bytes(8,'big')+root.right.value+root.right.bound)
    for order in (bytes([1,0,0]),bytes([0,1,0]),bytes([0,0,1])):
        assert subprocess.run([binary,journal],input=tape+order,capture_output=True).returncode!=0
    return 3


def synthetic(binary, work):
    long=b'a'*1015
    keys=[b'a',b'ab',b'ac',b'xyz',b'xyz.',b'xyz.abc.',b'k',b'k!',long+b'.a',long+b'.b',b'~']
    blocks=[([b'no labels'],[[]]),([b'first',b'second'],[[keys[0],keys[0],keys[1]],[keys[3],keys[8]]]),
            ([b'new prefixes'],[[keys[4],keys[5],keys[9]]]),([b'outside'],[[keys[10]]]),
            ([b'new interior',b'append old'],[[keys[2],keys[6],keys[7]],[keys[1],keys[9]]]),([b'opaque'],[[]])]
    total=trial(binary,work,blocks)
    rng=Random(935)
    alphabet=b'!0ABacxy~'
    pool=sorted({bytes(rng.choice(alphabet) for _ in range(rng.randrange(1,15))) for _ in range(180)})
    blocks=[]
    for i in range(35):
        count=rng.randrange(1,7)
        labels=[[rng.choice(pool) for _ in range(rng.randrange(6))] for _ in range(count)]
        blocks.append(([f'row {i} {p}'.encode() for p in range(count)],labels))
    total.update(trial(binary,work,blocks))
    counters=[]
    for h in (5,8,10):
        labels=[[b'k'+format(i,f'0{h}b').encode()] for i in range(1<<h)]
        refs=[f'row {i}'.encode() for i in range(1<<h)]
        archive=Archive()
        archive.prepare(refs,labels)
        separate=0
        for (k,) in labels:
            tree=archive.map
            while isinstance(tree,Branch):
                separate+=1
                tree=tree.right if bit(k,tree.split) else tree.left
        src=local_statement(refs,labels)
        tape,old,after,counts=archive.prepare(refs,labels,src)
        path=work/'dense.journal'
        path.write_bytes(src)
        assert subprocess.check_output([binary,path],input=tape)==b'CTSTEP02'+MAPPER+old.encode()+after.encode()
        assert counts['old_splits']==len(refs)-1 and separate==len(refs)*h
        counters.append(dict(keys=len(refs),separate_old_splits=separate,union_old_splits=counts['old_splits']))
    return dict(total),counters


def actual_files(binary, work, golden, ready):
    records, names=corpus(golden)
    labels=[[x.encode() for x in row] for row in names]
    archive=Archive()
    selected=[('first','one',records[:1],labels[:1]),('repeat','one',records[:1],labels[:1]),
              ('grow','all',records,labels),('sparse','one',records[:1],labels[:1])]
    history,all_labels=[],[]
    result={}
    for name,local,rows,keys in selected:
        source=(ready/(local+'.journal')).read_bytes()
        assert local_statement(rows,keys)==source
        tape,before,after,metrics=archive.prepare(rows,keys,source)
        history.extend(rows)
        all_labels.extend(keys)
        assert after==expected(history,all_labels)
        journal=b'CTSTEP02'+MAPPER+before.encode()+after.encode()
        assert subprocess.check_output([binary,ready/(local+'.journal')],input=tape)==journal
        (work/(name+'.input')).write_bytes(tape)
        (work/(name+'.expected')).write_bytes(journal)
        result[name]=dict(size=after.size,bytes=len(tape),**metrics)
    assert result['sparse']['atoms']<len(archive.lists)
    return result


if __name__=='__main__':
    p=argparse.ArgumentParser()
    p.add_argument('native',type=Path)
    p.add_argument('--actual',type=Path,help='write real CT epoch witnesses here')
    p.add_argument('--golden',type=Path)
    p.add_argument('--ready',type=Path)
    a=p.parse_args()
    with TemporaryDirectory() as tmp:
        total,dense=synthetic(a.native,Path(tmp))
        total["hidden_prefix_rejections"]=hidden_prefix(a.native,Path(tmp))
    output=dict(checked=total,dense=dense)
    if a.actual:
        a.actual.mkdir(parents=True,exist_ok=True)
        output['actual']=actual_files(a.native,a.actual,a.golden,a.ready)
    print(json.dumps(output,sort_keys=True))
