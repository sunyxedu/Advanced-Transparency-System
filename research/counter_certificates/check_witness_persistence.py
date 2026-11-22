"""Exercise monotone durable issuance, exact timestamped retry and genuine concurrent writer exclusion."""

from base64 import b64encode
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

from check_witness_subtree_service import original_semantics
from ct_cold_disclosure import TreeHash
from rank_page_cover import Directory


def run(base,root):
    sdk=base/'witness-sdk';rows,licensed,role=original_semantics('go',root);actual=dict(licensed)
    origin='research.invalid/durable-go/'+role['policy']
    b64=lambda x:b64encode(x).decode()
    def fixture(where,data,reference,expected):
        where.mkdir();a=where/'authority';j=where/'job'
        a.write_text(json.dumps(dict(origin=origin,heads=[dict(time=reference,size=reference,root=b64(expected))])))
        j.write_text(json.dumps(dict(leaves=list(map(b64,data)),seals=[dict(time=reference,start=0,end=2,reference=reference,critical=0)])))
        return a,j,where
    with TemporaryDirectory(dir=base) as tmp:
        t=Path(tmp);pub=t/'keys.public';priv=t/'keys.private'
        subprocess.run([sdk,'keys',origin,t],check=True)
        def send(x):
            a,j,where=x;return subprocess.run([sdk,'issue-durable',pub,a,priv,j,where],capture_output=True)
        first=fixture(t/'a',rows,3,actual[3]);last=fixture(t/'b',rows,4,actual[4]);duplicate=fixture(t/'c',rows,4,actual[4])
        assert send(first).returncode==0
        prior=(first[2]/'reference.note').read_bytes()
        with ThreadPoolExecutor(2) as e:pair=[f.result() for f in (e.submit(send,last),e.submit(send,duplicate))]
        assert all(p.returncode==0 for p in pair) and sorted(json.loads(p.stdout)['RestoredHeads'] for p in pair)==[0,1]
        assert (last[2]/'reference.note').read_bytes()==(duplicate[2]/'reference.note').read_bytes()
        again=send(first);assert again.returncode==0 and json.loads(again.stdout)['RestoredHeads']==1 and (first[2]/'reference.note').read_bytes()==prior
        ht=Directory(TreeHash,True)
        for v in rows[:2]:ht.append_leaf(TreeHash.leaf(v))
        absent=fixture(t/'never-before-issued',rows,2,ht.at(2).root);assert send(absent).returncode!=0
        changed=[*rows[:-1],rows[-1]+b'fork'];changed_tree=Directory(TreeHash,True)
        for v in changed:changed_tree.append_leaf(TreeHash.leaf(v))
        false=fixture(t/'same-size-conflict',changed,4,changed_tree.at(4).root);assert send(false).returncode!=0
        latest=next(t.glob('witness-state-*/latest'));saved=json.loads(latest.read_text());assert saved['Size']==4 and saved['Root']==b64(actual[4])
        # This separate race deliberately grants BOTH competing branches a test root to stress the witness
        # even if an upstream authority equivocates. The false branch is never passed off as a true stock issuance.
        race=t/'race';race.mkdir();pub=race/'keys.public';priv=race/'keys.private'
        subprocess.run([sdk,'keys',origin,race],check=True);assert send(first).returncode==0
        with ThreadPoolExecutor(2) as e:conflict=[f.result() for f in (e.submit(send,last),e.submit(send,false))]
        assert sum(x.returncode==0 for x in conflict)==1
        return dict(true_native_head_root=actual[4].hex(),independent_true_roots=len(actual),concurrent_identical_results=2,
                    duplicate_new_signatures=0,earlier_note_replayed_exactly=True,concurrent_conflicting_branches_accepted=1,
                    equal_size_fork_rejected=True,previously_unissued_old_timestamp_rejected=True,
                    persistent_latest_state_bytes=latest.stat().st_size,signature_note_archive_bytes=sum(p.stat().st_size for p in latest.parent.glob('*.note')))


if __name__=='__main__':
    print(json.dumps(run(Path('tmp/witnessed-semantic-subtrees-2026-11-22'),Path('tmp')),sort_keys=True))
