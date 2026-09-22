import hashlib
import json
from pathlib import Path
import random
import time
import unittest

from model import Archive,sized
from rank import RankBits

HERE = Path(__file__).resolve().parent
EVIDENCE = {}


class Checks(unittest.TestCase):
    def test_rank_boundaries_and_historical_prefixes(self):
        rng = random.Random(22092026)
        bits,reference = RankBits(),[]
        checks = 0
        for i in range(8192):
            length = (0,1,3,15,18,21,32,63,64)[i % 9]
            value = rng.getrandbits(length)
            bits.append(value,length)
            reference.extend((value >> k) & 1 for k in range(length))
            self.assertEqual(bits.length,len(reference))
            for pos in {0,len(reference),max(0,len(reference)-1),rng.randrange(len(reference)+1)}:
                self.assertEqual(bits.rank(pos),sum(reference[:pos]))
                checks += 1
        prefix = 0
        for i,bit in enumerate(reference):
            self.assertEqual(bits.get(i),bit)
            self.assertEqual(bits.rank(i),prefix)
            prefix += bit
        self.assertEqual(bits.rank(bits.length),prefix)
        EVIDENCE['rank'] = {'appends':8192,'retained_bits':len(reference),'ranks_during_append':checks,
                             'full_historical_bit_and_rank_checks':len(reference),'payload_bytes':bits.payload_bytes()}

    def test_hashes_and_detached_queries(self):
        rng = random.Random(22092026)
        records = [hashlib.sha384(i.to_bytes(8,'big')).digest()[:i % 49]*(i % 5) for i in range(1024)]
        counts = {'appends':0,'checkpoint_comparisons':0,'inclusions':0,'histories':0,'rejected_mutations':0}
        rows = []
        for kind in ('flat','nested','nested8','buffered'):
            archive = Archive(kind,limit=4096)
            reference = sized.Prover(archive.context,2,0,kind,records)
            verifier = sized.Verifier(archive.context,2,0,kind)
            for n,record in enumerate(records,1):
                archive.append(record)
                self.assertEqual(archive.current,reference.checkpoint(n))
                counts['appends'] += 1
            checkpoints = [archive.checkpoint(n) for n in range(len(records)+1)]
            self.assertEqual(checkpoints,[reference.checkpoint(n) for n in range(len(records)+1)])
            counts['checkpoint_comparisons'] += len(checkpoints)
            histories = [(m,n) for n in range(65) for m in range(n+1)]
            histories += [(m,n) for _ in range(256) for n in [rng.randrange(1,1025)] for m in [rng.randrange(n+1)]]
            histories += [(m,min(1024,m+d)) for h in range(2,11) for m in range(max(1,(1 << h)-3),min(1025,(1 << h)+4)) for d in (1,16,64)]
            for m,n in histories:
                proof = archive.consistency(m,n)
                self.assertEqual(proof,reference.consistency(m,n))
                verifier.consistency(checkpoints[m],checkpoints[n],proof)
                counts['histories'] += 1
            inclusions = [(n,i) for n in range(1,65) for i in range(n)]
            inclusions += [(n,i) for _ in range(512) for n in [rng.randrange(1,1025)] for i in [rng.randrange(n)]]
            for n,i in inclusions:
                proof = archive.inclusion(n,i)
                self.assertEqual(proof,reference.inclusion(n,i))
                verifier.inclusion(checkpoints[n],i,records[i],proof)
                counts['inclusions'] += 1
            for n,i in ((64,31),(513,256),(1024,1023)):
                proof = archive.inclusion(n,i)
                with self.assertRaises(AssertionError):
                    verifier.inclusion(checkpoints[n],i,records[i]+b'X',proof)
                counts['rejected_mutations'] += 1
            rows.append({'kind':kind,'n':archive.n,'storage_limit':archive.limit,
                         'internal_hashes':archive.internal_hashes,'max_append_internal_hashes':archive.max_append_hashes,
                         'physical_hashes_by_height':list(map(len,archive.physical)),
                         'inner_hashes_by_height':list(map(len,archive.inner)),
                         'outer_hashes':len(archive.outer),'physical_joins_reused':archive.physical_reuses,
                         'outer_operations_reused':archive.outer_reuses,
                         'rank_bits':archive.rank.length,'rank_payload_bytes':archive.rank.payload_bytes(),
                         'persistent_payload_bytes':archive.payload_bytes(),'public_setup_counts':archive.setup_counts(),
                         'payload_excludes_public_setup_and_python_object_overhead':True})
        (HERE/'hash-results.json').write_text(json.dumps(rows,indent=2)+'\n')
        EVIDENCE['hashes'] = counts

    def test_capacity_and_context(self):
        archive = Archive('nested',context=bytes([91])*32,limit=17)
        for n in range(17):
            archive.append(n.to_bytes(8,'big'))
        before = archive.checkpoint(17)
        with self.assertRaises(AssertionError):
            archive.append(b'exceeds-limit')
        self.assertEqual(archive.checkpoint(17),before)
        proof = archive.inclusion(17,3)
        with self.assertRaises(AssertionError):
            sized.Verifier(bytes([92])*32,2,0,'nested').inclusion(before,3,(3).to_bytes(8,'big'),proof)
        EVIDENCE['limits'] = {'failed_append_preserves_checkpoint':True,'wrong_context_rejected':True}


if __name__ == '__main__':
    start = time.monotonic()
    result = unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Checks))
    evidence = {'passed':result.wasSuccessful(),'tests':result.testsRun,'seconds':time.monotonic()-start,
                'checks':EVIDENCE,'source_sha256':{name:hashlib.sha256((HERE/name).read_bytes()).hexdigest()
                    for name in ('model.py','rank.py','test_model.py')}}
    (HERE/'test-evidence.json').write_text(json.dumps(evidence,indent=2)+'\n')
    raise SystemExit(not result.wasSuccessful())
