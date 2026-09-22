import hashlib,json,os,platform,subprocess,time
from pathlib import Path
repo=Path.cwd();native=repo/'research/calendar_archive/native'
out=repo/'tmp/radix-delayed-screen/calendar-benchmarks-2026-09-22.json'
assert not out.exists()
assert not subprocess.check_output(['git','status','--porcelain'],text=True)
source_files=[p for p in native.rglob('*') if p.is_file() and 'target' not in p.parts and (p.suffix in ('.rs','.py') or p.name in ('Cargo.toml','Cargo.lock'))]
base=json.loads((native/'base-source.json').read_text())
def fingerprint():
    result={str(p.relative_to(repo)):hashlib.sha256(p.read_bytes()).hexdigest() for p in source_files}
    for name,digest in base.items():
        actual=hashlib.sha256((repo/name).read_bytes()).hexdigest()
        assert actual==digest,(name,actual,digest)
        result[name]=actual
    return result
binary=native/'target/release/compare';cpu=min(os.sched_getaffinity(0))
metadata={'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),'git_head':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
          'source_tree_clean':True,'source_sha256':fingerprint(),'binary_sha256':hashlib.sha256(binary.read_bytes()).hexdigest(),
          'runner_sha256':hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),'cpu_affinity':cpu,'cpu_info':subprocess.check_output(['lscpu'],text=True),
          'platform':platform.platform(),'rustflags':os.environ.get('RUSTFLAGS',''),'repetitions':3,'lengths':[1000003],'record_bytes':8,
          'generation_timing':'Median of six round means; all six orders for original/fused/calendar consistency generators. Inclusion order alternates. Collection allocation and replacement of prior-round proof vectors are timed for every generator.',
          'verification_timing':'Four rounds of eight repetitions of one common frozen verifier, after proving exact equality of all proof values. No independent verifier improvement is claimed.',
          'storage':'Calendar logical payload includes all physical/inner/outer digests and occupied-slot rank arrays. Allocated bytes additionally include all public templates, activation tables, vector capacity, archive objects and Arc headers. Historical roots are reconstructed. Reference retains every emitted node and all raw-root pointers.',
          'limitations':'Binary profiles; in-memory backend; no disk I/O, raw record storage, checkpoint signatures, gossip, or tail-latency claim.'}
evidence={'metadata':metadata,'runs':[]}
previous_path=repo/'research/prefix_sizes/native/measurements-2026-09-22.json'
previous=json.loads(previous_path.read_text());expected={(x['mode'],x['n'],x['seed']):x for x in previous['runs'] if x['low_radix']==2 and x['low_levels']==0}
metadata['previous_measurements_sha256']=hashlib.sha256(previous_path.read_bytes()).hexdigest()
for rep in range(3):
    modes=['flat','nested','nested8','buffered'];modes=modes[rep:]+modes[:rep]
    for mode in modes:
        start=time.monotonic();seed=22092026+rep;n=1000003
        row=json.loads(subprocess.check_output(['taskset','-c',str(cpu),str(binary),mode,str(n),str(seed),'hardware','8'],text=True))
        old=expected[mode,n,seed]
        assert row['root_digest']==old['root_digest']
        for field,previous_field in [('payload_bytes','retained_payload_bytes'),('allocated_bytes','allocated_bytes'),('internal_hashes','internal_hashes'),('max_append_hashes','max_append_hashes'),('node_counts','node_counts'),('node_capacities','node_capacities')]:
            assert row['reference'][field]==old[previous_field],(mode,field,row['reference'][field],old[previous_field])
        row['frozen_reference_counts_match']=True;row['repetition']=rep;row['process_seconds']=time.monotonic()-start
        evidence['runs'].append(row)
        assert fingerprint()==metadata['source_sha256']
        out.write_text(json.dumps(evidence,indent=2)+'\n')
        a,b=row['calendar'],row['reference']
        print(len(evidence['runs']),mode,'append',round(a['append_ns_per_record']/b['append_ns_per_record'],3),'payload',round(a['payload_bytes']/b['payload_bytes'],3),'allocated',round(a['allocated_bytes']/b['allocated_bytes'],3),'history d1',round(row['histories'][0]['calendar_generation_ns']/row['histories'][0]['best_reference_generation_ns'],3),flush=True)
metadata['finished_utc']=time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime());metadata['source_verified_after_run']=fingerprint()==metadata['source_sha256']
out.write_text(json.dumps(evidence,indent=2)+'\n')
print('DONE',hashlib.sha256(out.read_bytes()).hexdigest(),flush=True)
