"""Matched proofs, ideal history inventories and emitted-node simulations."""
import argparse
import hashlib
import json
from pathlib import Path
import random
import subprocess
import time
import model
import stream

HERE = Path(__file__).resolve().parent
REPO = HERE.parent.parent
PROFILES = [(2,0),(3,1),(3,2),(4,1),(4,2),(4,3),(7,1)]


class Inventory:
    def __init__(self):
        self.identities,self.physical,self.counts = {},{},{}
        self.maximum = 0

    def intern(self,node):
        physical = (node.start,node.height) if node.height is not None else None
        if physical is not None and physical in self.physical:
            return self.physical[physical]
        if node.size == 1:
            key,arity = ('leaf',node.start),0
        else:
            key = tuple(self.intern(x) for x in node.children())
            arity = len(key)
        if key not in self.identities:
            self.identities[key] = len(self.identities)
            self.counts[arity] = self.counts.get(arity,0)+1
        value = self.identities[key]
        if physical is not None:
            self.physical[physical] = value
        return value

    def include(self,tree):
        before = len(self.identities)
        self.intern(tree)
        self.maximum = max(self.maximum,len(self.identities)-before)

    def result(self,profile,kind,n):
        payload = self.counts[0]*48+8*n+sum((56+8*b)*v for b,v in self.counts.items() if b)
        return {'low_radix':profile.low_radix,'low_levels':profile.low_levels,'kind':kind,'n':n,
                'ideal_node_counts':self.counts,'ideal_history_nodes':len(self.identities),
                'completed_mountain_hashes':profile.retained_hashes(n),'ideal_packed_payload_bytes':payload,
                'ideal_branch_blocks':sum(model.branch_blocks(b)*v for b,v in self.counts.items() if b),
                'maximum_new_distinct_trees':self.maximum}


def close_blocks(root,cut):
    stack,at,blocks = [root],0,0
    while stack:
        node = stack.pop()
        if at < len(cut) and node == cut[at]:
            at += 1
        else:
            children = node.children()
            blocks += model.branch_blocks(len(children))
            stack.extend(reversed(children))
    assert at == len(cut)
    return blocks


def historical_queries(n):
    result = []
    for repeat in range(3):
        rng = random.Random(24092026+repeat)
        for _ in range(256):
            end = rng.randrange(1,n+1)
            result.append((end,rng.randrange(end)))
    return result


def one_append_queries(n):
    mask = 2**64-1
    for repeat in range(3):
        state = 22092026+repeat
        for _ in range(256):
            state ^= (state<<13)&mask
            state ^= state>>7
            state ^= (state<<17)&mask
            end = 2+state%(n-1)
            yield end-1,end


def query_profile(n,profile,kind):
    root = model.root(n,profile,kind)
    current = model.path_totals(root)
    historical = [model.profile_path(model.root(end,profile,kind),index) for end,index in historical_queries(n)]
    short = []
    for m,end in one_append_queries(n):
        a,b = model.root(m,profile,kind),model.root(end,profile,kind)
        cut,prefix,_ = model.common_cut(a,b)
        short.append((len(cut),close_blocks(a,cut[:prefix])+close_blocks(b,cut)+2))
    points = []
    for recency in sorted({1,2,16,256,n}):
        if recency <= n:
            s,h,c = model.profile_path(root,n-recency)
            points.append({'recency':recency,'siblings':s,'branch_hashes':h,'branch_blocks':c})
    histories = []
    for delta in (1,2,16,256,65536):
        if delta >= n:
            continue
        old = model.root(n-delta,profile,kind)
        cut,prefix,_ = model.common_cut(old,root)
        histories.append({'delta':delta,'cut':len(cut),'old_prefix':prefix,
                          'closure_and_wrapper_blocks':close_blocks(old,cut[:prefix])+close_blocks(root,cut)+2})
    return {'low_radix':profile.low_radix,'low_levels':profile.low_levels,'kind':kind,'n':n,
            'current_mean_siblings':current[0]/n,'current_mean_branches':current[1]/n,'current_mean_branch_blocks':current[2]/n,
            'historical_samples':len(historical),'historical_mean_siblings':sum(x[0] for x in historical)/len(historical),
            'historical_mean_branches':sum(x[1] for x in historical)/len(historical),
            'historical_mean_branch_blocks':sum(x[2] for x in historical)/len(historical),
            'one_append_samples':len(short),'one_append_mean_cut':sum(x[0] for x in short)/len(short),
            'one_append_mean_closure_and_wrapper_blocks':sum(x[1] for x in short)/len(short),
            'fixed_recencies':points,'fixed_consistency':histories}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--output',type=Path,required=True)
    parser.add_argument('--ideal-capacity',type=int,default=8192)
    parser.add_argument('--stream-capacity',type=int,default=65536)
    parser.add_argument('--lengths',type=int,nargs='+',default=[65536,531441,1000003,1048576,1594323,1000000007,2**40])
    args = parser.parse_args()
    if args.output.exists():
        raise SystemExit('Refusing to overwrite existing results')
    assert args.ideal_capacity > 0 and args.stream_capacity > 0 and min(args.lengths) > 1
    files = [HERE/name for name in ('model.py','stream.py','screen.py','test_screen.py')]
    files += [HERE.parent/'radix_delayed/model.py',HERE.parent/'radix_delayed/mmb_reference.py']
    out = {'metadata': {
        'started_utc':time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime()),
        'git_head':subprocess.check_output(['git','rev-parse','HEAD'],text=True).strip(),
        'git_status':subprocess.check_output(['git','status','--short'],text=True),
        'scope':'symbolic counts and logical proof costs; no native timings or actual allocation claims',
        'inventory':'all roots, ideal global child-identity interning with indexed distinct leaves',
        'stream':'same local compiled-stack reuse as the preserved native manager; scans are diagnostic overhead, not a constant-time implementation',
        'canonical_encoding':'one-byte arity tag, 48-byte digests; one one-block checkpoint wrapper when published or verified',
        'sampling':'same 768 historical queries as prior symbolic screens; same 768 delta-one endpoints as prior native benchmark',
        'source_sha256':{str(p.relative_to(REPO)):hashlib.sha256(p.read_bytes()).hexdigest() for p in files},
    },'inventories':[],'streams':[],'queries':[]}
    for radix,levels in PROFILES:
        profile = model.Profile(radix,levels)
        for kind in model.KINDS:
            pool = Inventory()
            for n in range(1,args.ideal_capacity+1):
                pool.include(model.root(n,profile,kind))
            out['inventories'].append(pool.result(profile,kind,args.ideal_capacity))
            generator = stream.Stream(profile,kind)
            for _ in range(args.stream_capacity):
                generator.append()
            out['streams'].append(generator.result())
            print('history',radix,levels,kind,len(pool.identities),len(generator.archive.nodes),flush=True)
    for n in args.lengths:
        for radix,levels in PROFILES:
            for kind in model.KINDS:
                out['queries'].append(query_profile(n,model.Profile(radix,levels),kind))
        print('queries',n,flush=True)
    out['metadata']['finished_utc'] = time.strftime('%Y-%m-%dT%H:%M:%SZ',time.gmtime())
    args.output.write_text(json.dumps(out,indent=2)+'\n')


if __name__ == '__main__':
    main()
