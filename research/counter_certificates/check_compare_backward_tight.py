"""Price shared allocation defaults and cross-row reuse under already enrolled exact old raw/semantic roots."""

from bisect import bisect_left
from collections import defaultdict
from hashlib import sha256
from pathlib import Path
import json
import subprocess
import sys
from tempfile import TemporaryDirectory
from time import process_time

from backward_radix_joint import make,check
from backward_radix_service import Archive
from check_compare_backward_service import cheap,guarded,posting_sets
from check_version_page_service import load
from compare_backward_costs import watch_hashes
from compare_backward_origin import answer_hash
from compare_backward_paid import radix_fields
from compare_backward_service import receive,unpack,wire
from compare_backward_windows import post_options
from compare_backward_workload import AREA,compress
from external_prefix_caps import encode,decode
from packed_digit_runs import require
from compact_manifest_projection import natural
from monotone_graph import Reader


def run(case):
    f=AREA/case;folder=f/'packets';bs=f/'comparison-base.json'
    if not bs.exists():bs.write_bytes((f/'comparison.json').read_bytes())
    baseline=json.loads(bs.read_bytes());qs=decode((f/'schedule').read_bytes())
    _,dates,rows,raw,posts,_,_=load(case);scopes=decode((f/f'compile-{len(dates)}.scopes').read_bytes())
    frames=[defaultdict(list) for _ in dates]
    for k,ps in posts.items():
        for p in ps:frames[bisect_left(dates,p+1)][k].append(p)
    arc=Archive(1,capture=True)
    for scope,g in zip(scopes,frames,strict=True):
        last=arc.publish(scope[0],g)
        require(last.root==scope[3] and last.seq==scope[2],'wrong exact original history')
    report=[]
    for i,(q,entry) in enumerate(zip(qs,baseline['prices'],strict=True)):
        orig=entry['arms']['rd'];oldguard=orig['guard_only']
        files=[]
        for ext in ('.rd','.rd.guard'):
            path=folder/(str(i)+ext);saved=folder/(str(i)+ext+'.base')
            if not saved.exists():saved.write_bytes(path.read_bytes())
            files.append(saved.read_bytes())
        require(sha256(files[0]).hexdigest()==orig['wire_sha256'] and sha256(files[1]).hexdigest()==oldguard['wire_sha256'],
                'changed original matched comparison baseline')
        label,e,n,pin,asked=q;scope=scopes[e-1]
        active=[(k,l,h,b) for k,l,h,b in asked if l<h]
        if not active:continue
        names=[k for k,_,_,_ in active]
        _,common=unpack(files[0]);rc,_=compress(common,major=len(encode(common))>300000)
        expected=receive(scope,q,files[0])
        answers=[a for ask,a in zip(asked,expected,strict=True) if ask[1]<ask[2]]
        p=make(arc,e,names);check(scope[2],scope[3],names,1,p)
        borrowed=radix_fields(p,names,4)
        forms=[post_options(arc,e,n,ask,[p for p,_ in ans]) for ask,ans in zip(active,answers,strict=True)]
        availability=posting_sets(forms)
        options=[]
        for mode,point in ((4,p),(5,borrowed)):
            candidates=[[mode,point,x] for x in availability]
            if len(forms)>1 or len(rc)>65536:
                candidates=sorted(candidates,key=cheap)[:4]+[[mode,point,[x[0] for x in forms]]]
            for candidate in {encode(x):x for x in candidates}.values():
                packet,codec=wire('rd',candidate,common,rc)
                options.append((len(packet),packet,codec,candidate))
        out={}
        def describe(option):
            amount,packet,codec,form=option
            start=process_time();ans=receive(scope,q,packet);cpu=process_time()-start
            require(ans==expected,'changed original contents under tight radix openings')
            with watch_hashes() as calls:
                require(receive(scope,q,packet)==expected,'different metered joint answer')
            fields=form[1]
            return dict(bytes=amount,codec=codec,verified_cpu_ms=1000*cpu,selected_mode=form[0],wire_sha256=sha256(packet).hexdigest(),
                        compressed_index=len(compress(['rd',form])[0]),sha256_calls=calls[0],sha256_compression_blocks=calls[1],
                        distinct_rows=natural(Reader(fields[0])),metadata_bytes=len(fields[0]),exits_bytes=len(fields[2]),
                        operand_code_bytes=len(fields[3]),operand_literal_words=len(fields[4])//32)
        for j,allowed in enumerate((options,[v for v in options if guarded('rd',v[3])])):
            alt=min(allowed,key=lambda x:x[0]);facts=describe(alt)
            outer=orig if j==0 else oldguard
            success=alt[0]<=len(files[j]);chosen={**facts} if success else {**outer}
            chosen.pop('guard_only',None)
            name='guard_only' if j else 'minimum'
            out[name]=dict(previous_bytes=outer['bytes'],tight=facts,chosen=chosen)
            path=folder/(str(i)+('.rd.guard' if j else '.rd'))
            path.write_bytes(alt[1] if success else files[j])
        updated=out['minimum']['chosen'];updated['guard_only']=out['guard_only']['chosen']
        updated['prior_joint_or_point_bytes']=orig['bytes']
        entry['arms']['rd']=updated
        report.append([i,out])
    cmd=[sys.executable,Path(__file__).with_name('compare_backward_service.py').resolve(),f/f'compile-{len(dates)}.scopes',f/'schedule',folder]
    with TemporaryDirectory() as tmp:
        proc=subprocess.run(cmd,cwd=tmp,capture_output=True)
    require(proc.returncode==0,proc.stderr.decode(errors='replace')[-800:])
    for i,arm,identity,seconds in decode(proc.stdout):
        expected=baseline['prices'][i]
        require(identity==expected['answers_sha256'],'detached final raw+key answer differs')
        expected['arms'][arm]['fresh_cpu_ms']=seconds*1000
    (f/'comparison.json').write_text(json.dumps(baseline,indent=2)+'\n')
    (f/'tight-prices.json').write_text(json.dumps(report,indent=2)+'\n')
    print(case,len(report),sum(z['minimum']['tight']['bytes']<z['minimum']['previous_bytes'] for _,z in report),flush=True)


if __name__=='__main__':run(sys.argv[1])
