"""Price selective native group search on signed Go49k with true old versus replay-derived issuer roots."""

from hashlib import sha256
import json
from pathlib import Path
from time import perf_counter

from check_run_large_queries import strong_original
from check_shared_native_histories import querysets
import external_prefix_caps as caps
from measure_run_source_controls import large_source
import native_incidence_windows as sparse
import predicted_native_incidence as predicted
import shared_window_codec as codec


OUTPUT=Path('tmp/native-incidence-windows-2026-11-23/go49152')


def run():
    s=large_source()
    OUTPUT.mkdir(parents=True,exist_ok=True)
    controls={}
    for name,(q,wanted) in querysets(s,'go',49152).items():
        receipt_backed=name=='certified-128-dense'
        source=s.earlier if receipt_backed else s
        variants={}
        for mode,budget in [('union',0),('extrema',0),('best',16)]:
            start=perf_counter()
            packet,work=sparse.build(source,'ordinary',q,extra=budget,style=mode)
            ready=perf_counter()
            values,checks=sparse.read(source.sources['ordinary'],'ordinary',q,packet,maximum_extra=budget)
            dt=perf_counter()-ready
            assert [sha256(caps.encode(a)).digest() for a in values]==wanted
            wire,price=codec.encode(packet)
            variants[mode]=dict(warm_shared_bytes=len(wire),strip_bytes=len(caps.encode(packet)),
                                build_seconds=ready-start,verify_seconds=dt,**work,**checks)
        # The exact same original grouping/coverage prior includes the old issuer openings in this price.
        for method in (0,1):
            start=perf_counter()
            packet,work=predicted.build(source,'ordinary',q,method=method,extra=8)
            ready=perf_counter()
            values,checks=predicted.read(source.sources['ordinary'],'ordinary',q,packet,reader=source.reader,
                                         wasm=source.wasm,maximum_extra=8)
            dt=perf_counter()-ready
            assert [sha256(caps.encode(a)).digest() for a in values]==wanted
            fast=Path('tmp/go-scaled-direct-2026-11-22/native-go-mapper')
            assert sha256(fast.read_bytes()).hexdigest()=='5c73486e34bb5dd52f8315a307d84349b3c0abf18b624903406813f5c86b279f'
            start_fast=perf_counter()
            alternate,_=predicted.read(source.sources['ordinary'],'ordinary',q,packet,reader=fast,
                                       wasm=source.wasm,maximum_extra=8)
            native_seconds=perf_counter()-start_fast
            assert alternate==values
            variants['predict-'+str(method)]=dict(warm_shared_bytes=len(codec.encode(packet)[0]),
                 build_seconds=ready-start,verify_seconds=dt,same_wire_native_predictor_seconds=native_seconds,
                 **work,**checks)
        prior,check=strong_original(source,name,q,'nearest')
        prior_start=perf_counter()
        prior_results=check(prior)
        prior_time=perf_counter()-prior_start
        assert [sha256(caps.encode(a)).digest() for a in prior_results]==wanted
        prior_wire=codec.encode(prior)[0]
        controls[name]=dict(conditional=not receipt_backed,queries=len(q),true_old_issued_root_at=128,
                            same_source_prior_bytes=len(prior_wire),prior_read_seconds=prior_time,variants=variants)
        print(name,[(k,v['warm_shared_bytes']) for k,v in variants.items()],len(prior_wire),flush=True)
    (OUTPUT/'checked.json').write_text(json.dumps(dict(external_signed_size=s.sources['ordinary'][2],
            projected_records=49152,actual_preheld_auxiliary=[0,16,20,128],cohorts=controls),indent=2)+'\n')


if __name__=='__main__':
    run()
