"""Build matched, physical native proof-generation fixtures on the upstream VIndex calendar."""

import argparse
from array import array
from hashlib import sha256
import json
from pathlib import Path
from struct import pack

from backward_radix_nav import Navigation
from backward_radix_nav_bank import write as write_bank
from backward_radix_nav_literal import write as write_literal
from backward_radix_nav_wire import bytes_for, integer, packed_values
from backward_radix_rows import ZERO, digit_layout, join, read, row_hash
from backward_radix_service import read_key
from bench_vindex_dated_storage import Original, workload
from bench_vindex_native_lifetime import native_queries, origin_gold
from check_causal_native_archive import authority
from check_shared_window_genesis import config
from check_version_page_service import load
from check_vindex_lifetime_cache import NAMES
from external_prefix_caps import encode
from measure_backward_radix_nav import histories
from vindex_cold_windows import authenticate_raw
from vindex_external_audit import verify_lookup


AREA = Path("tmp/backward-radix-native-cpu-2026-11-25")


def name_requests(folder):
    data = (folder/"requests").read_bytes()
    assert data[:8] == b"RdCPUq01"
    result = bytearray(b"RdCPUq02"+data[8:12])
    cursor = 12
    for _ in range(int.from_bytes(data[8:12],"big")):
        length = int.from_bytes(data[cursor+20:cursor+22],"big")
        result.extend(data[cursor:cursor+12])
        result.extend(data[cursor+20:cursor+22+length])
        cursor += 22+length
    assert cursor == len(data)
    (folder/"named-requests").write_bytes(result)


def save_full(path, bank, tables):
    dictionary = {}
    offsets = [0]
    ids = array("I")
    columns = bytearray()

    def intern(digest):
        index = dictionary.get(digest)
        if index is None:
            index = len(dictionary)
            dictionary[digest] = index
        return index

    for row, links in zip(bank,tables,strict=True):
        roots = []
        for (z,b), earlier in zip(digit_layout(row.slots,1),links,strict=True):
            width = 1 << b
            heap = [None] * width + [bank[v-1].root if v else ZERO for v in earlier]
            for i in range(width-1,0,-1):
                heap[i] = join(b"RdTab001",heap[2*i],heap[2*i+1])
            ids.extend(intern(v) for v in heap[1:width])
            roots.append(heap[1])

        def directory(start, width):
            if width == 1:
                return roots[start]
            left = 1 << (width-1).bit_length()-1
            value = join(b"RdCol001",directory(start,left),directory(start+left,width-left))
            ids.append(intern(value))
            return value

        columns_hash = directory(0,len(roots))
        assert row.root == row_hash(row.seq,row.slot,row.slots,row.body,columns_hash)
        columns.extend(columns_hash)
        offsets.append(len(ids))
    (path/"columns").write_bytes(columns)
    ptr = bytes_for(len(ids))
    bits = max(1,(len(dictionary)-1).bit_length())
    with (path/"full-index").open("wb") as file:
        file.write(pack(">8sQQBB",b"RdHIdx01",len(bank),len(dictionary),ptr,bits))
        file.writelines(integer(n,ptr) for n in offsets)
        file.write(packed_values(ids,bits))
    with (path/"full-words").open("wb") as file:
        file.writelines(dictionary)
    return dict(unique_hashes=len(dictionary), all_native_handle_slots=len(ids), bits_per_handle=bits)


def stage(case):
    dest = AREA/case
    dest.mkdir(parents=True,exist_ok=True)
    origin, dates, rows, old_raw, posts, signed_size, old_roots = load(case)
    role = "go" if case.startswith("go") else case
    signature,*_ = authority(case,dates)
    size = authenticate_raw(role,len(rows),old_raw.at(len(rows)).root,signature,
                            config("go" if role=="go" else "sabre")[-1])
    assert size == signed_size
    arc, raw = histories(rows,posts,dates,None)
    for end in [0,*dates]:
        assert raw.at(end).root == old_raw.at(end).root
    registered = origin_gold(case,dates,old_roots)
    ordinary = workload(NAMES[case])
    request = bytearray(pack(">8sI",b"RdCPUq01",len(ordinary)))
    pins = bytearray(pack(">8sI",b"RdPin001",len(dates)+1))
    for (seq,root),original in zip(arc.navigation_pins,old_roots,strict=True):
        pins.extend(pack(">Q",seq)+root+original)
    (dest/"pins").write_bytes(pins)
    (dest/"vindex-queries").write_bytes(native_queries([(0,e,k) for e,k in ordinary]))
    original = Original(origin,"mmap")
    semantic = sha256()
    hits = hops = 0
    hist = {}
    try:
        with ((dest/"radix-answers").open("wb") as new_out,
              (dest/"point-answers").open("wb") as point_out,
              (dest/"vindex-answers").open("wb") as old_out):
            for epoch,key in ordinary:
                val,proof,extra = original.lookup(epoch,key)
                verify_lookup(old_roots[epoch],key,val,proof)
                assert registered[epoch,key] == (val,proof)
                record = old_roots[epoch] + bytes([val is not None])
                if val is not None:
                    record += val + pack(">QQQ",*extra[:3])
                old_out.write(record + pack(">I",len(proof)) + proof)
                point, body = arc.key(epoch,key)
                slot,payload,opening = point
                seq,root = arc.navigation_pins[epoch]
                assert read_key(seq,root,key,1,point) == body
                assert (None if body is None else body.post) == val
                if body is not None:
                    assert body.count == extra[2]
                    hits += 1
                assert read(seq,root,slot,1,opening) == arc.bank[opening[-1][0]-1].body
                assert opening[-1][1] == slot
                wire = encode(opening)
                new_out.write(pack(">I",len(wire))+wire)
                named = encode(point)
                point_out.write(pack(">I",len(named))+named)
                request.extend(pack(">IQQH",epoch,seq,slot,len(key))+key)
                semantic.update(encode([epoch,key,val]))
                hops += len(opening)
                hist[len(opening)] = hist.get(len(opening),0)+1
    finally:
        original.close()
    (dest/"requests").write_bytes(request)
    name_requests(dest)
    bank = arc.bank
    write_bank(dest/"bank",bank)
    coord_width = bytes_for(bank[-1].slots)
    with (dest/"coords").open("wb") as file:
        file.write(pack(">8sQB",b"RdCoord1",len(bank),coord_width))
        for row in bank:
            file.write(integer(row.slot,coord_width)+integer(row.slots,coord_width))
    with (dest/"names").open("wb") as file:
        file.write(pack(">8sQ",b"RdName01",bank[-1].slots-1))
        for name,slot in sorted((k,v) for k,v in arc.ids.items() if k is not None):
            file.write(pack(">QH",slot,len(name))+name)
    with (dest/"values").open("wb") as file:
        counts = bytes_for(max(body.count for body in arc.bodies))
        file.write(pack(">8sQBB",b"RdVal001",len(bank),coord_width,counts))
        for body in arc.bodies:
            file.write(integer(0 if body.successor is None else arc.ids[body.successor],coord_width))
            file.write(integer(body.count,counts))
            file.write(body.post)
    capture = lambda row: arc.tables[row.seq-1]
    write_literal(dest/"literal",bank,1,capture)
    nav = Navigation()
    for row in bank:
        nav.append(row.slot)
    wave = nav.write(dest/"wavelet",format="wavelet")
    full = save_full(dest,bank,arc.tables)
    sizes = {key:(dest/key).stat().st_size for key in ("bank","coords","columns","full-index","full-words","names","values","pins","literal","wavelet")}
    (dest/"manifest.json").write_text(json.dumps(dict(case=case,raw_count=len(rows),signed_size=signed_size,
        state_rows=len(bank),registered_slots=bank[-1].slots,epochs=dates,queries=len(ordinary),hits=hits,
        misses=len(ordinary)-hits,wavelet=wave,full=full,file_bytes=sizes,hops=hops,hop_histogram=hist,
        semantic_sha256=semantic.hexdigest(),radix_answers_sha256=sha256((dest/"radix-answers").read_bytes()).hexdigest(),
        point_answers_sha256=sha256((dest/"point-answers").read_bytes()).hexdigest(),
        vindex_answers_sha256=sha256((dest/"vindex-answers").read_bytes()).hexdigest(),
        source="Public raw signed prefix and approved reconstruction on the stock upstream VIndex issuance calendar. New large roots are locally computed."),
        indent=2)+"\n")
    assert (dest/"manifest.json").is_file()
    print(case,len(bank),len(ordinary),hops,sizes,flush=True)


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("cases",nargs="+",choices=NAMES)
    for item in cli.parse_args().cases:
        stage(item)
