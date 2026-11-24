"""Compile the exact prices of independently decodable original RFC blocks from per-record dictionary offers."""

from struct import pack

import zstandard
from ct_semantic_index import varint
from compact_manifest_projection import natural
from packed_digit_runs import require
from rank_page_cover import split_size


def span(i,j,n):
    width=1 << (i^j).bit_length()
    start=(i//width)*width
    return start,min(n,start+width)


def compile_prices(baseline,offers):
    n=len(baseline)
    levels=[[] for _ in range(n.bit_length()+1)]
    require(n and all(type(p) is int and p>=0 for p in baseline),'invalid literal prices')
    for i,deps,price in offers:
        require(type(i) is int and 0<=i<n and type(price) is int and price>=0 and
                all(type(j) is int and 0<=j<i for j in deps),'invalid backwards dictionary offer')
        first=min(deps,default=i)
        levels[(first^i).bit_length()].append((i,first,price))
    current=list(baseline)
    rebates={}
    for level in levels:
        for i,first,price in level:
            if price<current[i]:
                where=span(first,i,n)
                rebates[where]=rebates.get(where,0)+current[i]-price
                current[i]=price
    table={}
    def collect(a,b):
        if b==a+1:
            full=baseline[a]
        else:
            mid=a+split_size(b-a)
            full=collect(a,mid)+collect(mid,b)
        result=full-rebates.get((a,b),0)
        table[a,b]=result
        return result
    collect(0,n)
    return table


def entry(op,data):
    return op+pack('>I',len(data))+data


def dictionary(raw):
    return zstandard.ZstdCompressionDict(raw,dict_type=zstandard.DICT_TYPE_RAWCONTENT)


def recreate(raw,base,distance,tag,compressor):
    if tag==b'L':
        return entry(tag,raw)
    if tag==b'Z':
        return entry(tag,compressor.compress(raw))
    require(tag in (b'R',b'V') and base,'invalid earlier-record dictionary')
    encoded=zstandard.ZstdCompressor(level=5,dict_data=dictionary(base)).compress(raw)
    reference=b'R'+bytes([distance]) if distance<256 else b'V'+varint(distance)
    require(reference[:1]==tag,'incorrect reference width')
    return reference+pack('>I',len(encoded))+encoded


def record_options(rows,i,compressor,distances,cap=4096,*,raw=None):
    if raw is None:
        raw=rows[i]
    literal=min((entry(b'L',raw),entry(b'Z',compressor.compress(raw))),key=len)
    options=[(i,literal)]
    for distance in distances:
        if i<distance:
            continue
        base=rows[i-distance][-cap:]
        if not base:
            continue
        desc=recreate(raw,base,distance,b'R' if distance<256 else b'V',compressor)
        if len(desc)<len(literal):
            options.append((i-distance,desc))
    return options


class Records:
    def __init__(self,rows,distances=(1,4,16),cap=4096):
        require(cap==4096 and all(type(d) is int and 0<d<1<<64 for d in distances),'unknown dictionary profile')
        compressor=zstandard.ZstdCompressor(level=5)
        self.records=[]
        prices=[]
        offers=[]
        for i,raw in enumerate(rows):
            options=record_options(rows,i,compressor,distances,cap)
            prices.append(len(options[0][1]))
            offers.extend((i,(j,),len(desc)) for j,desc in options[1:])
            self.records.append(options)
        self.prices=compile_prices(prices,offers)
        self.offers=len(offers)

    def cost(self,a,b):
        return 1+self.prices[a,b]

    def encode(self,a,b):
        data=bytearray(b'I')
        for options in self.records[a:b]:
            data.extend(min((desc for j,desc in options if j>=a),key=len))
        require(len(data)==self.cost(a,b),'original dictionary interval price mismatch')
        return bytes(data)


def decode(reader,count):
    rows=[]
    for _ in range(count):
        op=reader.take(1)
        if op in (b'R',b'V'):
            gap=reader.number(1) if op==b'R' else natural(reader)
            require(op!=b'V' or gap>=256,'noncanonical distant dictionary reference')
            require(0<gap<=len(rows),'cross-boundary dictionary reference')
            d=zstandard.ZstdDecompressor(dict_data=dictionary(rows[-gap][-4096:]))
        elif op==b'Z':
            d=zstandard.ZstdDecompressor()
        else:
            require(op==b'L','unknown record coding')
            d=None
        payload=reader.take(reader.number(4))
        rows.append(d.decompress(payload,allow_extra_data=False) if d else payload)
    return rows
