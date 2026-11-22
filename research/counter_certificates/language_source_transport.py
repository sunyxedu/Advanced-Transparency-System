"""A framed alternative for sharing compression of a fixed raw suffix across original-source header candidates."""

from struct import pack,unpack_from
import zstandard

from check_extension_crossover import brotli_bytes
import external_prefix_caps as caps
from packed_digit_runs import require


TAG=b'LSzip001'


def candidates(data):
    return [(b'\0'+data),(b'\1'+zstandard.ZstdCompressor(level=19).compress(data)),(b'\2'+brotli_bytes(data,compress=True))]


def inflate(blob):
    require(type(blob) is bytes and blob and len(blob)<1<<29,'invalid original source component')
    if blob[0]==0:return blob[1:]
    if blob[0]==1:
        require(0<=zstandard.frame_content_size(blob[1:])<1<<29,'invalid original source expansion')
        return zstandard.ZstdDecompressor().decompress(blob[1:],max_output_size=1<<29,allow_extra_data=False)
    require(blob[0]==2,'unknown range compression')
    return brotli_bytes(blob[1:],compress=False)


def join(header,body):
    return TAG+pack('>I',len(header))+header+body


def decode(wire):
    require(len(wire)>=14 and wire[:8]==TAG,'incomplete original source envelope')
    n=unpack_from('>I',wire,8)[0];require(0<n<len(wire)-12,'missing original source section')
    header=caps.decode(inflate(wire[12:12+n]));require(type(header) is list and len(header)==12 and header[9] is None,'duplicate source bytes')
    header[9]=inflate(wire[12+n:]);return header
