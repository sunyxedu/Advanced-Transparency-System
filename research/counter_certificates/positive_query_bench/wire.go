// Specialized canonical CBOR/SWbytes1 decoder for the genuine positive-proof packet (including byte-object sharing).
package main

/*
#cgo linux LDFLAGS: -l:libzstd.so.1
#include <stddef.h>
extern size_t ZSTD_decompress(void*,size_t,const void*,size_t);
extern unsigned long long ZSTD_getFrameContentSize(const void*,size_t);
extern size_t ZSTD_findFrameCompressedSize(const void*,size_t);
extern unsigned ZSTD_isError(size_t);
extern const char* ZSTD_versionString(void);
*/
import "C"
import (
	"encoding/binary"
	"unsafe"
)

func zVersion() string { return C.GoString(C.ZSTD_versionString()) }

const packetLimit = 1 << 28

func (s *scratch) unpackFrame(src []byte) []byte {
	check(len(src) > 0)
	ptr := unsafe.Pointer(unsafe.SliceData(src))
	n := C.ZSTD_getFrameContentSize(ptr, C.size_t(len(src)))
	check(n > 0 && uint64(n) <= packetLimit)
	stored := C.ZSTD_findFrameCompressedSize(ptr, C.size_t(len(src)))
	check(C.ZSTD_isError(stored) == 0 && uint64(stored) == uint64(len(src)))
	if uint64(n) > uint64(cap(s.expanded)) {
		s.expanded = make([]byte, int(n))
	}
	dst := s.expanded[:int(n)]
	z := C.ZSTD_decompress(unsafe.Pointer(unsafe.SliceData(dst)), C.size_t(len(dst)), ptr, C.size_t(len(src)))
	check(C.ZSTD_isError(z) == 0 && uint64(z) == uint64(n))
	return dst[:int(z)]
}
func (r *cursor) header() (byte, uint64) {
	h := r.byte()
	tag, v := h>>5, h&31
	var n uint64
	switch {
	case v < 24:
		n = uint64(v)
	case v == 24:
		n = uint64(r.byte())
		check(n >= 24)
	case v == 25:
		n = uint64(binary.BigEndian.Uint16(r.take(2)))
		check(n >= 256)
	case v == 26:
		n = uint64(binary.BigEndian.Uint32(r.take(4)))
		check(n >= 65536)
	case v == 27:
		n = binary.BigEndian.Uint64(r.take(8))
		check(n >= 1<<32)
	default:
		panic(invalid)
	}
	return tag, n
}
func (r *cursor) number(tag byte) uint64 { k, n := r.header(); check(k == tag); return n }
func (r *cursor) list() int              { n := r.number(4); check(n <= uint64(len(r.data)-r.at)); return int(n) }
func (r *cursor) blob(defs [][]byte) []byte {
	k, n := r.header()
	if k == 1 {
		check(n < uint64(len(defs)))
		return defs[n]
	}
	check(k == 2 && n <= uint64(len(r.data)-r.at))
	return r.take(int(n))
}
func cborWidth(n uint64) int {
	switch {
	case n < 24:
		return 1
	case n < 256:
		return 2
	case n < 1<<16:
		return 3
	case n < 1<<32:
		return 5
	default:
		return 9
	}
}
func byteWidth(v []byte) int { return len(v) + cborWidth(uint64(len(v))) }

type decoded struct {
	dir, post []byte
	bodies    [][]byte
	index     uint64
	path      [64]hash
	depth     int
}

func (s *scratch) wire(packet []byte, n int, withCatalogue bool) decoded {
	check(len(packet) >= 17 && string(packet[:8]) == "SWbytes1")
	mode := packet[8]
	expanded := binary.BigEndian.Uint64(packet[9:17])
	check(mode < 4 && expanded <= packetLimit && len(packet)-17 <= packetLimit)
	raw := packet[17:]
	if mode >= 2 {
		raw = s.unpackFrame(raw)
	}
	if mode&1 == 0 {
		check(uint64(len(raw)) == expanded)
	}
	r := cursor{data: raw}
	s.defs = s.defs[:0]
	if mode&1 == 1 {
		check(r.list() == 2)
		total := r.list()
		for i := 0; i < total; i++ {
			s.defs = append(s.defs, r.blob(s.defs))
		}
	}
	check(r.list() == 3)
	var d decoded
	extra := 0
	if withCatalogue {
		check(r.list() == 2 && r.list() == 2)
		d.index = r.number(0)
		d.depth = r.list()
		check(d.depth <= 64)
		extra = 1 + 1 + cborWidth(d.index) + cborWidth(uint64(d.depth))
		for j := 0; j < d.depth; j++ {
			b := r.blob(s.defs)
			check(len(b) == 32)
			copy(d.path[j][:], b)
			extra += byteWidth(b)
		}
	}
	d.dir = r.blob(s.defs)
	d.post = r.blob(s.defs)
	check(r.list() == n)
	s.bodyViews = s.bodyViews[:0]
	expected := 1 + extra + byteWidth(d.dir) + byteWidth(d.post) + cborWidth(uint64(n))
	for j := 0; j < n; j++ {
		b := r.blob(s.defs)
		s.bodyViews = append(s.bodyViews, b)
		expected += byteWidth(b)
	}
	r.done()
	check(uint64(expected) == expanded)
	d.bodies = s.bodyViews
	return d
}
