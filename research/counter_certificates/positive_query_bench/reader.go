// Verify the native binary posting and ordered-directory programs directly against a receiver-held root.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"math/bits"
	"sort"
)

type hash [32]byte
type ref [56]byte

var invalid = errors.New("invalid native positive proof")

func check(ok bool) {
	if !ok {
		panic(invalid)
	}
}

type cursor struct {
	data []byte
	at   int
}

func (r *cursor) take(n int) []byte {
	check(n >= 0 && n <= len(r.data)-r.at)
	b := r.data[r.at : r.at+n]
	r.at += n
	return b
}
func (r *cursor) byte() byte { return r.take(1)[0] }
func (r *cursor) nat() uint64 {
	var v uint64
	for shift := uint(0); shift < 64; shift += 7 {
		b := r.byte()
		if shift == 63 {
			check(b <= 1)
		}
		v |= uint64(b&127) << shift
		if b < 128 {
			check(shift == 0 || b != 0)
			return v
		}
	}
	panic(invalid)
}
func (r *cursor) done() { check(r.at == len(r.data)) }
func (r *cursor) ref() ref {
	tag := r.byte()
	check(tag <= 1)
	var v ref
	copy(v[:8], r.take(8))
	if tag == 0 {
		copy(v[8:16], v[:8])
		binary.BigEndian.PutUint64(v[16:24], 1)
	} else {
		copy(v[8:24], r.take(16))
		a, b, n := binary.BigEndian.Uint64(v[:8]), binary.BigEndian.Uint64(v[8:16]), binary.BigEndian.Uint64(v[16:24])
		check(a < b && n > 1 && n-1 <= b-a)
	}
	copy(v[24:], r.take(32))
	return v
}

type counts struct{ Atoms, PostingForks, DirectoryLeaves, DirectoryForks, RawLeaves, RawBlocks, CatalogueLeaves, CatalogueForks int }

func (c counts) nativeBlocks() int {
	return c.Atoms + 3*c.PostingForks + 2*(c.DirectoryLeaves+c.DirectoryForks)
}
func (c counts) nativeHashes() int {
	return c.Atoms + c.PostingForks + c.DirectoryLeaves + c.DirectoryForks
}
func atom(p uint64, raw hash, m *counts) ref {
	var v ref
	binary.BigEndian.PutUint64(v[:8], p)
	copy(v[8:16], v[:8])
	binary.BigEndian.PutUint64(v[16:24], 1)
	var b [48]byte
	copy(b[:8], "NPATOM01")
	copy(b[8:16], v[:8])
	copy(b[16:], raw[:])
	h := sha256.Sum256(b[:])
	copy(v[24:], h[:])
	if m != nil {
		m.Atoms++
	}
	return v
}
func postingJoin(a, b ref, m *counts) ref {
	check(binary.BigEndian.Uint64(a[8:16]) < binary.BigEndian.Uint64(b[:8]))
	n, c := bits.Add64(binary.BigEndian.Uint64(a[16:24]), binary.BigEndian.Uint64(b[16:24]), 0)
	check(c == 0)
	var data [120]byte
	copy(data[:8], "NPJOIN01")
	copy(data[8:64], a[:])
	copy(data[64:], b[:])
	h := sha256.Sum256(data[:])
	var v ref
	copy(v[:8], a[:8])
	copy(v[8:16], b[8:16])
	binary.BigEndian.PutUint64(v[16:24], n)
	copy(v[24:], h[:])
	if m != nil {
		m.PostingForks++
	}
	return v
}
func entry(k hash, v ref, m *counts) hash {
	var b [97]byte
	copy(b[1:9], "ASentry1")
	copy(b[9:41], k[:])
	copy(b[41:], v[:])
	if m != nil {
		m.DirectoryLeaves++
	}
	return sha256.Sum256(b[:])
}
func rfc(a, b hash) hash {
	var x [65]byte
	x[0] = 1
	copy(x[1:33], a[:])
	copy(x[33:], b[:])
	return sha256.Sum256(x[:])
}
func branch(left uint64, a hash, right uint64, b hash, weighted bool, m *counts) hash {
	if m != nil {
		m.DirectoryForks++
	}
	if !weighted {
		return rfc(a, b)
	}
	var x [88]byte
	copy(x[:8], "ASbranch")
	binary.BigEndian.PutUint64(x[8:16], left)
	copy(x[16:48], a[:])
	binary.BigEndian.PutUint64(x[48:56], right)
	copy(x[56:], b[:])
	return sha256.Sum256(x[:])
}
func split(n uint64) uint64 { check(n > 1); return uint64(1) << (bits.Len64(n-1) - 1) }

type route struct {
	k      hash
	points []uint64
	bodies []int
}
type request struct {
	routes    []route
	positions []uint64
}
type dirRow struct {
	pos   uint64
	k     hash
	index int
	guard ref
}
type postFrame struct {
	left ref
	have bool
}
type dirFrame struct {
	start, width, older uint64
	left                hash
	have                bool
}
type scratch struct {
	refs             []ref
	leaves           []hash
	rows             []dirRow
	post             []postFrame
	dir              []dirFrame
	rawBuf, expanded []byte
	defs, bodyViews  [][]byte
}

func makeScratch(q *request, bodyMax, expandedMax int) *scratch {
	return &scratch{refs: make([]ref, len(q.routes)), leaves: make([]hash, len(q.positions)), rows: make([]dirRow, 0, len(q.routes)), post: make([]postFrame, 0, 64), dir: make([]dirFrame, 0, 64), rawBuf: make([]byte, bodyMax+1), expanded: make([]byte, expandedMax), bodyViews: make([][]byte, 0, len(q.positions))}
}
func (s *scratch) rawHashes(values [][]byte, m *counts) {
	check(len(values) == len(s.leaves))
	for i, b := range values {
		if len(b) >= len(s.rawBuf) {
			check(len(b) < packetLimit)
			s.rawBuf = make([]byte, len(b)+1)
		}
		copy(s.rawBuf[1:], b)
		s.leaves[i] = sha256.Sum256(s.rawBuf[:len(b)+1])
		if m != nil {
			m.RawLeaves++
			m.RawBlocks += (len(b) + 73) / 64
		}
	}
}
func (s *scratch) postingRoots(q *request, program []byte, m *counts) {
	r := cursor{data: program}
	for i, key := range q.routes {
		used := 0
		stack := s.post[:0]
		done := false
		var v ref
		for !done {
			switch r.byte() {
			case 0:
				v = r.ref()
			case 1:
				check(used < len(key.points))
				v = atom(key.points[used], s.leaves[key.bodies[used]], m)
				used++
			case 2:
				stack = append(stack, postFrame{})
				continue
			default:
				panic(invalid)
			}
			for {
				n := len(stack)
				if n == 0 {
					done = true
					break
				}
				p := &stack[n-1]
				if !p.have {
					p.left = v
					p.have = true
					break
				}
				v = postingJoin(p.left, v, m)
				stack = stack[:n-1]
			}
		}
		check(used == len(key.points))
		s.refs[i] = v
		s.post = stack[:0]
	}
	r.done()
}
func (s *scratch) dirHeader(q *request, n uint64, r *cursor) {
	total := r.nat()
	check(total <= n && total <= uint64(len(r.data)))
	s.rows = s.rows[:0]
	var next uint64
	seen := 0
	for j := uint64(0); j < total; j++ {
		offset := r.nat()
		p, c := bits.Add64(next, offset, 0)
		check(c == 0 && p < n)
		next = p + 1
		var row dirRow
		row.pos = p
		mode := r.byte()
		if mode == 0 {
			who := r.nat()
			check(who == uint64(seen) && seen < len(q.routes))
			row.index = seen
			row.k = q.routes[seen].k
			seen++
		} else {
			check(mode == 1)
			copy(row.k[:], r.take(32))
			i := sort.Search(len(q.routes), func(i int) bool { return bytes.Compare(q.routes[i].k[:], row.k[:]) >= 0 })
			check(i == len(q.routes) || q.routes[i].k != row.k)
			row.guard = r.ref()
			row.index = -1
		}
		if len(s.rows) > 0 {
			check(bytes.Compare(s.rows[len(s.rows)-1].k[:], row.k[:]) < 0)
		}
		s.rows = append(s.rows, row)
	}
	check(seen == len(q.routes) && seen > 0)
}
func (s *scratch) directory(q *request, n uint64, proof []byte, weighted bool, m *counts) hash {
	r := cursor{data: proof}
	s.dirHeader(q, n, &r)
	stack := s.dir[:0]
	start, size := uint64(0), n
	at := 0
	var value hash
	for {
		if at >= len(s.rows) || s.rows[at].pos >= start+size {
			copy(value[:], r.take(32))
		} else if size == 1 {
			row := s.rows[at]
			check(row.pos == start)
			v := row.guard
			if row.index >= 0 {
				v = s.refs[row.index]
			}
			value = entry(row.k, v, m)
			at++
		} else {
			w := split(size)
			if weighted {
				given := r.nat()
				if given != 0 {
					check(given < size && given != w)
					w = given
				}
			}
			stack = append(stack, dirFrame{start: start, width: size, older: w})
			size = w
			continue
		}
		for {
			depth := len(stack)
			if depth == 0 {
				check(at == len(s.rows))
				r.done()
				s.dir = stack[:0]
				return value
			}
			p := &stack[depth-1]
			if !p.have {
				p.have = true
				p.left = value
				start = p.start + p.older
				size = p.width - p.older
				break
			}
			value = branch(p.older, p.left, p.width-p.older, value, weighted, m)
			stack = stack[:depth-1]
		}
	}
}
func catalogue(root hash, count, index uint64, path []hash, m *counts) hash {
	check(count > 0 && index < count)
	var data [41]byte
	copy(data[1:9], "ASlayout")
	copy(data[9:], root[:])
	value := sha256.Sum256(data[:])
	var sides [64]bool
	length := 0
	for count > 1 {
		w := split(count)
		sides[length] = index >= w
		length++
		if index >= w {
			index -= w
			count -= w
		} else {
			count = w
		}
	}
	check(len(path) == length)
	for i := length - 1; i >= 0; i-- {
		v := path[length-1-i]
		if sides[i] {
			value = rfc(v, value)
		} else {
			value = rfc(value, v)
		}
	}
	if m != nil {
		m.CatalogueLeaves++
		m.CatalogueForks += length
	}
	return value
}
