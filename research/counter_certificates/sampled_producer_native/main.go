// Command sampled_producer generates the same historical sorted-page cut as the Python service.
package main

/*
#cgo linux LDFLAGS: -l:libzstd.so.1
#include <stddef.h>
extern unsigned long long ZSTD_getFrameContentSize(const void*, size_t);
extern size_t ZSTD_decompress(void*, size_t, const void*, size_t);
extern unsigned ZSTD_isError(size_t);
*/
import "C"

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strconv"
	"syscall"
	"time"
	"unsafe"
)

type hash [32]byte
type key struct {
	k hash
	p uint64
}

func cmp(x, y key) int {
	if a := bytes.Compare(x.k[:], y.k[:]); a != 0 {
		return a
	}
	if x.p < y.p {
		return -1
	}
	if x.p > y.p {
		return 1
	}
	return 0
}

type ref struct {
	n uint64
	h hash
}
type rd struct {
	b []byte
	i int
}

func (r *rd) take(n int) []byte {
	if n < 0 || n > len(r.b)-r.i {
		panic("truncated input")
	}
	v := r.b[r.i : r.i+n]
	r.i += n
	return v
}
func (r *rd) u() int {
	n, k := binary.Uvarint(r.b[r.i:])
	if k <= 0 || n > 1<<40 {
		panic("invalid varint")
	}
	r.i += k
	return int(n)
}
func (r *rd) u32() int    { return int(binary.BigEndian.Uint32(r.take(4))) }
func (r *rd) u64() uint64 { return binary.BigEndian.Uint64(r.take(8)) }
func (r *rd) hash() hash  { return hash(r.take(32)) }
func (r *rd) done() {
	if r.i != len(r.b) {
		panic("trailing input")
	}
}
func readfile(p string) []byte {
	v, e := os.ReadFile(p)
	if e != nil {
		panic(e)
	}
	return v
}

type page struct {
	level      int
	slots, sep []int
}
type oldpage struct {
	t int
	p page
}
type sample struct {
	t     int
	cells map[int]ref
}
type head struct {
	id int
	r  ref
}
type db struct {
	terms   []key
	leaves  []hash
	raw     [][]byte
	rawHash map[uint64]hash
	heads   []head
	p       [][]oldpage
	s       [][]sample
}

func open(archive, rows []byte) *db {
	b := &db{rawHash: make(map[uint64]hash)}
	r := rd{b: rows}
	for j, n := 0, r.u32(); j < n; j++ {
		b.raw = append(b.raw, r.take(r.u32()))
	}
	r.done()
	fingerprint := sha256.Sum256(archive)
	if hex.EncodeToString(fingerprint[:]) != os.Getenv("SAMPLED_ARCHIVE_PIN") {
		panic("changed source archive")
	}
	in := rd{b: archive}
	if string(in.take(8)) != "BHfiles1" {
		panic("wrong archival container")
	}
	compressed := in.take(int(in.u64()))
	if len(compressed) == 0 {
		panic("empty metadata")
	}
	size := C.ZSTD_getFrameContentSize(unsafe.Pointer(&compressed[0]), C.size_t(len(compressed)))
	if size == 0 || size > 1<<30 {
		panic("unavailable bounded zstd decompressed extent")
	}
	meta := make([]byte, int(size))
	decoded := C.ZSTD_decompress(unsafe.Pointer(&meta[0]), C.size_t(len(meta)), unsafe.Pointer(&compressed[0]), C.size_t(len(compressed)))
	if C.ZSTD_isError(decoded) != 0 || int(decoded) != len(meta) {
		panic("invalid stored metadata")
	}
	r = rd{b: meta}
	if string(r.take(8)) != "BHdisk03" {
		panic("expected explicit sampled levels")
	}
	r.u()
	r.u()
	for j, n := 0, r.u(); j < n; j++ {
		r.u()
	}
	labels := make([]hash, r.u())
	for i := range labels {
		labels[i] = r.hash()
	}
	b.terms = make([]key, r.u())
	b.leaves = make([]hash, len(b.terms))
	var at uint64
	for i := range b.terms {
		k := labels[r.u()]
		at += uint64(r.u())
		b.terms[i] = key{k, at}
		raw, ok := b.rawHash[at]
		if !ok {
			raw = sha256.Sum256(append([]byte{0}, b.raw[at]...))
			b.rawHash[at] = raw
		}
		var leaf [81]byte
		copy(leaf[1:], []byte("BHentry1"))
		copy(leaf[9:], k[:])
		binary.BigEndian.PutUint64(leaf[41:], at)
		copy(leaf[49:], raw[:])
		b.leaves[i] = sha256.Sum256(leaf[:])
	}
	b.heads = make([]head, r.u())
	for i := range b.heads {
		r.u()
		n, p := r.u(), r.u()
		b.heads[i] = head{p, ref{uint64(n), r.hash()}}
	}
	b.p = make([][]oldpage, r.u())
	for id := range b.p {
		l, n := r.u(), r.u()
		t := 0
		for j := 0; j < n; j++ {
			t += r.u()
			sz := r.u()
			p := page{level: l, slots: make([]int, sz)}
			for k := range p.slots {
				p.slots[k] = r.u()
			}
			if l > 0 {
				p.sep = make([]int, sz-1)
				for k := range p.sep {
					p.sep[k] = r.u()
				}
			}
			b.p[id] = append(b.p[id], oldpage{t, p})
		}
	}
	pool := in.b[in.i:]
	if len(pool)%32 != 0 {
		panic("invalid hash pool")
	}
	b.s = make([][]sample, len(b.p))
	for id := range b.s {
		t := 0
		var before map[int]ref
		for j, n := 0, r.u(); j < n; j++ {
			t += r.u()
			c := make(map[int]ref, len(before))
			for k, v := range before {
				c[k] = v
			}
			for g, m := 0, r.u(); g < m; g++ {
				delete(c, r.u())
			}
			for g, m := 0, r.u(); g < m; g++ {
				k, n, z := r.u(), r.u(), 32*r.u()
				c[k] = ref{uint64(n), hash(pool[z : z+32])}
			}
			b.s[id] = append(b.s[id], sample{t, c})
			before = c
		}
	}
	r.done()
	return b
}

type cell struct{ id, a, n int }
type snap struct {
	db     *db
	t      int
	h      head
	memo   map[cell]ref
	pages  map[int]*page
	hashes int
}

func (s *snap) page(id int) *page {
	if p := s.pages[id]; p != nil {
		return p
	}
	xs := s.db.p[id]
	i := sort.Search(len(xs), func(i int) bool { return xs[i].t > s.t }) - 1
	v := &xs[i].p
	s.pages[id] = v
	return v
}
func split(n int) int {
	if n == 2 {
		return 1
	}
	if n == 3 || n == 4 {
		return 2
	}
	panic("bad microtree arity")
}
func join(x, y ref) ref {
	var m [88]byte
	copy(m[:], "ASbranch")
	binary.BigEndian.PutUint64(m[8:16], x.n)
	copy(m[16:48], x.h[:])
	binary.BigEndian.PutUint64(m[48:56], y.n)
	copy(m[56:88], y.h[:])
	return ref{x.n + y.n, sha256.Sum256(m[:])}
}
func (s *snap) summary(id, a, n int) ref {
	p := s.page(id)
	if id == s.h.id && a == 0 && n == len(p.slots) {
		return s.h.r
	}
	c := cell{id, a, n}
	if v, ok := s.memo[c]; ok {
		return v
	}
	xs := s.db.s[id]
	if len(xs) > 0 {
		i := sort.Search(len(xs), func(i int) bool { return xs[i].t > s.t }) - 1
		if i >= 0 {
			if v, ok := xs[i].cells[5*a+n]; ok {
				s.memo[c] = v
				return v
			}
		}
	}
	var v ref
	switch n {
	case 0:
		v = ref{0, sha256.Sum256(nil)}
	case 1:
		k := p.slots[a]
		if p.level > 0 {
			v = s.summary(k, 0, len(s.page(k).slots))
		} else {
			v = ref{1, s.db.leaves[k]}
		}
	default:
		m := split(n)
		v = join(s.summary(id, a, m), s.summary(id, a+m, n-m))
		s.hashes++
	}
	s.memo[c] = v
	return v
}
func (s *snap) search(ids []int, k key, upper bool) int {
	return sort.Search(len(ids), func(i int) bool { v := cmp(s.db.terms[ids[i]], k); return v > 0 || v == 0 && !upper })
}

type step struct {
	p *page
	j int
}
type neighbors struct{ left, right int }

func (s *snap) bounds(k key) neighbors {
	p := s.page(s.h.id)
	path := make([]step, 0, 10)
	for p.level > 0 {
		j := s.search(p.sep, k, true)
		path = append(path, step{p, j})
		p = s.page(p.slots[j])
	}
	j := s.search(p.slots, k, false)
	adj := func(d int) int {
		for i := len(path) - 1; i >= 0; i-- {
			a := path[i]
			z := a.j + d
			if z < 0 || z >= len(a.p.slots) {
				continue
			}
			q := s.page(a.p.slots[z])
			for q.level > 0 {
				w := 0
				if d < 0 {
					w = len(q.slots) - 1
				}
				q = s.page(q.slots[w])
			}
			if d < 0 {
				return q.slots[len(q.slots)-1]
			}
			return q.slots[0]
		}
		return -1
	}
	a, b := -1, -1
	if j > 0 {
		a = p.slots[j-1]
	} else {
		a = adj(-1)
	}
	if j < len(p.slots) {
		b = p.slots[j]
	} else {
		b = adj(1)
	}
	return neighbors{a, b}
}
func (s *snap) members(id int, lo, hi key, add func(int)) {
	p := s.page(id)
	if p.level > 0 {
		a, b := s.search(p.sep, lo, true), s.search(p.sep, hi, false)
		for _, child := range p.slots[a : b+1] {
			s.members(child, lo, hi, add)
		}
	} else {
		a, b := s.search(p.slots, lo, false), s.search(p.slots, hi, false)
		for _, term := range p.slots[a:b] {
			add(term)
		}
	}
}

type request struct {
	k      hash
	lo, hi uint64
	last   bool
}
type interval struct{ lo, hi uint64 }

func (s *snap) route(rows []request) ([]int, []uint64) {
	need := map[int]bool{}
	bodies := map[uint64]bool{}
	prev := map[key]neighbors{}
	windows := map[hash][]interval{}
	guard := func(x int) {
		if x >= 0 {
			need[x] = true
		}
	}
	get := func(k key) neighbors {
		if n, ok := prev[k]; ok {
			return n
		}
		n := s.bounds(k)
		prev[k] = n
		return n
	}
	for _, q := range rows {
		if q.lo == q.hi {
			continue
		}
		n := get(key{q.k, q.hi})
		guard(n.right)
		if q.last {
			guard(n.left)
			if n.left >= 0 {
				x := s.db.terms[n.left]
				if x.k == q.k && x.p >= q.lo {
					bodies[x.p] = true
				}
			}
		} else {
			guard(get(key{q.k, q.lo}).left)
			windows[q.k] = append(windows[q.k], interval{q.lo, q.hi})
		}
	}
	for k, xs := range windows {
		sort.Slice(xs, func(i, j int) bool { return xs[i].lo < xs[j].lo })
		emit := func(v interval) {
			s.members(s.h.id, key{k, v.lo}, key{k, v.hi}, func(id int) { need[id] = true; bodies[s.db.terms[id].p] = true })
		}
		u := xs[0]
		for _, v := range xs[1:] {
			if v.lo <= u.hi {
				if v.hi > u.hi {
					u.hi = v.hi
				}
			} else {
				emit(u)
				u = v
			}
		}
		emit(u)
	}
	ids := make([]int, 0, len(need))
	for i := range need {
		ids = append(ids, i)
	}
	sort.Slice(ids, func(i, j int) bool { return cmp(s.db.terms[ids[i]], s.db.terms[ids[j]]) < 0 })
	pos := make([]uint64, 0, len(bodies))
	for p := range bodies {
		pos = append(pos, p)
	}
	sort.Slice(pos, func(i, j int) bool { return pos[i] < pos[j] })
	return ids, pos
}
func u32(b []byte, n int) []byte { return binary.BigEndian.AppendUint32(b, uint32(n)) }
func (s *snap) cut(out *[]byte, id, a, n int, ids []int) int {
	p := s.page(id)
	if len(ids) == 0 {
		v := s.summary(id, a, n)
		*out = append(*out, 0)
		*out = binary.BigEndian.AppendUint64(*out, v.n)
		*out = append(*out, v.h[:]...)
		return 1
	}
	if n == 1 {
		i := p.slots[a]
		if p.level > 0 {
			return s.cut(out, i, 0, len(s.page(i).slots), ids)
		}
		if len(ids) != 1 || ids[0] != i {
			panic("different selected sorted occurrence")
		}
		k := s.db.terms[i]
		*out = append(*out, 1)
		*out = append(*out, k.k[:]...)
		*out = binary.BigEndian.AppendUint64(*out, k.p)
		h := s.db.rawHash[k.p]
		*out = append(*out, h[:]...)
		return 1
	}
	m := split(n)
	var pivot int
	if p.level > 0 {
		pivot = p.sep[a+m-1]
	} else {
		pivot = p.slots[a+m]
	}
	j := s.search(ids, s.db.terms[pivot], false)
	*out = append(*out, 2)
	return 1 + s.cut(out, id, a, m, ids[:j]) + s.cut(out, id, a+m, n-m, ids[j:])
}

type job struct {
	epoch int
	q     []request
}
type measurements struct {
	CPU                            int64
	Route, Frontier, Bodies, Total int64
	RoutesPages, AllPages, Hashes  int
}

func jobs(blob []byte) []job {
	r := rd{b: blob}
	out := make([]job, r.u32())
	for i := range out {
		ep := r.u32()
		q := make([]request, r.u32())
		for k := range q {
			q[k] = request{r.hash(), r.u64(), r.u64(), r.take(1)[0] != 0}
		}
		out[i] = job{ep, q}
	}
	r.done()
	return out
}
func produce(b *db, jobs []job) ([]byte, measurements) {
	clock := time.Now()
	var v measurements
	buf := u32([]byte("BHGoPr01"), len(jobs))
	for _, j := range jobs {
		s := snap{b, j.epoch, b.heads[j.epoch], make(map[cell]ref), make(map[int]*page), 0}
		start := time.Now()
		ids, pos := s.route(j.q)
		v.Route += time.Since(start).Nanoseconds()
		v.RoutesPages += len(s.pages)
		start = time.Now()
		buf = u32(buf, j.epoch)
		loc := len(buf)
		buf = u32(buf, 0)
		if len(ids) > 0 {
			n := s.cut(&buf, s.h.id, 0, len(s.page(s.h.id).slots), ids)
			binary.BigEndian.PutUint32(buf[loc:], uint32(n))
		}
		v.Frontier += time.Since(start).Nanoseconds()
		v.Hashes += s.hashes
		v.AllPages += len(s.pages)
		start = time.Now()
		buf = u32(buf, len(pos))
		for _, p := range pos {
			row := b.raw[p]
			buf = u32(buf, len(row))
			buf = append(buf, row...)
		}
		v.Bodies += time.Since(start).Nanoseconds()
	}
	v.Total = time.Since(clock).Nanoseconds()
	return buf, v
}
func serve(database *db) {
	input, output := bufio.NewReader(os.Stdin), bufio.NewWriter(os.Stdout)
	output.WriteString("BHready1")
	if err := output.Flush(); err != nil {
		panic(err)
	}
	for {
		var header [4]byte
		_, err := io.ReadFull(input, header[:])
		if err == io.EOF {
			return
		}
		if err != nil {
			panic(err)
		}
		n := binary.BigEndian.Uint32(header[:])
		if n > 64<<20 {
			panic("excess request")
		}
		wire := make([]byte, int(n))
		if _, err = io.ReadFull(input, wire); err != nil {
			panic(err)
		}
		data, _ := produce(database, jobs(wire))
		binary.BigEndian.PutUint32(header[:], uint32(len(data)))
		if _, err = output.Write(header[:]); err != nil {
			panic(err)
		}
		if _, err = output.Write(data); err != nil {
			panic(err)
		}
		if err = output.Flush(); err != nil {
			panic(err)
		}
	}
}
func cpuNanos() int64 {
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		panic(err)
	}
	return usage.Utime.Nano() + usage.Stime.Nano()
}
func main() {
	runtime.GOMAXPROCS(1)
	if len(os.Args) == 4 && os.Args[3] == "serve" {
		serve(open(readfile(os.Args[1]), readfile(os.Args[2])))
		return
	}
	if len(os.Args) < 6 {
		panic("need archive-prefix, raw, repeats, suffix, and job names")
	}
	repeats, e := strconv.Atoi(os.Args[3])
	if e != nil || repeats < 1 {
		panic("bad repetitions")
	}
	dir := os.Args[4] + "/"
	start := time.Now()
	b := open(readfile(os.Args[1]), readfile(os.Args[2]))
	restore := time.Since(start).Nanoseconds()
	type item struct {
		N     int
		SHA   string
		Times []measurements
	}
	out := map[string]item{}
	for _, name := range os.Args[5:] {
		j := jobs(readfile(dir + name + ".job"))
		gold := readfile(dir + name + ".gold")
		h := sha256.Sum256(gold)
		passes := make([]measurements, 0, repeats)
		for i := 0; i < repeats; i++ {
			cpu := cpuNanos()
			p, m := produce(b, j)
			m.CPU = cpuNanos() - cpu
			if !bytes.Equal(p, gold) {
				panic(fmt.Sprintf("native window proof mismatch: %s %d / %d", name, len(p), len(gold)))
			}
			passes = append(passes, m)
		}
		out[name] = item{len(gold), hex.EncodeToString(h[:]), passes}
	}
	json.NewEncoder(os.Stdout).Encode(struct {
		Restore int64
		Tasks   map[string]item
	}{restore, out})
}
