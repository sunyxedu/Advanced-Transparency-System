// Stream the chronological groups of a single key through its native placement. The caller supplies the same per-key lists to every layout.
package main

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"math/bits"
	"math/rand"
	"runtime"
	"sort"
	"time"
)

type peakValue[V any] struct {
	h int
	v V
}
type streamAction interface {
	run()
	evidence() map[string]string
	cost() int
	space() map[string]int
}
type beltPeak[V any] struct {
	height, previous, region int
	value, segment           V
}
type beltRegion[V any] struct {
	previous, last int
	value          V
}
type belt[V any] struct {
	ps                 []beltPeak[V]
	rs                 []beltRegion[V]
	pf, rf, pairs      []int
	pn, rn, head, last int
}

func (b *belt[V]) reset() {
	b.pf = b.pf[:0]
	b.rf = b.rf[:0]
	b.pairs = b.pairs[:0]
	b.pn, b.rn, b.head, b.last = 0, 0, -1, -1
}
func slot(free *[]int, used *int) int {
	a := *free
	if len(a) > 0 {
		i := a[len(a)-1]
		*free = a[:len(a)-1]
		return i
	}
	v := *used
	*used = v + 1
	return v
}
func (b *belt[V]) separate(left, h int) bool {
	p := &b.ps[left]
	return p.height-h == 2 || p.previous >= 0 && b.ps[p.previous].height == p.height
}
func (b *belt[V]) push(v V, join func(V, V) V) {
	leaf := slot(&b.pf, &b.pn)
	reg := -1
	if b.head >= 0 && !b.separate(b.head, 0) {
		reg = b.ps[b.head].region
	} else {
		reg = slot(&b.rf, &b.rn)
		b.rs[reg] = beltRegion[V]{b.last, leaf, v}
	}
	b.ps[leaf] = beltPeak[V]{0, b.head, reg, v, v}
	b.last = reg
	if b.head >= 0 && b.ps[b.head].height == 0 {
		b.pairs = append(b.pairs, leaf)
	}
	b.head = leaf
	merged := -1
	if len(b.pairs) > 0 {
		merged = b.pairs[len(b.pairs)-1]
		b.pairs = b.pairs[:len(b.pairs)-1]
		p := &b.ps[merged]
		old := p.region
		leftID := p.previous
		left := b.ps[leftID]
		b.pf = append(b.pf, leftID)
		p.value = join(left.value, p.value)
		p.height++
		p.previous = left.previous
		if p.previous >= 0 {
			prev := &b.ps[p.previous]
			if prev.region != old && !b.separate(p.previous, p.height) {
				p.region = prev.region
				if b.last == old {
					b.last = prev.region
				} else {
					b.rs[b.last].previous = prev.region
				}
				b.rf = append(b.rf, old)
			}
			if prev.height == p.height {
				b.pairs = append(b.pairs, merged)
			}
		}
		b.refreshPeak(merged, join)
	}
	if merged != leaf {
		b.refreshPeak(leaf, join)
	}
	if merged >= 0 && b.ps[merged].region != b.last {
		b.refreshRegion(b.ps[merged].region, join)
	}
	b.refreshRegion(b.last, join)
}
func (b *belt[V]) refreshPeak(i int, join func(V, V) V) {
	p := &b.ps[i]
	p.segment = p.value
	if p.previous >= 0 && b.ps[p.previous].region == p.region {
		p.segment = join(b.ps[p.previous].segment, p.value)
	}
	b.rs[p.region].last = i
}
func (b *belt[V]) refreshRegion(i int, join func(V, V) V) {
	r := &b.rs[i]
	r.value = b.ps[r.last].segment
	if r.previous >= 0 {
		r.value = join(b.rs[r.previous].value, r.value)
	}
}

type stream[V any] struct {
	method, role string
	groups       []event
	keys         [][]int
	input        func(*ref) V
	combine      func(V, V) V
	output       func(int, V)
	hashes       func() map[string]string
	arena        belt[V]
	stack        []peakValue[V]
	finals       []peakValue[V]
	spaceBytes   map[string]int
	joins        int
	count        bool
}

func (s *stream[V]) join(a, b V) V {
	if s.count {
		s.joins++
	}
	return s.combine(a, b)
}
func (s *stream[V]) block(height int, v V) {
	for len(s.stack) > 0 && s.stack[len(s.stack)-1].h == height {
		last := len(s.stack) - 1
		v = s.join(s.stack[last].v, v)
		s.stack = s.stack[:last]
		height++
	}
	s.stack = append(s.stack, peakValue[V]{height, v})
}
func (s *stream[V]) bag() V {
	last := len(s.stack) - 1
	v := s.stack[last].v
	for i := last - 1; i >= 0; i-- {
		v = s.join(s.stack[i].v, v)
	}
	return v
}
func (s *stream[V]) slotValue(height int, v V) {
	// A nonempty suffix of lower mountains means the next intrinsic-width slot needs alignment.
	if len(s.stack) > 0 && s.stack[len(s.stack)-1].h < height {
		last := len(s.stack) - 1
		t := s.stack[last].v
		s.stack = s.stack[:last]
		for len(s.stack) > 0 && s.stack[len(s.stack)-1].h < height {
			last = len(s.stack) - 1
			t = s.join(s.stack[last].v, t)
			s.stack = s.stack[:last]
		}
		s.block(height, t)
	}
	s.block(height, v)
}
func (s *stream[V]) perfect(ids []int) V {
	if len(ids) == 1 {
		return s.input(&s.groups[ids[0]].value)
	}
	n := len(ids) / 2
	return s.join(s.perfect(ids[:n]), s.perfect(ids[n:]))
}
func (s *stream[V]) finalBelt(ids []int) V {
	// On one final cover, construct only the actual final mountains, range nodes and belt nodes.
	n := len(ids)
	t := bits.Len(uint(n+1)) - 1
	s.finals = s.finals[:0]
	start := 0
	for j := t - 1; j >= 0; j-- {
		h := j + ((n + 1) >> j & 1)
		width := 1 << h
		v := s.perfect(ids[start : start+width])
		s.finals = append(s.finals, peakValue[V]{h, v})
		start += width
	}
	var agg V
	have := false
	part := s.finals[0].v
	for i := 1; i < len(s.finals); i++ {
		h := s.finals[i].h
		split := s.finals[i-1].h-h == 2 || i >= 2 && s.finals[i-2].h == s.finals[i-1].h
		if split {
			if have {
				agg = s.join(agg, part)
			} else {
				agg = part
				have = true
			}
			part = s.finals[i].v
		} else {
			part = s.join(part, s.finals[i].v)
		}
	}
	if have {
		return s.join(agg, part)
	}
	return part
}
func (s *stream[V]) run() {
	all := s.role == "all"
	mmb := s.method == "mmb"
	alphabet := s.method == "slot"
	s.joins = 0
	for k, ids := range s.keys {
		if len(ids) == 1 {
			p := ids[0]
			index := k
			if all {
				index = p
			}
			s.output(index, s.input(&s.groups[p].value))
			continue
		}
		if mmb && !all {
			s.output(k, s.finalBelt(ids))
			continue
		}
		s.stack = s.stack[:0]
		if mmb {
			s.arena.reset()
		}
		for _, id := range ids {
			r := &s.groups[id].value
			v := s.input(r)
			if mmb {
				s.arena.push(v, s.join)
				if all {
					s.output(id, s.arena.rs[s.arena.last].value)
				}
			} else {
				if alphabet {
					s.slotValue(bits.Len64(binary.BigEndian.Uint64(r[16:24])-1), v)
				} else {
					s.block(0, v)
				}
				if all {
					s.output(id, s.bag())
				}
			}
		}
		if !all {
			s.output(k, s.bag())
		}
	}
}
func (s *stream[V]) evidence() map[string]string { return s.hashes() }
func (s *stream[V]) cost() int                   { s.count = true; s.run(); s.count = false; return s.joins }
func (s *stream[V]) space() map[string]int       { return s.spaceBytes }
func initialize[V any](method, role string, groups []event, keys [][]int, size int) *stream[V] {
	h := 1
	peakCap := 1
	for _, ids := range keys {
		h = max(h, bits.Len(uint(len(ids)+1)))
		if method == "slot" {
			var records uint64
			for _, id := range ids {
				count := binary.BigEndian.Uint64(groups[id].value[16:24])
				next, carry := bits.Add64(records, count, 0)
				if carry != 0 {
					panic("per-key occurrence count overflow")
				}
				records = next
			}
			// The virtual end is below four times the original occurrence count.
			peakCap = max(peakCap, bits.Len64(records)+2)
		}
	}
	if method == "rfc" {
		peakCap = h
	}
	s := &stream[V]{method: method, role: role, groups: groups, keys: keys, spaceBytes: map[string]int{}}
	if method == "mmb" && role == "all" {
		q := 2*h + 2
		s.arena.ps = make([]beltPeak[V], q)
		s.arena.rs = make([]beltRegion[V], q)
		s.arena.pf = make([]int, 0, q)
		s.arena.rf = make([]int, 0, q)
		s.arena.pairs = make([]int, 0, h+1)
		s.spaceBytes["preallocated_typed_value_slots_per_active_key"] = 3 * q
		s.spaceBytes["per_slot_payload_bytes"] = size
	} else if method == "mmb" {
		s.finals = make([]peakValue[V], 0, h)
		s.spaceBytes["preallocated_typed_value_slots_per_active_key"] = h
		s.spaceBytes["per_slot_payload_bytes"] = size
	} else {
		s.stack = make([]peakValue[V], 0, peakCap)
		s.spaceBytes["preallocated_typed_value_slots_per_active_key"] = peakCap
		s.spaceBytes["per_slot_payload_bytes"] = size
	}
	return s
}
func stableTrace(keys []uint32, value func(int) []byte) string {
	d := sha256.New()
	var data [4]byte
	for i, k := range keys {
		binary.BigEndian.PutUint32(data[:], k)
		d.Write(data[:])
		d.Write(value(i))
	}
	return hex.EncodeToString(d.Sum(nil))
}
func streamJob(method, role, mode string, groups []event, keys [][]int) streamAction {
	p := len(keys)
	if role == "all" {
		p = len(groups)
	}
	order := make([]uint32, p)
	for i := range order {
		if role == "all" {
			order[i] = groups[i].key
		} else {
			order[i] = uint32(i)
		}
	}
	if mode == "ref" {
		s := initialize[ref](method, role, groups, keys, 56)
		out := make([]ref, p)
		s.input = func(a *ref) ref { return *a }
		s.combine = func(a, b ref) (v ref) { joinRef(v[:], a[:], b[:]); return }
		s.output = func(i int, v ref) { out[i] = v }
		s.hashes = func() map[string]string {
			return map[string]string{"ref": stableTrace(order, func(i int) []byte { return out[i][:] })}
		}
		return s
	}
	s := initialize[item](method, role, groups, keys, 100)
	s.input = func(a *ref) (v item) { oneItem(&v, a); return }
	s.combine = func(a, b item) (v item) { joinItem(&v, &a, &b); return }
	if mode == "head" {
		out := make([]head, p)
		s.output = func(i int, v item) { publish(&out[i], &v) }
		s.hashes = func() map[string]string {
			return map[string]string{"native-head": stableTrace(order, func(i int) []byte { return out[i][:] })}
		}
	} else {
		out := make([]item, p)
		s.output = func(i int, v item) { out[i] = v }
		s.hashes = func() map[string]string {
			return map[string]string{"typed": stableTrace(order, func(i int) []byte { return out[i][:] }), "ref": stableTrace(order, func(i int) []byte { return out[i][12:68] })}
		}
	}
	return s
}
func rolling(jobs []*job, groups []event, keys uint32, rounds, seed int) map[string]any {
	byKey := make([][]int, keys)
	for i, row := range groups {
		byKey[row.key] = append(byKey[row.key], i)
	}
	reps := 40000 / len(groups)
	if reps < 1 {
		reps = 1
	}
	actions := make([]streamAction, len(jobs))
	samples := make([][]float64, len(jobs))
	oracle := make([]int, len(jobs))
	for i, j := range jobs {
		actions[i] = streamJob(j.layout, j.role, j.mode, groups, byKey)
		oracle[i] = actions[i].cost()
		actions[i].run()
	}
	rng := rand.New(rand.NewSource(int64(seed)))
	runtime.GC()
	for r := 0; r < rounds; r++ {
		for _, i := range rng.Perm(len(jobs)) {
			t := time.Now()
			for z := 0; z < reps; z++ {
				actions[i].run()
			}
			samples[i] = append(samples[i], float64(time.Since(t).Nanoseconds())/float64(reps))
		}
	}
	result := map[string]any{}
	for i, j := range jobs {
		v := append([]float64(nil), samples[i]...)
		sort.Float64s(v)
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		actions[i].run()
		runtime.ReadMemStats(&b)
		result[j.role+"/"+j.name] = map[string]any{"posting_joins": oracle[i], "result": actions[i].evidence(),
			"space": actions[i].space(), "ns_median": v[len(v)/2], "ns_q1": v[len(v)/4],
			"ns_q3": v[3*len(v)/4], "samples_ns": samples[i], "extra_allocator_bytes_in_one_measured_run": b.TotalAlloc - a.TotalAlloc}
	}
	return result
}
