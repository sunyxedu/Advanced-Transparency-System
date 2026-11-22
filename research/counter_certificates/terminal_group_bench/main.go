// Execute independent native SHA-256 terminal plans over their actual 56-byte source input descriptors.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"time"
)

type ref [56]byte
type item [100]byte
type head [48]byte
type step struct{ a, b uint32 }
type event struct {
	frame, key uint32
	value      ref
}
type plan struct{ joins, outputs []step }

type cursor struct{ data []byte }

func (c *cursor) take(n int) []byte {
	if n < 0 || n > len(c.data) {
		panic("truncated native terminal fixture")
	}
	b := c.data[:n]
	c.data = c.data[n:]
	return b
}
func (c *cursor) u32() uint32 { return binary.BigEndian.Uint32(c.take(4)) }
func load(path, tag string) *cursor {
	d, e := os.ReadFile(path)
	if e != nil {
		panic(e)
	}
	c := &cursor{d}
	if string(c.take(8)) != tag {
		panic("wrong native fixture")
	}
	return c
}
func readGroups(dir string) ([]event, uint32) {
	c := load(filepath.Join(dir, "groups.bin"), "GBdata01")
	n, k := c.u32(), c.u32()
	if uint64(n)*64 != uint64(len(c.data)) {
		panic("invalid source fixture count")
	}
	groups := make([]event, n)
	var last uint32
	for i := range groups {
		row := &groups[i]
		row.frame = c.u32()
		row.key = c.u32()
		copy(row.value[:], c.take(56))
		a, b, z := binary.BigEndian.Uint64(row.value[:8]), binary.BigEndian.Uint64(row.value[8:16]), binary.BigEndian.Uint64(row.value[16:24])
		if row.frame < last || row.frame == 0 || row.key >= k || b < a || z == 0 || z-1 > b-a || (z == 1) != (a == b) {
			panic("invalid normalized source Ref")
		}
		last = row.frame
	}
	return groups, k
}
func readPlan(dir, layout, role string, n int, keys uint32) plan {
	c := load(filepath.Join(dir, layout+"-"+role+".bin"), "GBplan01")
	if c.u32() != uint32(n) {
		panic("different original group count")
	}
	j, h := c.u32(), c.u32()
	if (uint64(j)+uint64(h))*8 != uint64(len(c.data)) {
		panic("invalid original plan extents")
	}
	p := plan{make([]step, j), make([]step, h)}
	for i := range p.joins {
		a, b := c.u32(), c.u32()
		if int(a) >= n+i || int(b) >= n+i {
			panic("noncausal or cyclic native join")
		}
		p.joins[i] = step{a, b}
	}
	for i := range p.outputs {
		k, x := c.u32(), c.u32()
		if k >= keys || int(x) >= n+len(p.joins) {
			panic("bad native publication")
		}
		p.outputs[i] = step{k, x}
	}
	return p
}

func joinRef(dst, left, right []byte) {
	if binary.BigEndian.Uint64(left[8:16]) >= binary.BigEndian.Uint64(right[:8]) {
		panic("overlapping original postings")
	}
	var pre [120]byte
	copy(pre[:8], "NPJOIN01")
	copy(pre[8:64], left)
	copy(pre[64:], right)
	h := sha256.Sum256(pre[:])
	copy(dst[:8], left[:8])
	copy(dst[8:16], right[8:16])
	binary.BigEndian.PutUint64(dst[16:24], binary.BigEndian.Uint64(left[16:24])+binary.BigEndian.Uint64(right[16:24]))
	copy(dst[24:], h[:])
}
func oneItem(dst *item, r *ref) {
	var pre [64]byte
	copy(pre[:8], "NPEND001")
	copy(pre[8:], r[:])
	h := sha256.Sum256(pre[:])
	binary.BigEndian.PutUint64(dst[:8], 1)
	binary.BigEndian.PutUint32(dst[8:12], 0)
	copy(dst[12:68], r[:])
	copy(dst[68:], h[:])
}
func joinItem(dst, left, right *item) {
	var pre [208]byte
	copy(pre[:8], "NPEND002")
	copy(pre[8:108], left[:])
	copy(pre[108:], right[:])
	h := sha256.Sum256(pre[:])
	copy(dst[68:], h[:])
	binary.BigEndian.PutUint64(dst[:8], binary.BigEndian.Uint64(left[:8])+binary.BigEndian.Uint64(right[:8]))
	lh, rh := binary.BigEndian.Uint32(left[8:12]), binary.BigEndian.Uint32(right[8:12])
	if rh > lh {
		lh = rh
	}
	binary.BigEndian.PutUint32(dst[8:12], lh+1)
	joinRef(dst[12:68], left[12:68], right[12:68])
}
func publish(dst *head, it *item) {
	var pre [108]byte
	copy(pre[:8], "NPBHEAD1")
	copy(pre[8:], it[:])
	h := sha256.Sum256(pre[:])
	binary.BigEndian.PutUint64(dst[:8], binary.BigEndian.Uint64(it[20:28])+1)
	copy(dst[8:16], it[28:36])
	copy(dst[16:], h[:])
}

type job struct {
	name, role, layout, mode string
	groups                   []event
	program                  plan
	refs                     []ref
	items                    []item
	outRefs                  []ref
	outItems                 []item
	outHeads                 []head
	samples                  []float64
}

func makeJob(file, layout, role, mode string, groups []event, keys uint32) *job {
	p := readPlan(file, layout, role, len(groups), keys)
	j := &job{name: layout + "-" + mode, role: role, layout: layout, mode: mode, groups: groups, program: p}
	size := len(groups) + len(p.joins)
	if mode == "ref" {
		j.refs = make([]ref, size)
		j.outRefs = make([]ref, len(p.outputs))
		for i := range groups {
			j.refs[i] = groups[i].value
		}
	} else {
		j.items = make([]item, size)
		if mode == "item" {
			j.outItems = make([]item, len(p.outputs))
		} else {
			j.outHeads = make([]head, len(p.outputs))
		}
	}
	return j
}
func (j *job) run() {
	n := len(j.groups)
	if j.mode == "ref" {
		for i, p := range j.program.joins {
			joinRef(j.refs[n+i][:], j.refs[p.a][:], j.refs[p.b][:])
		}
		for i, p := range j.program.outputs {
			j.outRefs[i] = j.refs[p.b]
		}
		return
	}
	for i := range j.groups {
		oneItem(&j.items[i], &j.groups[i].value)
	}
	for i, p := range j.program.joins {
		joinItem(&j.items[n+i], &j.items[p.a], &j.items[p.b])
	}
	for i, p := range j.program.outputs {
		if j.mode == "item" {
			j.outItems[i] = j.items[p.b]
		} else {
			publish(&j.outHeads[i], &j.items[p.b])
		}
	}
}
func (j *job) roots() map[string]string {
	r, i, h := sha256.New(), sha256.New(), sha256.New()
	var k [4]byte
	for n, p := range j.program.outputs {
		binary.BigEndian.PutUint32(k[:], p.a)
		r.Write(k[:])
		if j.mode == "ref" {
			r.Write(j.outRefs[n][:])
			continue
		}
		it := &j.items[p.b]
		r.Write(it[12:68])
		i.Write(k[:])
		i.Write(it[:])
		if j.mode == "item" && *it != j.outItems[n] {
			panic("typed publication not materialized")
		}
		if j.mode == "head" {
			h.Write(k[:])
			h.Write(j.outHeads[n][:])
		}
	}
	out := map[string]string{"ref": hex.EncodeToString(r.Sum(nil))}
	if j.mode != "ref" {
		out["typed"] = hex.EncodeToString(i.Sum(nil))
	}
	if j.mode == "head" {
		out["native-head"] = hex.EncodeToString(h.Sum(nil))
	}
	return out
}
func (j *job) evidence(repeats int) map[string]any {
	joins := len(j.program.joins)
	F, P := len(j.groups), len(j.program.outputs)
	leaves, typed, wrapped := 0, 0, 0
	if j.mode != "ref" {
		leaves, typed = F, joins
	}
	if j.mode == "head" {
		wrapped = P
	}
	v := append([]float64(nil), j.samples...)
	sort.Float64s(v)
	var a, b runtime.MemStats
	runtime.ReadMemStats(&a)
	j.run()
	runtime.ReadMemStats(&b)
	return map[string]any{"layout": j.layout, "role": j.role, "mode": j.mode, "native_hashes": joins + leaves + typed + wrapped, "sha_blocks": 3*joins + 2*leaves + 4*typed + 2*wrapped, "preimage_bytes": 120*joins + 64*leaves + 208*typed + 108*wrapped, "group_leaves": leaves, "posting_joins": joins, "typed_joins": typed, "native_head_hashes": wrapped, "head_outputs": P, "result": j.roots(), "ns_median": v[len(v)/2], "ns_q1": v[len(v)/4], "ns_q3": v[3*len(v)/4], "samples_ns": j.samples, "repetitions_per_sample": repeats, "work_buffer_bytes": 56*len(j.refs) + 100*len(j.items), "output_buffer_bytes": 56*len(j.outRefs) + 100*len(j.outItems) + 48*len(j.outHeads), "extra_allocator_bytes_in_one_measured_run": b.TotalAlloc - a.TotalAlloc}
}
func run(dir string, rounds, seed int) (map[string]any, error) {
	if rounds < 3 {
		return nil, fmt.Errorf("need at least three timing rounds")
	}
	groups, keys := readGroups(dir)
	jobs := []*job{}
	for _, role := range []string{"all", "final"} {
		for _, method := range []string{"mmb", "rfc", "slot"} {
			jobs = append(jobs, makeJob(dir, method, role, "ref", groups, keys))
			if method == "mmb" {
				jobs = append(jobs, makeJob(dir, method, role, "item", groups, keys), makeJob(dir, method, role, "head", groups, keys))
			}
		}
	}
	reps := 40000 / len(groups)
	if reps < 1 {
		reps = 1
	}
	rnd := rand.New(rand.NewSource(int64(seed)))
	runtime.GC()
	for _, j := range jobs {
		j.run()
		j.run()
	}
	for r := 0; r < rounds; r++ {
		for _, id := range rnd.Perm(len(jobs)) {
			j := jobs[id]
			t := time.Now()
			for z := 0; z < reps; z++ {
				j.run()
			}
			j.samples = append(j.samples, float64(time.Since(t).Nanoseconds())/float64(reps))
		}
	}
	result := map[string]any{}
	for _, j := range jobs {
		result[j.role+"/"+j.name] = j.evidence(reps)
	}
	return map[string]any{"cases": result, "streamed": rolling(jobs, groups, keys, rounds, seed+1),
		"seed": seed, "go": runtime.Version(), "arch": runtime.GOARCH, "rounds": rounds,
		"source_groups": len(groups), "keys": keys}, nil
}
func main() {
	dir := flag.String("fixture", "", "native group fixture directory")
	rounds := flag.Int("rounds", 21, "timing rounds")
	seed := flag.Int("seed", 89427, "fixed method interleaving seed")
	flag.Parse()
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	result, e := run(*dir, *rounds, *seed)
	if e != nil {
		panic(e)
	}
	var b bytes.Buffer
	if e = json.NewEncoder(&b).Encode(result); e != nil {
		panic(e)
	}
	os.Stdout.Write(b.Bytes())
}
