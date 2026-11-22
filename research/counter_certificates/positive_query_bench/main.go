package main

import (
	"bytes"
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

type queryJSON struct {
	Key       string   `json:"key"`
	Positions []uint64 `json:"positions"`
}
type recordJSON struct {
	Position uint64 `json:"position"`
	Body     []byte `json:"body"`
}
type catalogueJSON struct {
	Root         string `json:"root"`
	Count, Index uint64
	Siblings     []string `json:"siblings"`
}
type layoutJSON struct {
	Root      string         `json:"root"`
	Weighted  bool           `json:"weighted"`
	Directory []byte         `json:"directory"`
	Expected  int            `json:"expected_blocks"`
	Catalogue *catalogueJSON `json:"catalogue"`
}
type fixture struct {
	Case       string                `json:"case"`
	Population uint64                `json:"population"`
	Count      uint64                `json:"directory_count"`
	Selected   int                   `json:"selected"`
	Requested  []queryJSON           `json:"requested"`
	Records    []recordJSON          `json:"records"`
	Posting    []byte                `json:"posting"`
	Layouts    map[string]layoutJSON `json:"layouts"`
}

func hexHash(s string) hash {
	v, e := hex.DecodeString(s)
	check(e == nil && len(v) == 32)
	var h hash
	copy(h[:], v)
	return h
}
func mustRead(path string) []byte {
	v, e := os.ReadFile(path)
	if e != nil {
		panic(e)
	}
	return v
}
func prepare(f *fixture) (request, [][]byte, int) {
	var q request
	var bodies [][]byte
	maxBytes := 0
	indices := map[uint64]int{}
	for i, r := range f.Records {
		check(i == 0 || f.Records[i-1].Position < r.Position)
		indices[r.Position] = i
		q.positions = append(q.positions, r.Position)
		bodies = append(bodies, r.Body)
		maxBytes = max(maxBytes, len(r.Body))
	}
	seen := make([]bool, len(bodies))
	n := 0
	for i, row := range f.Requested {
		key := hexHash(row.Key)
		check(len(row.Positions) > 0 && (i == 0 || bytes.Compare(q.routes[i-1].k[:], key[:]) < 0))
		point := route{k: key, points: row.Positions}
		for j, p := range row.Positions {
			index, ok := indices[p]
			check(ok && (j == 0 || row.Positions[j-1] < p))
			point.bodies = append(point.bodies, index)
			seen[index] = true
			n++
		}
		q.routes = append(q.routes, point)
	}
	for _, present := range seen {
		check(present)
	}
	check(n == f.Selected && len(q.routes) > 0 && uint64(n) <= f.Population && uint64(len(q.routes)) <= f.Count)
	return q, bodies, maxBytes
}

type instance struct {
	name                string
	q                   *request
	n                   uint64
	root, catRoot       hash
	weighted            bool
	catN                uint64
	plain               decoded
	wire, catWire       []byte
	maxBody, maxDecoded int
	expected            int
}

func budget(packet []byte) int {
	check(len(packet) >= 17)
	n := binary.BigEndian.Uint64(packet[9:17])
	check(n < 1<<28)
	return int(n) + 4096
}
func (s *instance) execute(mode string, w *scratch, m *counts) {
	d := s.plain
	withCat := mode == "catalogue-full" || mode == "catalogue-fresh"
	switch mode {
	case "raw-hashes":
		w.rawHashes(d.bodies, m)
		return
	case "transport":
		w.wire(s.wire, len(s.q.positions), false)
		return
	case "wire-full", "wire-fresh", "catalogue-full", "catalogue-fresh":
		p := s.wire
		if withCat {
			p = s.catWire
		}
		d = w.wire(p, len(s.q.positions), withCat)
	case "native-prehashed", "native-full":
	default:
		panic("unknown benchmark mode")
	}
	if mode != "native-prehashed" {
		w.rawHashes(d.bodies, m)
	}
	w.postingRoots(s.q, d.post, m)
	got := w.directory(s.q, s.n, d.dir, s.weighted, m)
	if withCat {
		check(catalogue(got, s.catN, d.index, d.path[:d.depth], m) == s.catRoot)
	} else {
		check(got == s.root)
	}
}
func (s *instance) workspace() *scratch {
	w := makeScratch(s.q, s.maxBody, s.maxDecoded)
	w.rawHashes(s.plain.bodies, nil)
	return w
}
func rejected(f func()) (result bool) {
	defer func() {
		if x := recover(); x != nil {
			if x != invalid {
				panic(x)
			}
			result = true
		}
	}()
	f()
	return false
}
func negative(s *instance) int {
	w := s.workspace()
	tests := 0
	wrong := *s
	wrong.root[0] ^= 1
	check(rejected(func() { wrong.execute("native-full", w, nil) }))
	tests++
	for _, x := range []int{0, 1, 2, 3, 4} {
		bad := *s
		switch x {
		case 0:
			bad.plain.dir = bad.plain.dir[:len(bad.plain.dir)-1]
		case 1:
			bad.plain.post = bad.plain.post[:len(bad.plain.post)-1]
		case 2:
			bad.plain.post = append(append([]byte(nil), bad.plain.post...), 0)
		case 3:
			bad.plain.dir = append(append([]byte(nil), bad.plain.dir...), 0)
		case 4:
			bad.plain.bodies = append([][]byte(nil), bad.plain.bodies...)
			v := append([]byte(nil), bad.plain.bodies[0]...)
			if len(v) > 0 {
				v[0] ^= 1
			} else {
				v = []byte{1}
			}
			bad.plain.bodies[0] = v
		}
		check(rejected(func() { bad.execute("native-full", w, nil) }))
		tests++
	}
	bad := *s
	bad.wire = append(append([]byte(nil), s.wire...), 0)
	check(rejected(func() { bad.execute("wire-full", w, nil) }))
	tests++
	if s.catN > 0 {
		bad := *s
		bad.catRoot[0] ^= 1
		check(rejected(func() { bad.execute("catalogue-full", w, nil) }))
		tests++
	}
	return tests
}

type job struct {
	s       *instance
	stage   string
	w       *scratch
	meter   counts
	samples []float64
	fresh   bool
}

func (j *job) run(m *counts) {
	w := j.w
	if j.fresh {
		w = makeScratch(j.s.q, 0, 0)
	}
	j.s.execute(j.stage, w, m)
}
func bench(f fixture, dir string, rounds, seed int) map[string]any {
	q, bodies, bmax := prepare(&f)
	jobs := []*job{}
	report := map[string]any{}
	rejects := 0
	for _, name := range []string{"balanced", "unit", "optimal-tariff"} {
		v, ok := f.Layouts[name]
		check(ok)
		s := &instance{name: name, q: &q, n: f.Count, root: hexHash(v.Root), weighted: v.Weighted, plain: decoded{dir: v.Directory, post: f.Posting, bodies: bodies}, maxBody: bmax, expected: v.Expected}
		s.wire = mustRead(filepath.Join(dir, name+".wire"))
		s.maxDecoded = budget(s.wire)
		stages := []string{"native-prehashed", "native-full", "transport", "wire-full", "wire-fresh"}
		if name == "balanced" {
			stages = append(stages, "raw-hashes")
		}
		if v.Catalogue != nil {
			c := v.Catalogue
			s.catRoot = hexHash(c.Root)
			s.catN = c.Count
			s.catWire = mustRead(filepath.Join(dir, name+"-catalogue.wire"))
			s.maxDecoded = max(s.maxDecoded, budget(s.catWire))
			stages = append(stages, "catalogue-full", "catalogue-fresh")
		}
		// Fixture decoding is separate. The native and SWbytes1 paths below independently verify their actual roots.
		scan := s.workspace()
		d := scan.wire(s.wire, len(bodies), false)
		check(bytes.Equal(d.dir, s.plain.dir) && bytes.Equal(d.post, s.plain.post))
		for i, v := range d.bodies {
			check(bytes.Equal(v, bodies[i]))
		}
		rejects += negative(s)
		for _, stage := range stages {
			j := &job{s: s, stage: stage, w: s.workspace(), fresh: stage == "wire-fresh" || stage == "catalogue-fresh"}
			j.run(&j.meter)
			if stage != "raw-hashes" && stage != "transport" {
				check(j.meter.nativeBlocks() == s.expected)
			}
			jobs = append(jobs, j)
		}
		report[name] = map[string]any{"native_directory_bytes": len(s.plain.dir), "native_posting_bytes": len(s.plain.post), "actual_response_bytes": len(s.wire), "response_mode": s.wire[8], "actual_catalogue_response_bytes": len(s.catWire), "held_root": v.Root, "weighted": v.Weighted}
	}
	check(rounds >= 3)
	reps := max(1, min(192, 1200/f.Selected))
	rng := rand.New(rand.NewSource(int64(seed)))
	runtime.GC()
	for _, j := range jobs {
		j.run(nil)
	}
	for pass := 0; pass < rounds; pass++ {
		for _, i := range rng.Perm(len(jobs)) {
			j := jobs[i]
			start := time.Now()
			for k := 0; k < reps; k++ {
				j.run(nil)
			}
			j.samples = append(j.samples, float64(time.Since(start).Nanoseconds())/float64(reps))
		}
	}
	timing := map[string]any{}
	for _, j := range jobs {
		v := append([]float64(nil), j.samples...)
		sort.Float64s(v)
		var a, b runtime.MemStats
		runtime.ReadMemStats(&a)
		j.run(nil)
		runtime.ReadMemStats(&b)
		c := j.meter
		timing[j.s.name+"/"+j.stage] = map[string]any{"native_hashes": c.nativeHashes(), "native_sha_blocks": c.nativeBlocks(), "raw_hashes": c.RawLeaves, "raw_sha_blocks": c.RawBlocks, "catalogue_hashes": c.CatalogueLeaves + c.CatalogueForks, "catalogue_sha_blocks": c.CatalogueLeaves + 2*c.CatalogueForks, "parts": c, "median_ns": v[len(v)/2], "q1_ns": v[len(v)/4], "q3_ns": v[3*len(v)/4], "samples_ns": j.samples, "allocator_bytes_one_run": b.TotalAlloc - a.TotalAlloc}
	}
	return map[string]any{"case": f.Case, "requested_keys": len(q.routes), "distinct_positions": len(q.positions), "selected": f.Selected, "rounds": rounds, "repetitions_per_sample": reps, "seed": seed, "go": runtime.Version(), "zstd": zVersion(), "rejected": rejects, "sizes": report, "timing": timing}
}
func main() {
	ff := flag.String("fixture", "", "request and held root config")
	dir := flag.String("packets", "", "original serialized proof packets")
	rounds := flag.Int("rounds", 15, "interleaved rounds")
	seed := flag.Int("seed", 2731, "mode order seed")
	flag.Parse()
	check(*ff != "" && *dir != "")
	var f fixture
	if e := json.Unmarshal(mustRead(*ff), &f); e != nil {
		panic(e)
	}
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	result := bench(f, *dir, *rounds, *seed)
	if e := json.NewEncoder(os.Stdout).Encode(result); e != nil {
		panic(fmt.Sprint(e))
	}
}
