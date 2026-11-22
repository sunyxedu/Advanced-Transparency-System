//go:build linux

// Measure native publication of every original head against a shared in-memory perfect-node archive.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"math/bits"
	"math/rand"
	"os"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"
)

type digest = [sha256.Size]byte

type band struct {
	start, end int
	mask       uint64
	parent     int
	children   []int
}

type plan struct {
	bands    []band
	atHeight []int
	rank     int
}

func (p *plan) band(start, end int, children []int) int {
	if len(children) == 1 {
		return children[0]
	}
	index := len(p.bands)
	p.bands = append(p.bands, band{start, end, (uint64(1) << end) - (uint64(1) << start), -1, children})
	for _, child := range children {
		p.bands[child].parent = index
	}
	if len(children) == 0 {
		for h := start; h < end; h++ {
			p.atHeight[h] = index
		}
	}
	return index
}

// Return the public clipped interval consumed. Child budgets are saturated before exponentiation.
func (p *plan) hierarchical(start, width, rank, budget int) int {
	if rank == 1 || budget < 8 {
		stop := start + min(width, max(1, budget/4))
		p.band(start, stop, nil)
		return stop
	}
	groups := budget / 8
	end := start + min(groups, width)
	children := []int{p.band(start, end, nil)}
	for len(children) <= groups && end < start+width {
		offset, remaining := end-start, start+width-end
		childBudget := 8 * remaining
		if offset < bits.Len(uint(childBudget-1)) {
			childBudget = 1 << offset
		}
		end = p.hierarchical(end, remaining, rank-1, childBudget)
		children = append(children, len(p.bands)-1)
	}
	p.band(start, end, children)
	return end
}

func makePlan(name string, width int) plan {
	p := plan{atHeight: make([]int, width), rank: 1}
	switch name {
	case "rfc":
		p.band(0, width, nil)
	case "right", "left":
		var children []int
		start, end := 0, 4
		for start < width {
			children = append(children, p.band(start, min(width, end), nil))
			if end >= width {
				break
			}
			start = end
			end += 1 << (start / 2)
		}
		p.band(0, width, children)
	case "b24", "b32":
		budget := 24
		if name == "b32" {
			budget = 32
		}
		for {
			p.bands = nil
			if p.hierarchical(0, width, p.rank, budget) == width {
				break
			}
			p.rank++
		}
	default:
		panic("unknown profile")
	}
	return p
}

func makePlans(name string, width int) []plan {
	plans := make([]plan, width+1)
	for h := 1; h <= width; h++ {
		plans[h] = makePlan(name, h)
	}
	return plans
}

type workspace struct {
	peaks, cached, prefixes, archive, heads []digest
	joins                                   int
}

func (w *workspace) join(left, right digest) digest {
	var input [65]byte
	input[0] = 1
	copy(input[1:33], left[:])
	copy(input[33:], right[:])
	w.joins++
	return sha256.Sum256(input[:])
}

func (w *workspace) combine(p *plan, node int, n uint64) digest {
	b := &p.bands[node]
	var result digest
	ready := false
	if len(b.children) == 0 {
		live := b.mask & n
		first := bits.TrailingZeros64(live)
		result = w.peaks[first]
		for live &= live - 1; live != 0; live &= live - 1 {
			result = w.join(w.peaks[bits.TrailingZeros64(live)], result)
		}
		return result
	}
	for _, child := range b.children {
		if p.bands[child].mask&n != 0 {
			if ready {
				result = w.join(w.cached[child], result)
			} else {
				result, ready = w.cached[child], true
			}
		}
	}
	return result
}

func (w *workspace) publish(plans []plan, left bool, leaves []digest) {
	w.joins = 0
	saved := 0
	for i, leaf := range leaves {
		n := uint64(i + 1)
		p := &plans[bits.Len64(n)]
		h := bits.TrailingZeros64(n)
		node := leaf
		w.archive[saved] = node
		saved++
		for k := 0; k < h; k++ {
			node = w.join(w.peaks[k], node)
			w.archive[saved] = node
			saved++
		}
		w.peaks[h] = node
		index := p.atHeight[h]
		current := w.combine(p, index, n)
		w.cached[index] = current
		if left {
			if n>>p.bands[index].end != 0 {
				current = w.join(w.prefixes[index+1], current)
			}
			for k := 0; k <= index; k++ {
				w.prefixes[k] = current
			}
		} else {
			for parent := p.bands[index].parent; parent >= 0; parent = p.bands[parent].parent {
				current = w.combine(p, parent, n)
				w.cached[parent] = current
			}
		}
		w.heads[i] = current
	}
	if saved != len(w.archive) {
		panic("incorrect number of perfect intervals")
	}
}

type duration struct {
	ThreadUS int64
	WallNS   int64
}

func threadUS() int64 {
	var u syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_THREAD, &u); err != nil {
		panic(err)
	}
	return u.Utime.Sec*1e6 + u.Utime.Usec + u.Stime.Sec*1e6 + u.Stime.Usec
}

func measure(f func()) duration {
	cpu := threadUS()
	wall := time.Now()
	f()
	elapsed := time.Since(wall).Nanoseconds()
	return duration{threadUS() - cpu, elapsed}
}

type result struct {
	Publication      []duration
	PlanBuilds       duration
	PlanRepetitions  int
	Hashes           int
	AllHeadsSHA256   string
	FinalRoot        string
	PeakSlots        int
	MaxCacheSlots    int
	MaxPrefixSlots   int
	PhasePlanNodes   int
	PhaseHeightSlots int
}

func main() {
	corpus := flag.String("corpus", "", "original Go sumdb JSON with Texts")
	rounds := flag.Int("rounds", 9, "individually measured rounds in shuffled order")
	flag.Parse()
	if *rounds < 1 {
		panic("positive number of measured rounds required")
	}
	runtime.GOMAXPROCS(1)
	runtime.LockOSThread()
	raw, err := os.ReadFile(*corpus)
	if err != nil {
		panic(err)
	}
	var data struct{ Texts [][]byte }
	if err := json.Unmarshal(raw, &data); err != nil {
		panic(err)
	}
	n := len(data.Texts)
	if n == 0 || bits.Len(uint(n)) > 62 {
		panic("unsupported corpus size")
	}
	h := bits.Len(uint(n))
	leaves := make([]digest, n)
	longest, payload := 0, 0
	for _, r := range data.Texts {
		longest = max(longest, len(r))
		payload += len(r)
	}
	scratch := make([]byte, longest+1)
	leafHashes := func() {
		for i, r := range data.Texts {
			copy(scratch[1:], r)
			leaves[i] = sha256.Sum256(scratch[:len(r)+1])
		}
	}
	names := []string{"rfc", "right", "left", "b24", "b32"}
	plans := make(map[string][]plan)
	reports := make(map[string]*result)
	maxNodes := 0
	for _, name := range names {
		table := makePlans(name, h)
		plans[name] = table
		r := &result{PeakSlots: h, PlanRepetitions: 64}
		for _, p := range table {
			r.MaxCacheSlots = max(r.MaxCacheSlots, len(p.bands))
			r.PhasePlanNodes += len(p.bands)
			r.PhaseHeightSlots += len(p.atHeight)
			if name == "left" && len(p.bands) > 0 {
				r.MaxPrefixSlots = max(r.MaxPrefixSlots, max(1, len(p.bands[len(p.bands)-1].children)))
			}
		}
		maxNodes = max(maxNodes, r.MaxCacheSlots)
		r.PlanBuilds = measure(func() {
			for j := 0; j < r.PlanRepetitions; j++ {
				last := makePlans(name, h)
				if len(last[h].bands) != len(table[h].bands) {
					panic("unstable public plan")
				}
			}
		})
		reports[name] = r
	}
	w := workspace{peaks: make([]digest, h), cached: make([]digest, maxNodes), prefixes: make([]digest, maxNodes+1),
		archive: make([]digest, 2*n-bits.OnesCount(uint(n))), heads: make([]digest, n)}
	runtime.GC()
	debug.SetGCPercent(-1)
	leafHashes()
	for _, name := range names {
		w.publish(plans[name], name == "left", leaves)
	}
	random := rand.New(rand.NewSource(65137))
	var leafTimes []duration
	for round := 0; round < *rounds; round++ {
		leafTimes = append(leafTimes, measure(leafHashes))
		for _, id := range random.Perm(len(names)) {
			name := names[id]
			r := reports[name]
			r.Publication = append(r.Publication, measure(func() { w.publish(plans[name], name == "left", leaves) }))
			stream := sha256.New()
			for _, root := range w.heads {
				stream.Write(root[:])
			}
			fingerprint := hex.EncodeToString(stream.Sum(nil))
			if round > 0 && (r.AllHeadsSHA256 != fingerprint || w.joins != r.Hashes) {
				panic("nondeterministic native heads")
			}
			r.Hashes = w.joins
			r.AllHeadsSHA256 = fingerprint
			r.FinalRoot = hex.EncodeToString(w.heads[n-1][:])
		}
	}
	whole := map[string]any{"originals": n, "raw_record_bytes": payload, "leaf_hashing": leafTimes, "profiles": reports,
		"perfect_archive_digests": len(w.archive), "all_head_digests": len(w.heads), "runtime": runtime.Version(),
		"shuffle_seed": 65137, "rounds": *rounds, "worker_threads": 1}
	if err := json.NewEncoder(os.Stdout).Encode(whole); err != nil {
		panic(err)
	}
}
