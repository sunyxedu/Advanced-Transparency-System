//go:build linux

package main

import "testing"

// The partial phase can stop exactly on either side of any height split.
func TestInclusiveSplitPrices(t *testing.T) {
	for width := 2; width <= 8; width++ {
		first := uint64(1) << (width - 1)
		for end := 2; end <= width; end++ {
			for cut := 1; cut < end; cut++ {
				for start := 0; start < cut; start++ {
					var actual uint64
					before := carriesThrough(first-1, start, cut, end)
					for n := first; n < 2*first; n++ {
						if n%(1<<start) == 0 && n%(1<<cut) != 0 && (n>>cut)%(1<<(end-cut)) != 0 {
							actual++
						}
						if got := carriesThrough(n, start, cut, end) - before; got != actual {
							t.Fatalf("width %d interval [%d,%d,%d) endpoint %d: %d != %d", width, start, cut, end, n, got, actual)
						}
					}
					if got := splitToll(width, start, cut, end); got != actual {
						t.Fatalf("complete width %d interval [%d,%d,%d): %d != %d", width, start, cut, end, got, actual)
					}
				}
			}
		}
	}
}
