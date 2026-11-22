package main

import "testing"

// Independent Python positive-group and 3-layout catalogue known answers.
func TestOriginalSingletonAndCatalogue(t *testing.T) {
	var key hash
	key[31] = 3
	q := request{routes: []route{{k: key, points: []uint64{17}, bodies: []int{0}}}, positions: []uint64{17}}
	s := makeScratch(&q, 0, 0)
	m := counts{}
	s.rawHashes([][]byte{[]byte("hello log")}, &m)
	s.postingRoots(&q, []byte{1}, &m)
	want := hexHash("94afdcd31fe71f99541e253ffab9aabece11259358111e507d26cf9059ff6ff4")
	got := s.directory(&q, 1, []byte{1, 0, 0, 0}, true, &m)
	if got != want || m.nativeBlocks() != 3 || m.RawBlocks != 1 {
		t.Fatal("incorrect native positive witness")
	}
	path := []hash{hexHash("e447bc0122127a647fbe2d24b94af12625fcfe6384c55f38c2b38424f80ddbd8"), hexHash("24471fb3cd97faa9dcb56c78f58532bf1597bd5ef69003519bdb98edfe20d5a4")}
	bound := catalogue(got, 3, 1, path, &m)
	if bound != hexHash("e6d1dec43d510e420e0dd894589ac4c7ac3129a3c7cb6156699ab9f3e9e7572e") || m.CatalogueForks != 2 {
		t.Fatal("wrong layout catalogue attachment")
	}
	if !rejected(func() { s.directory(&q, 1, []byte{1, 0, 0, 0, 9}, true, nil) }) {
		t.Fatal("accepted trailing native bytes")
	}
}
func TestNoncanonicalIntegerAndSharedObjects(t *testing.T) {
	for _, data := range [][]byte{{0x80, 0}, {0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 2}, {0x80}} {
		if !rejected(func() { r := cursor{data: data}; r.nat() }) {
			t.Fatal("accepted noncanonical native integer")
		}
	}
	if !rejected(func() { r := cursor{data: []byte{0x20}}; r.blob(nil) }) {
		t.Fatal("accepted forward shared object reference")
	}
	if !rejected(func() { r := cursor{data: []byte{0x58, 0}}; r.blob(nil) }) {
		t.Fatal("accepted noncanonical CBOR byte count")
	}
}
