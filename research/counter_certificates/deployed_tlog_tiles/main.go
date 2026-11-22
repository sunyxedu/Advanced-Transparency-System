// Verify genuine sum.golang.org notes and use the unmodified published Go tile authenticator.
package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"os"
	"path/filepath"

	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

const key = "sum.golang.org+033de0ae+Ac4zctda0e5eza+HJyk9SxEdh+s3Ux18htTTAD8OuAn8"

type input struct {
	Mode      string
	Signed    []byte
	Cells     [][2]int64
	Directory string
}
type output struct {
	Size    int64
	Root    string
	Objects []string
	Saved   int
	Hashes  []string
}
type tiles struct {
	plan      bool
	directory string
	objects   []string
	saved     int
}

var planned = errors.New("tile plan compiled")

func (tr *tiles) Height() int { return 8 }
func (tr *tiles) ReadTiles(which []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, len(which))
	for i, t := range which {
		tr.objects = append(tr.objects, t.Path())
		if !tr.plan {
			b, err := os.ReadFile(filepath.Join(tr.directory, t.Path()))
			if err != nil {
				return nil, err
			}
			data[i] = b
		}
	}
	if tr.plan {
		return nil, planned
	}
	return data, nil
}
func (tr *tiles) SaveTiles(which []tlog.Tile, data [][]byte) { tr.saved += len(which) }

func run() error {
	var in input
	if err := json.NewDecoder(os.Stdin).Decode(&in); err != nil {
		return err
	}
	verify, err := note.NewVerifier(key)
	if err != nil {
		return err
	}
	signed, err := note.Open(in.Signed, note.VerifierList(verify))
	if err != nil {
		return err
	}
	tree, err := tlog.ParseTree([]byte(signed.Text))
	if err != nil {
		return err
	}
	out := output{Size: tree.N, Root: hex.EncodeToString(tree.Hash[:])}
	if in.Mode == "inspect" {
		return json.NewEncoder(os.Stdout).Encode(out)
	}
	if in.Mode != "plan" && in.Mode != "verify" {
		return fmt.Errorf("unknown native tile action")
	}
	indexes := make([]int64, len(in.Cells))
	for i, node := range in.Cells {
		a, w := node[0], node[1]
		if a < 0 || w <= 0 || w&(w-1) != 0 || a%w != 0 || w > tree.N-a {
			return fmt.Errorf("invalid stored node %v", node)
		}
		indexes[i] = tlog.StoredHashIndex(bits.TrailingZeros64(uint64(w)), a/w)
	}
	if len(indexes) > 0 {
		tr := tiles{plan: in.Mode == "plan", directory: in.Directory}
		hashes, err := tlog.TileHashReader(tree, &tr).ReadHashes(indexes)
		if err != nil && !(tr.plan && errors.Is(err, planned)) {
			return err
		}
		if tr.plan && err == nil {
			return fmt.Errorf("missing tile plan")
		}
		for _, h := range hashes {
			out.Hashes = append(out.Hashes, hex.EncodeToString(h[:]))
		}
		out.Saved = tr.saved
		out.Objects = tr.objects
		if !tr.plan && tr.saved != len(tr.objects) {
			return fmt.Errorf("unverified stock tile escaped into cache")
		}
	}
	return json.NewEncoder(os.Stdout).Encode(out)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
