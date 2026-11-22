// Exercise the official Celestia NMT library over an already ordered original occurrence stream.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"math/bits"
	"os"

	"github.com/celestiaorg/nmt"
	"github.com/celestiaorg/nmt/namespace"
)

type proof struct {
	Key        []byte
	Start, End int
	Nodes      [][]byte
	Absent     []byte
	Values     [][]byte
}
type request struct {
	Mode   string
	Rows   [][]byte
	Keys   [][]byte
	Root   []byte
	Proofs []proof
	Count  int
	Tokens [][]byte
}
type response struct {
	Root   []byte
	Proofs []proof
}

func checked(root []byte, p proof) bool {
	if len(root) != 96 || len(p.Key) != 32 || p.Start < 0 || p.End < p.Start {
		return false
	}
	for _, v := range p.Values {
		if len(v) != 72 || !bytes.Equal(v[:32], p.Key) {
			return false
		}
	}
	for _, v := range p.Nodes {
		if len(v) != 96 {
			return false
		}
	}
	var q nmt.Proof
	if len(p.Absent) != 0 {
		if len(p.Absent) != 96 || len(p.Values) != 0 {
			return false
		}
		q = nmt.NewAbsenceProof(p.Start, p.End, p.Nodes, p.Absent, false)
	} else {
		q = nmt.NewInclusionProof(p.Start, p.End, p.Nodes, false)
	}
	return q.VerifyNamespace(sha256.New(), namespace.ID(p.Key), p.Values, root)
}
func run() error {
	var req request
	if err := json.NewDecoder(os.Stdin).Decode(&req); err != nil {
		return err
	}
	if req.Mode == "verify-wide" {
		if req.Count < 0 || len(req.Root) != 112 {
			return fmt.Errorf("invalid original composite namespace")
		}
		h := nmt.NewNmtHasher(sha256.New(), 40, false)
		if req.Count == 0 {
			if len(req.Tokens) != 0 || !bytes.Equal(h.EmptyRoot(), req.Root) {
				return fmt.Errorf("wrong empty composite source")
			}
			return json.NewEncoder(os.Stdout).Encode(true)
		}
		cursor := 0
		var visit func(int) ([]byte, error)
		visit = func(n int) ([]byte, error) {
			if cursor >= len(req.Tokens) {
				return nil, fmt.Errorf("missing native range node")
			}
			op := req.Tokens[cursor]
			cursor++
			switch len(op) {
			case 112:
				if e := h.ValidateNodeFormat(op); e != nil {
					return nil, e
				}
				return op, nil
			case 72:
				if n != 1 {
					return nil, fmt.Errorf("nonleaf offered for a range")
				}
				return h.HashLeaf(op)
			case 0:
				if n < 2 {
					return nil, fmt.Errorf("invalid original range fork")
				}
				w := 1 << (bits.Len(uint(n-1)) - 1)
				left, e := visit(w)
				if e != nil {
					return nil, e
				}
				right, e := visit(n - w)
				if e != nil {
					return nil, e
				}
				return h.HashNode(left, right)
			default:
				return nil, fmt.Errorf("wrong native range token")
			}
		}
		got, e := visit(req.Count)
		if e != nil || cursor != len(req.Tokens) || !bytes.Equal(got, req.Root) {
			return fmt.Errorf("rejected composite namespace root")
		}
		return json.NewEncoder(os.Stdout).Encode(true)
	}
	if req.Mode == "verify" {
		for _, p := range req.Proofs {
			if !checked(req.Root, p) {
				return fmt.Errorf("rejected official namespace proof")
			}
		}
		return json.NewEncoder(os.Stdout).Encode(len(req.Proofs))
	}
	if req.Mode != "build" && req.Mode != "build-wide" {
		return fmt.Errorf("unknown NMT operation")
	}
	width := 32
	if req.Mode == "build-wide" {
		width = 40
	}
	t := nmt.New(sha256.New(), nmt.NamespaceIDSize(width), nmt.IgnoreMaxNamespace(false))
	var previous []byte
	for _, v := range req.Rows {
		if len(v) != 72 || previous != nil && bytes.Compare(previous, v[:40]) >= 0 {
			return fmt.Errorf("unordered original route/position")
		}
		if err := t.Push(namespace.PrefixedData(v)); err != nil {
			return err
		}
		previous = v[:40]
	}
	root, err := t.Root()
	if err != nil {
		return err
	}
	res := response{Root: root}
	if width == 40 {
		return json.NewEncoder(os.Stdout).Encode(res)
	}
	for _, key := range req.Keys {
		if len(key) != 32 {
			return fmt.Errorf("unrecognized original route")
		}
		q, err := t.ProveNamespace(namespace.ID(key))
		if err != nil {
			return err
		}
		p := proof{key, q.Start(), q.End(), q.Nodes(), q.LeafHash(), t.Get(namespace.ID(key))}
		if !checked(root, p) {
			return fmt.Errorf("failed genuine original namespace")
		}
		res.Proofs = append(res.Proofs, p)
	}
	return json.NewEncoder(os.Stdout).Encode(res)
}
func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
