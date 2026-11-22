// Exercise real C2SP ML-DSA-44 signatures and the native MTC subtree algorithms.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"filippo.io/torchwood"
	format "github.com/transparency-dev/formats/note"
	"golang.org/x/mod/sumdb/note"
	"golang.org/x/mod/sumdb/tlog"
)

type credentials struct {
	Operator string
	Witness  string
}
type head struct {
	Time int64
	Size int64
	Root []byte
}
type anchors struct {
	Origin string
	Heads  []head
}
type action struct {
	Time      int64
	Start     int64
	End       int64
	Reference int64
	Critical  int64
}
type job struct {
	Leaves [][]byte
	Seals  []action
}
type result struct {
	Heads                   int
	Extra                   int
	SourceJoins             int64
	ConsistencyHashes       int
	PointHashes             int
	SignatureBytes          int
	CheckpointBytes         int
	SignedWire              int
	HashWire                int
	Selected                int64
	SigningNanos            int64
	OperatorSigningNanos    int64
	FullWitnessSigningNanos int64
	RestoredHeads           int
	WitnessChecksNanos      int64
	RootChecksNanos         int64
}

func load(path string, dst any) error {
	b, e := os.ReadFile(path)
	if e != nil {
		return e
	}
	return json.Unmarshal(b, dst)
}
func save(path string, value any, mode os.FileMode) error {
	b, e := json.Marshal(value)
	if e != nil {
		return e
	}
	return os.WriteFile(path, b, mode)
}
func keygen(origin, dir string) error {
	secretLog, publicLog, e := format.GenerateMLDSAKey(origin)
	if e != nil {
		return e
	}
	secretWitness, publicWitness, e := format.GenerateMLDSAKey("research.invalid/semantic-witness")
	if e != nil {
		return e
	}
	if e = save(filepath.Join(dir, "keys.private"), credentials{secretLog, secretWitness}, 0600); e != nil {
		return e
	}
	return save(filepath.Join(dir, "keys.public"), credentials{publicLog, publicWitness}, 0644)
}
func hashes(data []byte) ([]tlog.Hash, error) {
	if len(data)%32 != 0 || len(data) > 63*32 {
		return nil, errors.New("incorrect native hash list")
	}
	v := make([]tlog.Hash, len(data)/32)
	for j := range v {
		copy(v[j][:], data[32*j:32*(j+1)])
	}
	return v, nil
}
func appendProof(buf []byte, nodes []tlog.Hash) []byte {
	for _, h := range nodes {
		buf = append(buf, h[:]...)
	}
	return buf
}
func word(buf []byte, x int64) []byte { return binary.BigEndian.AppendUint64(buf, uint64(x)) }
func openHead(a anchors, n int64) (tlog.Hash, error) {
	for _, h := range a.Heads {
		if h.Size == n && len(h.Root) == 32 {
			return tlog.Hash(h.Root), nil
		}
	}
	return tlog.Hash{}, errors.New("unknown independently certified semantic history root")
}

func point(config credentials, a anchors, index int64, leaf, wire []byte, mode string) error {
	if len(wire) < 56 {
		return errors.New("truncated subtree certificate")
	}
	start := int64(binary.BigEndian.Uint64(wire[8:16]))
	end := int64(binary.BigEndian.Uint64(wire[16:24]))
	var root tlog.Hash
	copy(root[:], wire[24:56])
	tail := wire[56:]
	if !torchwood.ValidSubtree(start, end) || index < start || index >= end {
		return errors.New("invalid original position")
	}
	// The number of in-subtree siblings is fixed by its shape and requested position.
	depth := 0
	for lo, hi := start, end; hi-lo > 1; {
		k := int64(1)
		for k <= (hi-lo-1)/2 {
			k *= 2
		}
		mid := lo + k
		if index < mid {
			hi = mid
		} else {
			lo = mid
		}
		depth++
	}
	if len(tail) < 32*depth {
		return errors.New("short native inclusion")
	}
	path, e := hashes(tail[:32*depth])
	if e != nil {
		return e
	}
	if e = torchwood.CheckRecordInSubtree(path, start, end, root, index, tlog.RecordHash(leaf)); e != nil {
		return e
	}
	tail = tail[32*depth:]
	switch mode {
	case "check-sign":
		if string(wire[:8]) != "Wsubsig1" || len(tail) != 2420 {
			return errors.New("wrong ML-DSA statement")
		}
		v, e := format.NewMLDSAVerifier(config.Witness)
		if e != nil {
			return e
		}
		if !v.VerifySubtree(a.Origin, uint64(start), uint64(end), root[:], tail) {
			return errors.New("subtree cosignature failed")
		}
	case "check-root":
		if string(wire[:8]) != "Wsubsrc1" || len(tail) < 8 {
			return errors.New("wrong root-authenticated statement")
		}
		n := int64(binary.BigEndian.Uint64(tail[:8]))
		h, e := openHead(a, n)
		if e != nil {
			return e
		}
		p, e := hashes(tail[8:])
		if e != nil {
			return e
		}
		return torchwood.CheckSubtree(p, n, h, start, end, root)
	default:
		return errors.New("unknown authentication mode")
	}
	return nil
}

func issue(dir string, a anchors, j job, private, public credentials, book *witnessBook) (result, error) {
	res := result{Selected: -1}
	op, e := format.NewMLDSASigner(private.Operator)
	if e != nil {
		return res, e
	}
	w, e := format.NewMLDSASigner(private.Witness)
	if e != nil {
		return res, e
	}
	opv, e := format.NewMLDSAVerifier(public.Operator)
	if e != nil {
		return res, e
	}
	wv, e := format.NewMLDSAVerifier(public.Witness)
	if e != nil {
		return res, e
	}
	if op.Name() != a.Origin || opv.Name() != a.Origin || w.Name() == op.Name() {
		return res, errors.New("unexpected log or witness role")
	}
	r := torchwood.NewHashReaderOverlay(0, nil)
	for _, leaf := range j.Leaves {
		if e = r.AppendRecordHash(tlog.RecordHash(leaf)); e != nil {
			return res, e
		}
	}
	refNotes := map[int64][]byte{}
	var oldSize, oldTime int64 = -1, -1
	var oldRoot tlog.Hash
	for _, h := range a.Heads {
		if h.Time <= oldTime || h.Size <= oldSize || h.Size > int64(len(j.Leaves)) || len(h.Root) != 32 {
			return res, errors.New("bad independently verified head")
		}
		root, e := tlog.TreeHash(h.Size, r)
		if e != nil {
			return res, e
		}
		if !bytes.Equal(root[:], h.Root) {
			return res, errors.New("operator data differ from actual native semantic receipt")
		}
		text := fmt.Sprintf("%s\n%d\n%s\n", a.Origin, h.Size, base64.StdEncoding.EncodeToString(root[:]))
		if book != nil {
			cached, e := book.authorize(h.Size, root, text, wv, r)
			if e != nil {
				return res, e
			}
			if cached != nil {
				refNotes[h.Size] = cached
				oldRoot = root
				oldSize, oldTime = h.Size, h.Time
				res.Heads++
				res.RestoredHeads++
				res.CheckpointBytes += len(cached)
				continue
			}
		}
		started := time.Now()
		logNote, e := note.Sign(&note.Note{Text: text}, op)
		res.OperatorSigningNanos += time.Since(started).Nanoseconds()
		if e != nil {
			return res, e
		}
		read, e := note.Open(logNote, note.VerifierList(opv))
		if e != nil || read.Text != text {
			return res, errors.New("wrong log signature")
		}
		if oldSize >= 0 {
			path, e := tlog.ProveTree(h.Size, oldSize, r)
			if e != nil {
				return res, e
			}
			if e = tlog.CheckTree(path, h.Size, root, oldSize, oldRoot); e != nil {
				return res, e
			}
		}
		// The reference sent with sign-subtree uses exactly one signature, from this witness.
		started = time.Now()
		signed, e := note.Sign(&note.Note{Text: text}, w)
		res.FullWitnessSigningNanos += time.Since(started).Nanoseconds()
		if e != nil {
			return res, e
		}
		if book != nil {
			if e = book.publish(h.Size, root, signed); e != nil {
				return res, e
			}
		}
		refNotes[h.Size] = signed
		oldRoot = root
		oldSize, oldTime = h.Size, h.Time
		res.Heads++
		res.CheckpointBytes += len(signed)
	}
	for _, seal := range j.Seals {
		ck := refNotes[seal.Reference]
		signed, e := note.Open(ck, note.VerifierList(wv))
		if e != nil {
			return res, e
		}
		anchor, e := openHead(a, seal.Reference)
		if e != nil {
			return res, e
		}
		if signed.Text != fmt.Sprintf("%s\n%d\n%s\n", a.Origin, seal.Reference, base64.StdEncoding.EncodeToString(anchor[:])) {
			return res, errors.New("wrong witness checkpoint")
		}
		rh, e := torchwood.SubtreeHash(seal.Start, seal.End, r)
		if e != nil {
			return res, e
		}
		bridge, e := torchwood.ProveSubtree(seal.Reference, seal.Start, seal.End, r)
		if e != nil || len(bridge) > 63 {
			return res, errors.New("unavailable C2SP consistency proof")
		}
		if e = torchwood.CheckSubtree(bridge, seal.Reference, anchor, seal.Start, seal.End, rh); e != nil {
			return res, e
		}
		begin := time.Now()
		sig, e := w.SignSubtree(a.Origin, uint64(seal.Start), uint64(seal.End), rh[:])
		if e != nil {
			return res, e
		}
		res.SigningNanos += time.Since(begin).Nanoseconds()
		if len(sig) != 2420 {
			return res, errors.New("wrong ML-DSA-44 signature length")
		}
		path, e := torchwood.ProveRecordInSubtree(seal.Start, seal.End, seal.Critical, r)
		if e != nil {
			return res, e
		}
		if seal.Critical < 0 || seal.Critical >= int64(len(j.Leaves)) {
			return res, errors.New("invalid requested row")
		}
		body := word(word(nil, seal.Start), seal.End)
		body = append(body, rh[:]...)
		body = appendProof(body, path)
		sigWire := append(append([]byte("Wsubsig1"), body...), sig...)
		rootWire := appendProof(word(append([]byte("Wsubsrc1"), body...), seal.Reference), bridge)
		begin = time.Now()
		if e = point(public, a, seal.Critical, j.Leaves[seal.Critical], sigWire, "check-sign"); e != nil {
			return res, e
		}
		res.WitnessChecksNanos += time.Since(begin).Nanoseconds()
		begin = time.Now()
		if e = point(public, a, seal.Critical, j.Leaves[seal.Critical], rootWire, "check-root"); e != nil {
			return res, e
		}
		res.RootChecksNanos += time.Since(begin).Nanoseconds()
		res.Extra++
		res.ConsistencyHashes += len(bridge)
		res.PointHashes += len(path)
		res.SignatureBytes += len(sig)
		res.SignedWire += len(sigWire)
		res.HashWire += len(rootWire)
		if res.Selected < 0 {
			res.Selected = seal.Critical
			for name, v := range map[string][]byte{"signed.point": sigWire, "root.point": rootWire, "selected.leaf": j.Leaves[seal.Critical], "reference.note": ck} {
				if e = os.WriteFile(filepath.Join(dir, name), v, 0644); e != nil {
					return res, e
				}
			}
		}
	}
	res.SourceJoins = int64(len(j.Leaves))
	for n := len(j.Leaves); n > 0; n &= n - 1 {
		res.SourceJoins--
	}
	return res, nil
}

func run() error {
	args := os.Args[1:]
	if len(args) < 2 {
		return errors.New("expected keys, issue, check-sign or check-root")
	}
	if args[0] == "keys" && len(args) == 3 {
		return keygen(args[1], args[2])
	}
	var pub credentials
	var a anchors
	if len(args) < 4 {
		return errors.New("missing independently supplied authority or public key")
	}
	if e := load(args[1], &pub); e != nil {
		return e
	}
	if e := load(args[2], &a); e != nil {
		return e
	}
	if (args[0] == "issue" || args[0] == "issue-durable") && len(args) == 6 {
		var priv credentials
		var j job
		if e := load(args[3], &priv); e != nil {
			return e
		}
		if e := load(args[4], &j); e != nil {
			return e
		}
		var book *witnessBook
		if args[0] == "issue-durable" {
			var e error
			book, e = openBook(args[3], a.Origin, pub)
			if e != nil {
				return e
			}
			defer book.close()
		}
		v, e := issue(args[5], a, j, priv, pub, book)
		if e != nil {
			return e
		}
		return json.NewEncoder(os.Stdout).Encode(v)
	}
	if (args[0] == "check-sign" || args[0] == "check-root") && len(args) == 6 {
		i, e := strconv.ParseInt(args[3], 10, 64)
		if e != nil {
			return e
		}
		leaf, e := os.ReadFile(args[4])
		if e != nil {
			return e
		}
		wire, e := os.ReadFile(args[5])
		if e != nil {
			return e
		}
		return point(pub, a, i, leaf, wire, args[0])
	}
	return errors.New("invalid witness operation")
}
func main() {
	if e := run(); e != nil {
		fmt.Fprintln(os.Stderr, e)
		os.Exit(1)
	}
}
