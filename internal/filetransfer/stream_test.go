package filetransfer

import (
	"bytes"
	"crypto/sha256"
	"testing"
)

func TestStreamRoundTripOverOldLimit(t *testing.T) {
	a, b := twoClients(t)
	plain := bytes.Repeat([]byte("0123456789abcdef"), (20<<20)/16) // 20 MiB
	s, err := NewSender(a, b.Id, "big.bin", int64(len(plain)), 0)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.New()
	chunks := make([][]byte, s.ChunkCount())
	for i := range chunks {
		off, n := s.Segment(i)
		if chunks[i], err = s.Seal(i, plain[off:off+int64(n)]); err != nil {
			t.Fatal(err)
		}
		h.Write(chunks[i])
	}
	if n := len(s.Manifest(nil).Bytes()); n > 4096 {
		t.Fatalf("create manifest %d bytes, relay max 4096", n)
	}
	mf, err := ParseManifest(s.Manifest(h.Sum(nil)).Bytes())
	if err != nil {
		t.Fatal(err)
	}
	t.Logf("ticket manifest: %d bytes", len(mf.Bytes()))
	r, err := OpenStream(b, a.Id, mf)
	if err != nil {
		t.Fatal(err)
	}
	var got []byte
	for i, c := range chunks {
		p, err := r.Open(i, c)
		if err != nil {
			t.Fatal(err)
		}
		got = append(got, p...)
	}
	if !bytes.Equal(got, plain) {
		t.Fatal("mismatch")
	}
	if _, err := r.Open(1, chunks[0]); err == nil {
		t.Fatal("reordered segment must fail")
	}
	chunks[0][0] ^= 1
	if _, err := r.Open(0, chunks[0]); err == nil {
		t.Fatal("tampered segment must fail")
	}
}
