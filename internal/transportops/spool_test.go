package transportops

import (
	"bytes"
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	Client "github.com/erfanheydarzade/NexTalk/client"
	"github.com/erfanheydarzade/NexTalk/internal/filetransfer"
)

func TestDecryptSpool(t *testing.T) {
	t.Chdir(t.TempDir())
	a, b := Client.NewClient(), Client.NewClient()
	offer, err := a.CreateOffer(b.Id)
	if err != nil {
		t.Fatal(err)
	}
	answer, err := b.AcceptOffer(offer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.FinishHandshake(answer); err != nil {
		t.Fatal(err)
	}
	plain := bytes.Repeat([]byte("x"), 10<<20)
	s, err := filetransfer.NewSender(a, b.Id, "f", int64(len(plain)), 0)
	if err != nil {
		t.Fatal(err)
	}
	var spool bytes.Buffer
	var sizes []int
	for i := 0; i < s.ChunkCount(); i++ {
		off, n := s.Segment(i)
		c, err := s.Seal(i, plain[off:off+int64(n)])
		if err != nil {
			t.Fatal(err)
		}
		spool.Write(c)
		sizes = append(sizes, len(c))
	}
	sum := sha256.Sum256(spool.Bytes())
	out := filepath.Join(t.TempDir(), "out")
	if _, err := decryptSpool(b, a.Id, s.Manifest(sum[:]), &spool, sizes, out); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil || !bytes.Equal(got, plain) {
		t.Fatal("mismatch", err)
	}
}
