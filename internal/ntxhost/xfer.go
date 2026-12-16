package ntxhost

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/erfanheydarzade/NexTalk/internal/filetransfer"
	"github.com/erfanheydarzade/NexTalk/internal/transport"
)

// Transfer limits for the browser build.
const (
	// 64 KiB is the protocol ceiling (protocol.MaxChunkBytes). Half as many
	// requests as 32 KiB; the fixed per-request cost (HTTP headers, hash,
	// offset, round trip) dominates, not the payload. Relays that advertise a
	// lower max_chunk_bytes are handled by the re-split in XferSend.
	DefaultChunkSize = 64 * 1024
	// fallbackChunkSize is used when a relay rejects DefaultChunkSize.
	fallbackChunkSize = 32 * 1024
	maxChunkCount     = filetransfer.MaxChunks
	// DefaultParallel is how many chunk requests may be in flight at once
	// when the caller does not choose (1 = strictly sequential, the old
	// behaviour). Shard puts are idempotent and order-independent.
	DefaultParallel = 1
)

// limitsSource is implemented by transports that learn relay limits from
// X-FileRelay-Limits (the built-in HTTP transport).
type limitsSource interface {
	RelayLimits(base string) (transport.FileRelayLimits, bool)
}

// isChunkLimitErr reports whether a create failure means "this chunk size
// is above what the relay accepts".
func isChunkLimitErr(err error) bool {
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "relay limits") || strings.Contains(m, "chunk size") ||
		strings.Contains(m, "too large") || strings.Contains(m, "payload_too_large")
}

// forEachParallel runs fn for i in [0,n) with at most par calls in flight and
// stops starting new ones after the first error (which it returns). With
// par <= 1 it is a plain sequential loop in index order.
func forEachParallel(ctx context.Context, n, par int, fn func(ctx context.Context, i int) error) error {
	if par <= 1 {
		for i := 0; i < n; i++ {
			if err := fn(ctx, i); err != nil {
				return err
			}
		}
		return nil
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		first error
	)
	sem := make(chan struct{}, par)
	for i := 0; i < n; i++ {
		mu.Lock()
		stop := first != nil
		mu.Unlock()
		if stop {
			break
		}
		sem <- struct{}{}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			defer func() { <-sem }()
			if err := fn(ctx, i); err != nil {
				mu.Lock()
				if first == nil {
					first = err
					cancel()
				}
				mu.Unlock()
			}
		}(i)
	}
	wg.Wait()
	return first
}

// Progress receives (done, total) in chunks. May be nil.
type Progress func(done, total int)

// XferSendParams describes one upload.
type XferSendParams struct {
	Peer      string // recipient peer ID (the E2E session key)
	Name      string
	Data      []byte
	Mailbox   string // optional explicit mailbox (32 hex) + Shard
	Shard     string
	ChunkSize int
	Parallel  int // chunk requests in flight; <= 0 means DefaultParallel
	Progress  Progress
}

// XferSent is the result of XferSend.
type XferSent struct {
	Ticket     string `json:"ticket"`
	TransferID string `json:"transfer_id"`
	Expires    uint64 `json:"expires"`
}

// fileTransport returns the FileTransport for id, enforcing BOTH the
// manifest capability and the interface. WASM ABI v1 modules cannot
// implement xfer-create/put/complete, so against them this returns a clear
// error instead of pretending.
func (h *Host) fileTransport(ctx context.Context, id string) (transport.FileTransport, error) {
	tr, pkg, err := h.ensure(ctx, id)
	if err != nil {
		return nil, err
	}
	if !pkg.Manifest.HasCapability("binary-transfer") {
		return nil, fmt.Errorf("ntxhost: %q does not declare the \"binary-transfer\" capability", id)
	}
	ft, err := transport.RequiresFile(tr)
	if err != nil {
		return nil, fmt.Errorf("ntxhost: %q declares binary-transfer but its runtime exposes no transfer operations (WASM ABI v1 has none)", id)
	}
	return ft, nil
}

func cleanName(n string) string {
	n = strings.ReplaceAll(n, "\\", "/")
	if i := strings.LastIndex(n, "/"); i >= 0 {
		n = n[i+1:]
	}
	n = strings.TrimSpace(n)
	if n == "" || n == "." || n == ".." {
		return "file"
	}
	return n
}

// XferSend splits the file, seals each segment, uploads and seals the
// transfer. The returned ticket carries the download secret: send it to the
// recipient inside an E2E message.
func (h *Host) XferSend(ctx context.Context, id string, p XferSendParams) (*XferSent, error) {
	if len(p.Data) == 0 {
		return nil, fmt.Errorf("ntxhost: xfer: empty data")
	}
	ident, err := h.identity()
	if err != nil {
		return nil, err
	}
	ft, err := h.fileTransport(ctx, id)
	if err != nil {
		return nil, err
	}
	hint, err := routeHint(p.Peer, ident.Client.IdentityPublic, SendOptions{Mailbox: p.Mailbox, Shard: p.Shard})
	if err != nil {
		return nil, err
	}
	chunkSize := p.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if ls, ok := ft.(limitsSource); ok && hint.ShardURL != "" {
		if rl, known := ls.RelayLimits(hint.ShardURL); known && rl.MaxChunkBytes >= 1024 && rl.MaxChunkBytes < chunkSize {
			chunkSize = rl.MaxChunkBytes
		}
	}
	if ident.Lock != nil {
		ident.Lock.Lock()
	}
	st, err := filetransfer.NewSender(ident.Client, p.Peer, cleanName(p.Name), int64(len(p.Data)), chunkSize)
	if ident.Lock != nil {
		ident.Lock.Unlock()
	}
	if err != nil {
		return nil, err
	}
	// With an explicit mailbox the peer pub is not used for routing (CLI parity).
	var pub []byte
	if hint.MailboxID == nil {
		pub = hint.RecipientPub
	}
	create := func() (*transport.XferCreated, error) {
		return ft.XferCreate(ctx, uint64(st.CipherSize()), uint32(st.ChunkSize()), uint32(st.ChunkCount()), st.Manifest(nil).Bytes(), hint.MailboxID, pub, hint.ShardURL)
	}
	created, err := create()
	if err != nil && st.ChunkSize() > fallbackChunkSize && isChunkLimitErr(err) {
		// The relay wants smaller chunks. Nothing is sealed yet, so only the
		// layout changes; the wrapped key is reused (one ratchet step).
		next := fallbackChunkSize
		if ls, ok := ft.(limitsSource); ok && hint.ShardURL != "" {
			if rl, known := ls.RelayLimits(hint.ShardURL); known && rl.MaxChunkBytes >= 1024 && rl.MaxChunkBytes < next {
				next = rl.MaxChunkBytes
			}
		}
		if err := st.SetChunkSize(next); err != nil {
			return nil, err
		}
		created, err = create()
	}
	if err != nil {
		return nil, fmt.Errorf("create: %w", err)
	}
	chunks := make([][]byte, st.ChunkCount())
	cipherHash := sha256.New()
	for i := range chunks {
		off, n := st.Segment(i)
		if chunks[i], err = st.Seal(i, p.Data[off:off+int64(n)]); err != nil {
			return nil, err
		}
		cipherHash.Write(chunks[i])
	}
	var done int32
	if err := forEachParallel(ctx, len(chunks), p.Parallel, func(ctx context.Context, i int) error {
		chunk := chunks[i]
		hh := sha256.Sum256(chunk)
		if _, err := ft.XferPut(ctx, created.TransferID, uint32(i), chunk, hh[:], uint64(i*st.ChunkSize())); err != nil {
			return fmt.Errorf("put %d: %w", i, err)
		}
		if p.Progress != nil {
			p.Progress(int(atomic.AddInt32(&done, 1)), len(chunks))
		}
		return nil
	}); err != nil {
		return nil, err
	}
	sum := cipherHash.Sum(nil)
	if err := ft.XferComplete(ctx, created.TransferID, sum); err != nil {
		return nil, fmt.Errorf("complete: %w", err)
	}
	raw, err := filetransfer.MarshalTicket(&filetransfer.Ticket{
		Transfer: created.TransferID,
		Secret:   created.DownloadSecret,
		Shard:    created.ShardURL,
		Manifest: st.Manifest(sum).Bytes(),
		From:     ident.Client.Id,
	})
	if err != nil {
		return nil, err
	}
	return &XferSent{
		Ticket:     filetransfer.EncodeTicketString(raw),
		TransferID: hex.EncodeToString(created.TransferID),
		Expires:    created.Expires,
	}, nil
}

// XferReceiveParams describes one download.
type XferReceiveParams struct {
	Ticket   string
	From     string // expected sender peer ID; "" falls back to ticket.From
	Parallel int    // chunk requests in flight; <= 0 means DefaultParallel
	Progress Progress
}

// XferReceive downloads by ticket, verifies every chunk hash, reassembles
// and decrypts. The manifest comes from the (attacker-influenced) ticket, so
// the chunk count is bounded before anything is allocated.
func (h *Host) XferReceive(ctx context.Context, id string, p XferReceiveParams) (name string, data []byte, err error) {
	ident, err := h.identity()
	if err != nil {
		return "", nil, err
	}
	raw, err := filetransfer.DecodeTicketString(p.Ticket)
	if err != nil {
		return "", nil, err
	}
	tk, err := filetransfer.ParseTicket(raw)
	if err != nil {
		return "", nil, err
	}
	mf, err := filetransfer.ParseManifest(tk.Manifest)
	if err != nil {
		return "", nil, err
	}
	if mf.PlainSize < 0 || mf.CipherSize < 0 ||
		mf.ChunkCount <= 0 || mf.ChunkCount > maxChunkCount {
		return "", nil, fmt.Errorf("ntxhost: xfer: ticket describes a transfer outside this build's limits")
	}
	peer := p.From
	if peer == "" {
		peer = tk.From
	}
	if peer == "" {
		return "", nil, fmt.Errorf("ntxhost: xfer: expected sender unknown: pass { from }")
	}
	ft, err := h.fileTransport(ctx, id)
	if err != nil {
		return "", nil, err
	}
	_, highest, missing, err := ft.XferResumeByTicket(ctx, tk.Transfer, tk.Secret, tk.Shard)
	if err != nil {
		return "", nil, fmt.Errorf("resume: %w", err)
	}
	if len(missing) > 0 {
		return "", nil, fmt.Errorf("transfer incomplete (highest=%d, %d missing ranges); retry later", highest, len(missing))
	}
	chunks := make([][]byte, mf.ChunkCount)
	var got int32
	if err := forEachParallel(ctx, len(chunks), p.Parallel, func(ctx context.Context, i int) error {
		payload, want, err := ft.XferGetByTicket(ctx, tk.Transfer, uint32(i), tk.Secret, tk.Shard)
		if err != nil {
			return fmt.Errorf("get %d: %w", i, err)
		}
		if sum := sha256.Sum256(payload); hex.EncodeToString(sum[:]) != hex.EncodeToString(want) {
			return fmt.Errorf("chunk %d hash mismatch", i)
		}
		chunks[i] = payload // each goroutine owns its own index
		if p.Progress != nil {
			p.Progress(int(atomic.AddInt32(&got, 1)), len(chunks))
		}
		return nil
	}); err != nil {
		return "", nil, err
	}
	if ident.Lock != nil {
		ident.Lock.Lock()
		defer ident.Lock.Unlock()
	}
	if len(mf.WrappedKey) == 0 { // legacy whole-file ticket
		plain, err := filetransfer.ReassembleAndDecrypt(ident.Client, peer, chunks, mf)
		if err != nil {
			return "", nil, err
		}
		return cleanName(mf.FileName), plain, nil
	}
	// Verify the relay data before spending a ratchet step on the key.
	sum, total := sha256.New(), 0
	for _, c := range chunks {
		sum.Write(c)
		total += len(c)
	}
	if total != mf.CipherSize || !bytes.Equal(sum.Sum(nil), mf.CipherHash) {
		return "", nil, fmt.Errorf("ntxhost: xfer: ciphertext mismatch (corrupt relay data)")
	}
	st, err := filetransfer.OpenStream(ident.Client, peer, mf)
	if err != nil {
		return "", nil, err
	}
	plain := make([]byte, 0, st.PlainSize())
	for i, c := range chunks {
		seg, err := st.Open(i, c)
		if err != nil {
			return "", nil, err
		}
		plain = append(plain, seg...)
		chunks[i] = nil // release as we go
	}
	return cleanName(st.Name()), plain, nil
}

// TicketInfo is display-only ticket metadata.
type TicketInfo struct {
	TransferID string  `json:"transfer_id"`
	Shard      string  `json:"shard"`
	Name       string  `json:"name"`
	Size       int     `json:"size"`
	Sender     string  `json:"sender"`
	Expires    *uint64 `json:"expires"` // tickets carry no expiry; always null
}

// DescribeTicket parses a ticket for display. It contacts nothing and does
// not expose the download secret.
func DescribeTicket(ticketB64 string) (*TicketInfo, error) {
	raw, err := filetransfer.DecodeTicketString(ticketB64)
	if err != nil {
		return nil, err
	}
	tk, err := filetransfer.ParseTicket(raw)
	if err != nil {
		return nil, err
	}
	mf, err := filetransfer.ParseManifest(tk.Manifest)
	if err != nil {
		return nil, err
	}
	return &TicketInfo{
		TransferID: hex.EncodeToString(tk.Transfer),
		Shard:      tk.Shard,
		Name:       cleanName(mf.FileName),
		Size:       mf.PlainSize,
		Sender:     tk.From,
	}, nil
}
