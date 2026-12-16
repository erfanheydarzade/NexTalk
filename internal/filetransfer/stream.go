// Segmented file encryption (the STREAM construction, as used by age and
// Tink): the file is split first, then every segment is sealed on its own
// with AES-256-GCM under a random one-time file key. Only that key travels
// through the peer's session (one ratchet step per file), so encryption
// needs constant memory and has no practical size limit.
//
// Nonce = segment counter (11 bytes, big endian) || last-segment flag, so
// reordered, dropped or truncated segments fail authentication. Each sealed
// segment is exactly one transport chunk.
package filetransfer

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	Client "github.com/erfanheydarzade/NexTalk/client"
)

const (
	// SegmentOverhead is the GCM tag added to every segment.
	SegmentOverhead = 16
	// MaxChunkSize is the largest sealed segment (relay protocol ceiling).
	MaxChunkSize = 64 * 1024
	// MaxChunks bounds the chunk count of one relay transfer (protocol
	// MaxChunksPerTransfer). It is a transport limit, not a crypto one.
	MaxChunks = 1 << 14

	keyMagic = "NTXFK1" // domain separation from ordinary messages
	keyLen   = 32
)

// Stream seals or opens the segments of one file. Seal and Open keep no
// state, so they are safe for concurrent use.
type Stream struct {
	aead       cipher.AEAD
	wrapped    []byte
	name       string
	plainSize  int64
	chunkSize  int
	chunkCount int
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// NewSender creates a fresh file key and wraps it for peerID. This is the
// only step that touches the session.
func NewSender(cl *Client.Client, peerID, name string, plainSize int64, chunkSize int) (*Stream, error) {
	if plainSize <= 0 {
		return nil, fmt.Errorf("filetransfer: empty file")
	}
	key := make([]byte, keyLen)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	aead, err := newAEAD(key)
	if err != nil {
		return nil, err
	}
	s := &Stream{aead: aead, name: name, plainSize: plainSize}
	// Validate the layout before spending a ratchet step.
	if err := s.SetChunkSize(chunkSize); err != nil {
		return nil, err
	}
	header := append([]byte(keyMagic), key...)
	header = binary.BigEndian.AppendUint64(header, uint64(plainSize))
	header = append(header, name...)
	if s.wrapped, err = cl.Encrypt(peerID, header); err != nil {
		return nil, fmt.Errorf("filetransfer: wrap key: %w", err)
	}
	return s, nil
}

// SetChunkSize changes the layout (e.g. the relay wants smaller chunks).
// Call it only before the first Seal: reusing a nonce on different data
// would break GCM.
func (s *Stream) SetChunkSize(n int) error {
	if n == 0 {
		n = MaxChunkSize
	}
	if n <= SegmentOverhead || n > MaxChunkSize {
		return fmt.Errorf("filetransfer: chunk size out of bounds (%d)", n)
	}
	seg := int64(n - SegmentOverhead)
	count := (s.plainSize-1)/seg + 1
	if count > MaxChunks {
		return fmt.Errorf("filetransfer: %d bytes needs %d chunks of %d; one relay transfer holds at most %d", s.plainSize, count, n, MaxChunks)
	}
	s.chunkSize, s.chunkCount = n, int(count)
	return nil
}

// OpenStream unwraps the file key from a manifest. It advances the receive
// ratchet, so download and verify all chunks BEFORE calling it.
func OpenStream(cl *Client.Client, peerID string, mf *Manifest) (*Stream, error) {
	header, sender, err := decryptFor(cl, mf.WrappedKey)
	if err != nil {
		return nil, fmt.Errorf("filetransfer: unwrap key: %w", err)
	}
	if peerID != "" && sender != peerID {
		return nil, fmt.Errorf("filetransfer: sender mismatch (want %s, got %s)", shortPeer(peerID), shortPeer(sender))
	}
	const fixed = len(keyMagic) + keyLen + 8
	if len(header) < fixed || !bytes.HasPrefix(header, []byte(keyMagic)) {
		return nil, fmt.Errorf("filetransfer: not a file key")
	}
	aead, err := newAEAD(header[len(keyMagic) : len(keyMagic)+keyLen])
	if err != nil {
		return nil, err
	}
	s := &Stream{aead: aead, name: string(header[fixed:]), plainSize: int64(binary.BigEndian.Uint64(header[fixed-8 : fixed]))}
	if s.plainSize <= 0 {
		return nil, fmt.Errorf("filetransfer: bad file size")
	}
	if err := s.SetChunkSize(mf.ChunkSize); err != nil {
		return nil, err
	}
	if s.chunkCount != mf.ChunkCount || s.plainSize != int64(mf.PlainSize) || s.CipherSize() != int64(mf.CipherSize) {
		return nil, fmt.Errorf("filetransfer: manifest does not match the authenticated header")
	}
	return s, nil
}

// Name is the authenticated file name.
func (s *Stream) Name() string { return s.name }

// PlainSize is the authenticated file size.
func (s *Stream) PlainSize() int64 { return s.plainSize }

// CipherSize is the total size of all sealed segments.
func (s *Stream) CipherSize() int64 { return s.plainSize + int64(s.chunkCount)*SegmentOverhead }

// ChunkSize and ChunkCount describe the transport layout.
func (s *Stream) ChunkSize() int  { return s.chunkSize }
func (s *Stream) ChunkCount() int { return s.chunkCount }

// Segment returns the plaintext offset and length of segment i.
func (s *Stream) Segment(i int) (off int64, n int) {
	seg := int64(s.chunkSize - SegmentOverhead)
	off = int64(i) * seg
	if rest := s.plainSize - off; rest < seg {
		return off, int(rest)
	}
	return off, int(seg)
}

func (s *Stream) nonce(i int) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint64(n[3:11], uint64(i))
	if i == s.chunkCount-1 {
		n[11] = 1
	}
	return n
}

// Seal encrypts segment i.
func (s *Stream) Seal(i int, plain []byte) ([]byte, error) {
	if i < 0 || i >= s.chunkCount {
		return nil, fmt.Errorf("filetransfer: segment %d out of range", i)
	}
	if _, n := s.Segment(i); len(plain) != n {
		return nil, fmt.Errorf("filetransfer: segment %d has %d bytes, want %d", i, len(plain), n)
	}
	return s.aead.Seal(nil, s.nonce(i), plain, nil), nil
}

// Open decrypts and authenticates segment i.
func (s *Stream) Open(i int, sealed []byte) ([]byte, error) {
	if i < 0 || i >= s.chunkCount {
		return nil, fmt.Errorf("filetransfer: segment %d out of range", i)
	}
	if _, n := s.Segment(i); len(sealed) != n+SegmentOverhead {
		return nil, fmt.Errorf("filetransfer: segment %d has wrong size", i)
	}
	plain, err := s.aead.Open(nil, s.nonce(i), sealed, nil)
	if err != nil {
		return nil, fmt.Errorf("filetransfer: segment %d failed authentication", i)
	}
	return plain, nil
}

// Manifest describes the transfer. cipherHash is nil at create time (the
// relay needs neither the key nor the hash, and caps the blob at 4 KiB) and
// set in the ticket.
func (s *Stream) Manifest(cipherHash []byte) *Manifest {
	m := &Manifest{
		FileName: s.name, PlainSize: int(s.plainSize), CipherSize: int(s.CipherSize()),
		ChunkSize: s.chunkSize, ChunkCount: s.chunkCount, CipherHash: cipherHash,
	}
	if cipherHash != nil {
		m.WrappedKey = s.wrapped
	}
	return m
}
