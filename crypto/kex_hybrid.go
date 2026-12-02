package crypto

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/cloudflare/circl/sign/dilithium/mode3"
	"github.com/erfanheydarzade/nanopack"
	"github.com/mr-tron/base58"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/ed25519"
	"golang.org/x/crypto/hkdf"
	"golang.org/x/crypto/sha3"
)

// ErrReplay marks frames rejected because their nonce predates the receive
// chain. Genuine replays are rare in practice — far more often this means
// the SENDER's session state was rolled back (e.g. two NexTalk processes
// sharing one identity, or a restored <id>.json), so they re-sent with
// nonces the receiver has already consumed. Callers should surface it as an
// actionable condition, not a security alarm.
var ErrReplay = errors.New("replay attack or message too old")

var lowSecurity = false

const (
	maxSkip = 1000
	maxSkippedKeys = 2000
	maxRetiredDh = 32
)

// keyLabel returns a short hex prefix for easy visual identification.
func keyLabel(key []byte) string {
	if key == nil {
		return "<nil>"
	}
	return hex.EncodeToString(key[:4]) + "…"
}

// SecureMessage represents an encrypted transport unit in the system.
//
// The `bin:"N"` tags drive nanopack code generation (see
// kex_hybrid_nanopack.go, produced by `go run
// github.com/erfanheydarzade/nanopack/cmd/bingen`). Only the four
// authenticated fields carry tags, so the generated MarshalBinID emits
// exactly the tag-free canonical form the HMAC is computed over —
// secureMessageHmacPayload needs no nil-then-re-marshal tricks.
//
// Tag is deliberately untagged: it is appended to the wire frame after the
// canonical body under secureMessageFieldTag. RequestKey/AcceptedKey are
// handshake fields transported outside the ratchet frame and never travel
// in a SecureMessage.
//
//nanopack:schema id=1
type SecureMessage struct {
	SenderID   string `bin:"1"`
	RatchetKey []byte `bin:"2"`
	Nonce      uint64 `bin:"3"`
	Ciphertext []byte `bin:"4"`

	Tag         []byte
	RequestKey  []byte
	AcceptedKey []byte
}

// secureMessageFieldTag is the wire field ID of the HMAC tag. It continues
// the numbering of the generated SecureMessageField* constants and must not
// collide with them.
const secureMessageFieldTag uint8 = 5

// SecurePeer holds the full cryptographic state of a participant.
type SecurePeer struct {
	ExpectedPeerHash []byte `json:"expectedPeerHash"`

	IdentityPrivate ed25519.PrivateKey `json:"identityPrivate"`
	IdentityPublic  ed25519.PublicKey  `json:"identityPublic"`

	PqcSignPrivate []byte
	PqcSignPublic  []byte

	Private []byte `json:"private"`
	Public  []byte `json:"public"`

	PqcPrivateKey []byte `json:"pqcPrivateKey"`
	PqcPublicKey  []byte `json:"pqcPublicKey"`

	DhPrivate      []byte `json:"dhPrivate"`
	DhPublic       []byte `json:"dhPublic"`
	RemoteDhPublic []byte `json:"remoteDhPublic"`

	RootKey []byte `json:"rootKey"`
	SendCk  []byte `json:"sendCk"`
	RecvCk  []byte `json:"recvCk"`
	HmacKey []byte `json:"hmacKey"`
	FileKey []byte `json:"fileKey"`

	SendNonce int `json:"sendNonce"`
	RecvNonce int `json:"recvNonce"`

	SkippedMessages map[string][]byte `json:"skippedMessages"`
	RetiredRemoteDh [][]byte `json:"retiredRemoteDh,omitempty"`

	AmInitiator bool `json:"amInitiator"`

	RemotePendingKey []byte `json:"remotePendingKey"`
	PubPendingKey    []byte `json:"pubPendingKey"`
	PrivPnedingKey   []byte `json:"privPnedingKey"`
	pendingDhRatchet bool

	SeenOffers map[string]bool `json:"seenOffers"`
}

func (sp *SecurePeer) PublicBytes() []byte {
	return sp.Public
}

func (sp *SecurePeer) IdentityPublicBytes() []byte {
	return sp.IdentityPublic
}

func (sp *SecurePeer) DhPubBytes() []byte {
	return sp.DhPublic
}

func (sp *SecurePeer) PqcPubBytes() []byte {
	return sp.PqcPublicKey
}

func GenerateDilithiumKeyPair() (privBytes []byte, pubBytes []byte) {
	scheme := mode3.Scheme()
	pub, priv, err := scheme.GenerateKey()
	if err != nil {
		panic(err)
	}
	privB, _ := priv.MarshalBinary()
	pubB, _ := pub.MarshalBinary()
	return privB, pubB
}

func DilithiumSign(privBytes, message []byte) []byte {
	scheme := mode3.Scheme()
	priv, err := scheme.UnmarshalBinaryPrivateKey(privBytes)
	if err != nil {
		panic(fmt.Sprintf("dilithium unmarshal private key: %v", err))
	}
	return scheme.Sign(priv, message, nil)
}

func DilithiumVerify(pubBytes, message, sig []byte) bool {
	scheme := mode3.Scheme()
	pub, err := scheme.UnmarshalBinaryPublicKey(pubBytes)
	if err != nil {
		return false
	}
	return scheme.Verify(pub, message, sig, nil)
}

// DerivePeerID builds the canonical peer ID using Base58:
// base58( ed25519IdentityPublic + sha3_256(DilithiumPublicKey) )
func DerivePeerID(identityPublic, dilithiumPublic []byte) string {
	h := sha3.New256()
	h.Write(dilithiumPublic)
	dilHash := h.Sum(nil)

	// Explicit copy — NEVER `append(identityPublic, ...)`. Callers hand us
	// slices that alias larger buffers (e.g. nanopack-decoded wire frames,
	// where Data points into the payload); append would then write dilHash
	// through their spare capacity and corrupt whatever field follows.
	combined := make([]byte, 0, len(identityPublic)+len(dilHash))
	combined = append(combined, identityPublic...)
	combined = append(combined, dilHash...)
	return base58.Encode(combined)
}

// GetSign creates a classical Ed25519 signature over the peer's public identity material.
func (sp *SecurePeer) GetSign(offerID []byte, recipientID []byte) []byte {
	msg := sp.buildSignMessage(offerID, recipientID)
	return ed25519.Sign(sp.IdentityPrivate, msg)
}

// GetDilithiumSign returns the post-quantum Dilithium3 signature.
func (sp *SecurePeer) GetDilithiumSign(offerID []byte, recipientID []byte) []byte {
	msg := sp.buildSignMessage(offerID, recipientID)
	return DilithiumSign(sp.PqcSignPrivate, msg)
}

// buildSignMessage is the single source of truth for what gets signed.
func (sp *SecurePeer) buildSignMessage(offerID []byte, recipientID []byte) []byte {
	return bytes.Join([][]byte{
		recipientID,
		sp.PublicBytes(),
		sp.DhPubBytes(),
		sp.PqcPubBytes(),
		sp.PqcSignPublic,
		offerID,
	}, []byte{})
}

func GenerateOfferID() []byte {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return b
}

// sortedByHash deterministically orders two byte arrays based on SHA-256 hash.
func (sp *SecurePeer) sortedByHash(a []byte, b []byte) ([]byte, []byte) {
	ha := sha256.Sum256(a)
	hb := sha256.Sum256(b)
	if bytes.Compare(ha[:], hb[:]) < 0 {
		return a, b
	}
	return b, a
}

// logKeyEvent prints a debug-safe representation of key material.
func (sp *SecurePeer) logKeyEvent(event string, keys map[string][]byte) {
	parts := []string{fmt.Sprintf("[KEY] %s", event)}
	for name, key := range keys {
		parts = append(parts, fmt.Sprintf("%s=%s", name, keyLabel(key)))
	}
	fmt.Println(strings.Join(parts, " | "))
}

// getSkipKeyStr generates a deterministic lookup key for skipped message keys.
func (sp *SecurePeer) getSkipKeyStr(dh string, n int) string {
	return fmt.Sprintf("%s:%d", dh, n)
}

// GetTranscript builds a deterministic handshake transcript hash.
func (sp *SecurePeer) GetTranscript(peerIdentityBytes, peerPublicBytes, peerDhPublicBytes, peerPqcPublicBytes []byte) []byte {
	items := [][]byte{
		sp.IdentityPublicBytes(),
		sp.PublicBytes(),
		sp.DhPubBytes(),
		sp.PqcPubBytes(),
		peerIdentityBytes,
		peerPublicBytes,
		peerDhPublicBytes,
		peerPqcPublicBytes,
	}

	hashedItems := make([][]byte, len(items))
	for i, item := range items {
		h := sha3.New256()
		h.Write(item)
		hashedItems[i] = h.Sum(nil)
	}

	sort.Slice(hashedItems, func(i, j int) bool {
		return bytes.Compare(hashedItems[i], hashedItems[j]) < 0
	})

	hashBuilder := sha3.New512()
	hashBuilder.Write([]byte("ML-KEM-ECC-Hybrid-Transcript-v1"))
	for _, h := range hashedItems {
		hashBuilder.Write(h)
	}

	return hashBuilder.Sum(nil)
}

// Handshake performs hybrid key agreement (ECDH + PQC) and session setup.
//
// SECURITY NOTE: this function verifies that peerEd25519Sig/peerDilithiumSig
// are valid signatures BY peerIdentityBytes/peerDilithiumPublicBytes over msg.
// That check alone is self-consistent and does NOT prove peerIdentityBytes
// belongs to the SenderId the caller believes it's talking to. Callers
// (AcceptOffer, FinishHandshake) MUST independently verify
// DerivePeerID(peerIdentityBytes, peerDilithiumPublicBytes) == claimedSenderId
// before calling this, or before trusting the returned peer identity.
func (sp *SecurePeer) Handshake(
	peerIdentityBytes, peerPublicBytes, peerDhPublicBytes,
	peerKyberPublicBytes, peerDilithiumPublicBytes,
	peerEd25519Sig, peerDilithiumSig,
	pqcSharedSecret, offerID, recipientId []byte,
) error {

	// Reject malformed-length Ed25519 public keys before calling ed25519.Verify,
	// which panics (rather than returning false) on keys that aren't exactly
	// ed25519.PublicKeySize bytes. Without this, a tampered/truncated IdPub
	// field is a one-shot remote DoS.
	if len(peerIdentityBytes) != ed25519.PublicKeySize {
		return fmt.Errorf("❌ invalid identity public key length: got %d, want %d",
			len(peerIdentityBytes), ed25519.PublicKeySize)
	}

	msg := bytes.Join([][]byte{
		recipientId,
		peerPublicBytes,
		peerDhPublicBytes,
		peerKyberPublicBytes,
		peerDilithiumPublicBytes,
		offerID,
	}, []byte{})

	// 1. Verify Ed25519 (classical).
	if !ed25519.Verify(peerIdentityBytes, msg, peerEd25519Sig) {
		return fmt.Errorf("❌ invalid Ed25519 signature")
	}

	// 2. Verify Dilithium3 (post-quantum) — both must pass.
	if !DilithiumVerify(peerDilithiumPublicBytes, msg, peerDilithiumSig) {
		return fmt.Errorf("❌ invalid Dilithium signature")
	}

	// 3. Verify ID binding (peer pinning), if pinned.
	//
	// ExpectedPeerHash stores the base58-encoded DerivePeerID string
	// (identity pub + sha3-256(dilithium pub)). We compare against the
	// correctly-derived expectedID; the old raw-bytes comparison was dead code.
	expectedID := DerivePeerID(peerIdentityBytes, peerDilithiumPublicBytes)
	if sp.ExpectedPeerHash != nil &&
		!bytes.Equal([]byte(expectedID), sp.ExpectedPeerHash) {
		return fmt.Errorf("❌ peer ID mismatch")
	}

	eccShared, err := curve25519.X25519(sp.Private, peerPublicBytes)
	if err != nil {
		return err
	}

	// Explicit copy — never append(eccShared, ...): eccShared may alias a
	// buffer with spare capacity (circl-returned slices are not guaranteed
	// exact-cap), and appending would write pqcSharedSecret through it.
	hybridSharedSecret := make([]byte, 0, len(eccShared)+len(pqcSharedSecret))
	hybridSharedSecret = append(hybridSharedSecret, eccShared...)
	hybridSharedSecret = append(hybridSharedSecret, pqcSharedSecret...)

	p1, _ := sp.sortedByHash(peerIdentityBytes, sp.IdentityPublicBytes())
	sp.AmInitiator = bytes.Equal(p1, sp.IdentityPublicBytes())

	transcript := sp.GetTranscript(peerIdentityBytes, peerPublicBytes, peerDhPublicBytes, peerKyberPublicBytes)

	hkdfReader := hkdf.New(sha256.New, hybridSharedSecret, transcript, []byte("initial-root"))
	rootMat := make([]byte, 32)
	io.ReadFull(hkdfReader, rootMat)
	sp.RootKey = rootMat

	sp.RemoteDhPublic = peerDhPublicBytes

	dhShared, _ := curve25519.X25519(sp.DhPrivate, sp.RemoteDhPublic)
	matReader := hkdf.New(sha256.New, dhShared, sp.RootKey, []byte("ratchet-root"))
	mat := make([]byte, 160)
	io.ReadFull(matReader, mat)

	if sp.AmInitiator {
		sp.SendCk = mat[0:32]
		sp.RecvCk = mat[32:64]
		sp.RootKey = mat[64:96]
		sp.HmacKey = mat[96:128]
		sp.FileKey = mat[128:160]
	} else {
		sp.RootKey = mat[64:96]
		sp.RecvCk = mat[0:32]
		sp.SendCk = mat[32:64]
		sp.HmacKey = mat[96:128]
		sp.FileKey = mat[128:160]
	}

	sp.SendNonce = 0
	sp.RecvNonce = 0

	if !sp.AmInitiator {
		sp.pendingDhRatchet = true
	}

	return nil
}

// SkipMessageKeys advances the receive ratchet up to a target message index.
func (sp *SecurePeer) SkipMessageKeys(untilMsgNumber int) error {
	if untilMsgNumber < sp.RecvNonce {
		return fmt.Errorf("target message number %d precedes receive nonce %d", untilMsgNumber, sp.RecvNonce)
	}
	gap := untilMsgNumber - sp.RecvNonce
	if gap > maxSkip {
		return fmt.Errorf("too many skipped messages")
	}
	if len(sp.SkippedMessages)+gap > maxSkippedKeys {
		return fmt.Errorf("skipped-key cache full")
	}
	if gap == 0 {
		return nil
	}

	remoteDhStr := base64.StdEncoding.EncodeToString(sp.RemoteDhPublic)
	if sp.SkippedMessages == nil {
		sp.SkippedMessages = make(map[string][]byte)
	}
	for sp.RecvNonce < untilMsgNumber {
		nextCk, mk := RatchetStep(sp.RecvCk)
		sp.RecvCk = nextCk
		sp.SkippedMessages[sp.getSkipKeyStr(remoteDhStr, sp.RecvNonce)] = mk
		sp.RecvNonce++
	}
	return nil
}

// deriveReceiveRatchet computes the next receive epoch without mutating sp.
func (sp *SecurePeer) deriveReceiveRatchet(remoteKey []byte) ([]byte, []byte, error) {
	dhShared, err := curve25519.X25519(sp.DhPrivate, remoteKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid remote DH key: %w", err)
	}
	hkdfReader := hkdf.New(sha256.New, dhShared, sp.RootKey, []byte("ratchet-root"))
	material := make([]byte, 64)
	if _, err := io.ReadFull(hkdfReader, material); err != nil {
		return nil, nil, fmt.Errorf("derive receive ratchet: %w", err)
	}
	return append([]byte(nil), material[:32]...), append([]byte(nil), material[32:]...), nil
}

// DhRatchet updates the receive-side Diffie-Hellman state. Invalid peer keys
// leave the existing state untouched. Decrypt uses the checked derivation
// directly so it can commit the epoch only after AEAD authentication.
func (sp *SecurePeer) DhRatchet(remoteKey []byte) {
	root, recv, err := sp.deriveReceiveRatchet(remoteKey)
	if err != nil {
		return
	}
	sp.RemoteDhPublic = append([]byte(nil), remoteKey...)
	sp.RootKey = root
	sp.RecvCk = recv
	sp.RecvNonce = 0
	sp.pendingDhRatchet = true
}

func (sp *SecurePeer) isRetiredDh(key []byte) bool {
	for _, retired := range sp.RetiredRemoteDh {
		if bytes.Equal(retired, key) {
			return true
		}
	}
	return false
}

func (sp *SecurePeer) retireRemoteDh(key []byte) {
	if len(key) == 0 {
		return
	}
	sp.RetiredRemoteDh = append(sp.RetiredRemoteDh, append([]byte(nil), key...))
	if len(sp.RetiredRemoteDh) > maxRetiredDh {
		sp.RetiredRemoteDh = append([][]byte(nil), sp.RetiredRemoteDh[len(sp.RetiredRemoteDh)-maxRetiredDh:]...)
	}
}

// maxWireNonce bounds a nonce read off the wire before it is narrowed to
// the int used by the ratchet counters, so a hostile 64-bit value can never
// wrap negative on a 32-bit build.
const maxWireNonce = uint64(1) << 31

// secureMessageHmacPayload encodes the tag-free canonical form used for HMAC
// computation. It is exactly the generated MarshalBinID output — field IDs and
// their order are part of the wire contract, so do not reorder the tagged
// fields in SecureMessage. Tag, RequestKey and AcceptedKey are excluded:
// the tag authenticates this payload, and the two key fields are handshake
// material transported outside the ratchet frame.
func secureMessageHmacPayload(msg *SecureMessage) ([]byte, error) {
	return nanopack.MarshalFastID(msg)
}

// parseSecureMessage decodes a wire frame produced by Encrypt back into a
// SecureMessage. The four authenticated fields are handled by the generated
// UnmarshalBinID; the tag is read separately since it is deliberately outside
// the canonical HMAC payload.
func parseSecureMessage(payloadBytes []byte) (*SecureMessage, error) {
	fields, err := nanopack.DecodeID(payloadBytes)
	if err != nil {
		return nil, fmt.Errorf("error parsing message frame: %w", err)
	}

	var msg SecureMessage
	if err := msg.UnmarshalBinID(fields); err != nil {
		return nil, fmt.Errorf("error parsing message frame: %w", err)
	}
	for _, f := range fields {
		if f.ID == secureMessageFieldTag {
			msg.Tag = f.Data
		}
	}

	if msg.Nonce >= maxWireNonce {
		return nil, fmt.Errorf("nonce %d out of range", msg.Nonce)
	}
	return &msg, nil
}

// SenderIDFromFrame reads just the sender ID out of a wire frame, without
// verifying it. Callers use it to pick which session should attempt the
// decrypt; the sender is only trustworthy once Decrypt validates the HMAC
// under that session's key.
func SenderIDFromFrame(payloadBytes []byte) (string, error) {
	msg, err := parseSecureMessage(payloadBytes)
	if err != nil {
		return "", err
	}
	return msg.SenderID, nil
}

// Encrypt produces an authenticated encrypted message using the send ratchet.
func (sp *SecurePeer) Encrypt(senderName string, plaintext []byte) ([]byte, error) {
	var mk []byte
	var currentDhPublic []byte

	if !lowSecurity {
		if sp.pendingDhRatchet {
			sp.DhPrivate, sp.DhPublic = GenerateX25519KeyPair()

			dhShared, _ := curve25519.X25519(sp.DhPrivate, sp.RemoteDhPublic)
			hkdfReader := hkdf.New(sha256.New, dhShared, sp.RootKey, []byte("ratchet-root"))
			material := make([]byte, 64)
			io.ReadFull(hkdfReader, material)

			sp.RootKey = material[:32]
			sp.SendCk = material[32:]
			sp.SendNonce = 0

			sp.pendingDhRatchet = false
		}

		var nextCk []byte
		nextCk, mk = RatchetStep(sp.SendCk)
		sp.SendCk = nextCk
		currentDhPublic = sp.DhPublic

	} else {
		info := IntToBytes(sp.SendNonce, 8)
		h := hkdf.Expand(sha256.New, sp.SendCk, info)
		mk = make([]byte, 32)
		io.ReadFull(h, mk)
		currentDhPublic = sp.DhPublic
	}

	cipher, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, err
	}
	nonce := IntToBytes(sp.SendNonce, 24)
	aad := make([]byte, 0, len(currentDhPublic)+8)
	aad = append(aad, currentDhPublic...)
	aad = append(aad, IntToBytes(sp.SendNonce, 8)...)

	ciphertext := cipher.Seal(nil, nonce, plaintext, aad)

	msg := SecureMessage{
		SenderID:   senderName,
		RatchetKey: currentDhPublic,
		Nonce:      uint64(sp.SendNonce),
		Ciphertext: ciphertext,
	}

	// Compute HMAC over the tag-free canonical payload.
	canonical, err := secureMessageHmacPayload(&msg)
	if err != nil {
		return nil, fmt.Errorf("encoding canonical payload: %w", err)
	}
	mac := hmac.New(sha3.New256, sp.HmacKey)
	mac.Write(canonical)
	msg.Tag = mac.Sum(nil)

	// Wire frame: same fields as canonical + tag appended last.
	var enc nanopack.Encoder
	if err := msg.MarshalBinID(&enc); err != nil {
		return nil, fmt.Errorf("encoding message frame: %w", err)
	}
	enc.AddID(secureMessageFieldTag, msg.Tag)
	wire, err := enc.Bytes()
	if err != nil {
		return nil, fmt.Errorf("encoding message frame: %w", err)
	}

	sp.SendNonce++
	return wire, nil
}

func (sp *SecurePeer) VerifyCiphertext(mk []byte, n int, ciphertext []byte, dhPub []byte) bool {
	cipher, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return false
	}

	nonceBytes := IntToBytes(n, 24)
	aad := make([]byte, 0, len(dhPub)+8)
	aad = append(aad, dhPub...)
	aad = append(aad, IntToBytes(n, 8)...)

	aadCopy := make([]byte, len(aad))
	copy(aadCopy, aad)

	_, err = cipher.Open(nil, nonceBytes, ciphertext, aadCopy)
	return err == nil
}

// Decrypt validates and decrypts an incoming SecureMessage.
// Returns (senderID, plaintext, error).
func (sp *SecurePeer) Decrypt(payloadBytes []byte) (string, []byte, error) {
	msg, err := parseSecureMessage(payloadBytes)
	if err != nil {
		return "", nil, err
	}

	canonical, err := secureMessageHmacPayload(msg)
	if err != nil {
		return "", nil, fmt.Errorf("encoding canonical payload: %w", err)
	}
	mac := hmac.New(sha3.New256, sp.HmacKey)
	mac.Write(canonical)
	if !hmac.Equal(msg.Tag, mac.Sum(nil)) {
		return "", nil, fmt.Errorf("invalid authentication tag ❌")
	}

	nonce := int(msg.Nonce)
	if lowSecurity {
		info := IntToBytes(nonce, 8)
		h := hkdf.Expand(sha256.New, sp.RecvCk, info)
		mk := make([]byte, 32)
		if _, err := io.ReadFull(h, mk); err != nil {
			return "", nil, fmt.Errorf("derive low-security message key: %w", err)
		}
		plaintext, err := sp.DecryptWithKey(mk, nonce, msg.Ciphertext, msg.RatchetKey)
		if err != nil {
			return "", nil, err
		}
		return msg.SenderID, plaintext, nil
	}

	remoteStr := base64.StdEncoding.EncodeToString(msg.RatchetKey)
	skipKeyStr := sp.getSkipKeyStr(remoteStr, nonce)

	// A cached key is consumed only after its ciphertext authenticates.
	if mk, exists := sp.SkippedMessages[skipKeyStr]; exists {
		plaintext, err := sp.DecryptWithKey(mk, nonce, msg.Ciphertext, msg.RatchetKey)
		if err != nil {
			return "", nil, err
		}
		delete(sp.SkippedMessages, skipKeyStr)
		return msg.SenderID, plaintext, nil
	}

	newEpoch := sp.RemoteDhPublic == nil || !bytes.Equal(msg.RatchetKey, sp.RemoteDhPublic)
	var nextRoot, nextRecvCk []byte
	nextRecvNonce := sp.RecvNonce
	if newEpoch {
		if sp.isRetiredDh(msg.RatchetKey) {
			return "", nil, fmt.Errorf("%w (retired DH epoch)", ErrReplay)
		}
		nextRoot, nextRecvCk, err = sp.deriveReceiveRatchet(msg.RatchetKey)
		if err != nil {
			return "", nil, err
		}
		nextRecvNonce = 0
	} else {
		nextRoot = sp.RootKey
		nextRecvCk = sp.RecvCk
	}

	if nonce < nextRecvNonce {
		return "", nil, fmt.Errorf("%w (N=%d, expected >= %d)", ErrReplay, nonce, nextRecvNonce)
	}
	gap := nonce - nextRecvNonce
	if gap > maxSkip {
		return "", nil, fmt.Errorf("too many skipped messages (gap %d > %d)", gap, maxSkip)
	}
	if len(sp.SkippedMessages)+gap > maxSkippedKeys {
		return "", nil, fmt.Errorf("skipped-key cache full")
	}

	// Derive into local variables. No live ratchet field or cache entry is
	// changed until the final AEAD authentication succeeds.
	pending := make(map[string][]byte, gap)
	workingCk := append([]byte(nil), nextRecvCk...)
	for n := nextRecvNonce; n < nonce; n++ {
		nextCk, skippedMk := RatchetStep(workingCk)
		workingCk = nextCk
		pending[sp.getSkipKeyStr(remoteStr, n)] = skippedMk
	}
	nextCk, messageKey := RatchetStep(workingCk)
	workingCk = nextCk

	plaintext, err := sp.DecryptWithKey(messageKey, nonce, msg.Ciphertext, msg.RatchetKey)
	if err != nil {
		return "", nil, err
	}

	// Commit atomically with respect to this call: every possible validation
	// and authentication failure above leaves the original state unchanged.
	if newEpoch {
		sp.retireRemoteDh(sp.RemoteDhPublic)
		sp.RemoteDhPublic = append([]byte(nil), msg.RatchetKey...)
		sp.RootKey = nextRoot
		sp.pendingDhRatchet = true
	}
	sp.RecvCk = workingCk
	sp.RecvNonce = nonce + 1
	if len(pending) > 0 {
		if sp.SkippedMessages == nil {
			sp.SkippedMessages = make(map[string][]byte, len(pending))
		}
		for key, value := range pending {
			sp.SkippedMessages[key] = value
		}
	}
	return msg.SenderID, plaintext, nil
}

// DecryptWithKey performs AEAD decryption using a derived message key.
func (sp *SecurePeer) DecryptWithKey(mk []byte, n int, ciphertext []byte, dhPub []byte) ([]byte, error) {
	cipher, err := chacha20poly1305.NewX(mk)
	if err != nil {
		return nil, err
	}

	nonceBytes := IntToBytes(n, 24)

	aad := make([]byte, 0, len(dhPub)+8)
	aad = append(aad, dhPub...)
	aad = append(aad, IntToBytes(n, 8)...)

	plaintext, err := cipher.Open(nil, nonceBytes, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("ciphertext tampered or invalid AEAD")
	}

	return plaintext, nil
}
