package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/erfanheydarzade/nanopack"
)

const (
	frContentType = "application/x-nanopack"
	frRegister    = "/fr/v1/register"
	frResolve     = "/fr/v1/resolve"
	frSend        = "/fr/v1/send"
	frReceive     = "/fr/v1/receive"
	frCreate      = "/fr/v1/xfer/create"
	frPut         = "/fr/v1/xfer/put"
	frResume      = "/fr/v1/xfer/resume"
	frGet         = "/fr/v1/xfer/get"
	frComplete    = "/fr/v1/xfer/complete"
	frCancel      = "/fr/v1/xfer/cancel"
)

type frMailbox struct {
	readSecret []byte
	shardURL   string
	routerURL  string
}

type frTransfer struct {
	mailboxID  []byte
	shardURL   string
	chunkCount uint32
}

// FileRelayHTTPTransport speaks the FileRelay HTTP/NanoPack protocol directly.
// On GOOS=js/wasm, net/http is backed by the browser Fetch API. No loopback
// queue, native process, private-key export, or JS-specific transport ABI is
// involved.
type FileRelayHTTPTransport struct {
	manifest *Manifest
	client   *http.Client
	courier  ed25519.PrivateKey

	mu        sync.RWMutex
	started   bool
	routerURL string
	mailboxes map[string]*frMailbox
	transfers map[string]*frTransfer
	scoped    map[string]ed25519.PrivateKey
	limits    map[string]frLimitsEntry // by relay origin
}

// NewFileRelayHTTPTransport creates the first-party HTTP transport. config is
// an optional JSON object containing router_url. A router can also be supplied
// at registration time.
func NewFileRelayHTTPTransport(m *Manifest, config []byte) (*FileRelayHTTPTransport, error) {
	if m == nil || m.ID != "filerelay" {
		return nil, fmt.Errorf("filerelay: manifest id must be filerelay")
	}
	if !m.HasCapability("message") || !m.HasCapability("binary-transfer") {
		return nil, fmt.Errorf("filerelay: manifest must declare message and binary-transfer")
	}
	hasNetworkPermission := false
	for _, permission := range m.Permissions {
		if permission == "network" {
			hasNetworkPermission = true
			break
		}
	}
	if !hasNetworkPermission {
		return nil, fmt.Errorf("filerelay: manifest must explicitly declare the network permission")
	}
	var routerURL string
	if len(bytes.TrimSpace(config)) != 0 {
		var cfg map[string]any
		if err := json.Unmarshal(config, &cfg); err != nil {
			return nil, fmt.Errorf("filerelay: invalid config: %w", err)
		}
		if value, ok := cfg["router_url"].(string); ok {
			routerURL = strings.TrimSpace(value)
		}
	}
	_, courier, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("filerelay: create courier identity: %w", err)
	}
	return &FileRelayHTTPTransport{
		manifest:  m,
		client:    &http.Client{Timeout: 30 * time.Second},
		courier:   courier,
		routerURL: routerURL,
		mailboxes: make(map[string]*frMailbox),
		transfers: make(map[string]*frTransfer),
		scoped:    make(map[string]ed25519.PrivateKey),
		limits:    make(map[string]frLimitsEntry),
	}, nil
}

func (t *FileRelayHTTPTransport) ID() string { return t.manifest.ID }

func (t *FileRelayHTTPTransport) Capabilities() []string {
	return append([]string(nil), t.manifest.Capabilities...)
}

func (t *FileRelayHTTPTransport) Start(context.Context) error {
	t.mu.Lock()
	t.started = true
	t.mu.Unlock()
	return nil
}

func (t *FileRelayHTTPTransport) Stop(context.Context) error {
	t.mu.Lock()
	t.started = false
	t.mu.Unlock()
	return nil
}

func (t *FileRelayHTTPTransport) Status(context.Context) (bool, string, error) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.started {
		return true, "FileRelay HTTP transport", nil
	}
	return false, "stopped", nil
}

func (t *FileRelayHTTPTransport) requireStarted() error {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if !t.started {
		return &RPCError{Code: ErrNotReady, Detail: "FileRelay transport not started"}
	}
	return nil
}

// FileRelayCanonicalRegister is the exact byte string signed by NexTalk core
// when registering its actual Ed25519 identity with FileRelay.
func FileRelayCanonicalRegister(pub []byte, timestamp uint64, nonce []byte) []byte {
	out := append([]byte("FR1/REGISTER\x00"), pub...)
	out = append(out, putU64(timestamp)...)
	return append(out, nonce...)
}

func frCanonicalSend(pub, mailbox []byte, timestamp uint64, nonce, envelope []byte) []byte {
	h := sha256.Sum256(envelope)
	out := append([]byte("FR1/MSG-SEND\x00"), pub...)
	out = append(out, mailbox...)
	out = append(out, putU64(timestamp)...)
	out = append(out, nonce...)
	return append(out, h[:]...)
}

func frCanonicalCreate(pub, mailbox []byte, total uint64, chunkSize, chunkCount uint32, timestamp uint64, nonce, manifest []byte) []byte {
	h := sha256.Sum256(manifest)
	out := append([]byte("FR1/XFER-CREATE\x00"), pub...)
	if len(mailbox) == 16 {
		out = append(out, mailbox...)
	} else {
		out = append(out, make([]byte, 16)...)
	}
	out = append(out, putU64(total)...)
	out = append(out, putU32(chunkSize)...)
	out = append(out, putU32(chunkCount)...)
	out = append(out, putU64(timestamp)...)
	out = append(out, nonce...)
	return append(out, h[:]...)
}

func frCanonicalComplete(pub, transferID, manifestHash []byte, timestamp uint64, nonce []byte) []byte {
	out := append([]byte("FR1/XFER-COMPLETE\x00"), pub...)
	out = append(out, transferID...)
	out = append(out, manifestHash...)
	out = append(out, putU64(timestamp)...)
	return append(out, nonce...)
}

func frJoinURL(base, route string) string {
	base = strings.TrimRight(strings.TrimSpace(base), "/")
	if !strings.HasPrefix(route, "/") {
		route = "/" + route
	}
	const prefix = "/fr/v1"
	if strings.HasSuffix(base, prefix) && (route == prefix || strings.HasPrefix(route, prefix+"/")) {
		return base + strings.TrimPrefix(route, prefix)
	}
	return base + route
}

func frDecodeFields(body []byte) (map[int][]byte, error) {
	fields, err := nanopack.DecodeID(body)
	if err != nil {
		return nil, err
	}
	out := make(map[int][]byte, len(fields))
	for _, field := range fields {
		out[int(field.ID)] = append([]byte(nil), field.Data...)
	}
	return out, nil
}

func frFieldU32(fields map[int][]byte, id int) (uint32, error) {
	return getU32(fields[id])
}

func frFieldU64(fields map[int][]byte, id int) (uint64, error) {
	return getU64(fields[id])
}

func frProtocolError(status int, body []byte) error {
	fields, err := frDecodeFields(body)
	if err == nil {
		code, codeErr := frFieldU32(fields, 1)
		if codeErr == nil {
			detail := string(fields[2])
			if detail == "" {
				detail = "request rejected"
			}
			return fmt.Errorf("FileRelay error %d: %s", code, detail)
		}
	}
	return fmt.Errorf("FileRelay HTTP %d", status)
}

func (t *FileRelayHTTPTransport) postBinary(ctx context.Context, base, route string, schemaID uint8, body []byte) ([]byte, error) {
	if strings.TrimSpace(base) == "" {
		return nil, fmt.Errorf("filerelay: no router or shard URL")
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, frJoinURL(base, route), bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("filerelay: build request: %w", err)
	}
	req.Header.Set("Content-Type", frContentType)
	req.Header.Set("X-FileRelay-Schema", strconv.Itoa(int(schemaID)))
	t.annotateLimits(req)
	resp, err := t.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("filerelay: POST %s: %w", route, err)
	}
	defer resp.Body.Close()
	t.learnLimits(req, resp)
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, fmt.Errorf("filerelay: read %s response: %w", route, err)
	}
	if resp.StatusCode != http.StatusOK {
		return nil, frProtocolError(resp.StatusCode, raw)
	}
	return raw, nil
}

func (t *FileRelayHTTPTransport) effectiveRouter(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	if t.routerURL != "" {
		return t.routerURL
	}
	for _, mailbox := range t.mailboxes {
		if mailbox.routerURL != "" {
			return mailbox.routerURL
		}
	}
	return ""
}

// IdentityRegister posts the identity proof signed inside NexTalk core. The
// identity private key is never passed to this transport or to FileRelay.
func (t *FileRelayHTTPTransport) IdentityRegister(ctx context.Context, pubkey []byte, timestamp uint64, nonce, signature []byte, routerURL string) ([]byte, []byte, string, string, error) {
	if err := t.requireStarted(); err != nil {
		return nil, nil, "", "", err
	}
	if len(pubkey) != ed25519.PublicKeySize || len(nonce) != 16 || len(signature) != ed25519.SignatureSize {
		return nil, nil, "", "", fmt.Errorf("filerelay: invalid identity registration proof")
	}
	if !ed25519.Verify(ed25519.PublicKey(pubkey), FileRelayCanonicalRegister(pubkey, timestamp, nonce), signature) {
		return nil, nil, "", "", fmt.Errorf("filerelay: identity registration signature does not match public key")
	}
	routerURL = t.effectiveRouter(routerURL)
	if routerURL == "" {
		return nil, nil, "", "", fmt.Errorf("filerelay: router_url required")
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, pubkey)
	enc.AddID(2, putU64(timestamp))
	enc.AddID(3, nonce)
	enc.AddID(4, signature)
	body, err := enc.Bytes()
	if err != nil {
		return nil, nil, "", "", err
	}
	raw, err := t.postBinary(ctx, routerURL, frRegister, 52, body)
	if err != nil {
		return nil, nil, "", "", fmt.Errorf("identity register: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return nil, nil, "", "", fmt.Errorf("filerelay: decode register response: %w", err)
	}
	mailboxID, secret, shardURL := fields[1], fields[2], string(fields[3])
	if len(mailboxID) != 16 || len(secret) != 32 || shardURL == "" {
		return nil, nil, "", "", fmt.Errorf("filerelay: incomplete identity registration response")
	}
	t.mu.Lock()
	t.routerURL = routerURL
	t.mu.Unlock()
	return mailboxID, secret, shardURL, routerURL, nil
}

// XferRegister creates an additional scoped mailbox. The scoped private key is
// held only in this transport instance; identity registration should be used
// for the primary NexTalk mailbox.
func (t *FileRelayHTTPTransport) XferRegister(ctx context.Context, userTag, routerURL string) ([]byte, []byte, string, string, error) {
	if userTag == "" || len(userTag) > 64 {
		return nil, nil, "", "", fmt.Errorf("filerelay: invalid user tag")
	}
	for _, r := range userTag {
		if !(r >= 'a' && r <= 'z') && !(r >= '0' && r <= '9') && r != '-' {
			return nil, nil, "", "", fmt.Errorf("filerelay: invalid user tag")
		}
	}
	t.mu.Lock()
	key := t.scoped[userTag]
	if key == nil {
		_, generated, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.mu.Unlock()
			return nil, nil, "", "", err
		}
		key = generated
		t.scoped[userTag] = key
	}
	t.mu.Unlock()
	pub := key.Public().(ed25519.PublicKey)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, nil, "", "", err
	}
	ts := uint64(time.Now().UnixMilli())
	sig := ed25519.Sign(key, FileRelayCanonicalRegister(pub, ts, nonce[:]))
	return t.IdentityRegister(ctx, pub, ts, nonce[:], sig, routerURL)
}

func (t *FileRelayHTTPTransport) XferResolve(ctx context.Context, recipientPub []byte, routerURL string) ([]byte, string, error) {
	if err := t.requireStarted(); err != nil {
		return nil, "", err
	}
	if len(recipientPub) != ed25519.PublicKeySize {
		return nil, "", fmt.Errorf("filerelay: recipient public key must be 32 bytes")
	}
	routerURL = t.effectiveRouter(routerURL)
	if routerURL == "" {
		return nil, "", fmt.Errorf("filerelay: router_url required for resolve")
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, recipientPub)
	body, err := enc.Bytes()
	if err != nil {
		return nil, "", err
	}
	raw, err := t.postBinary(ctx, routerURL, frResolve, 54, body)
	if err != nil {
		return nil, "", fmt.Errorf("resolve: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return nil, "", err
	}
	mailboxID, shardURL := fields[1], string(fields[2])
	if len(mailboxID) != 16 || shardURL == "" {
		return nil, "", fmt.Errorf("filerelay: incomplete resolve response")
	}
	t.mu.Lock()
	t.routerURL = routerURL
	t.mu.Unlock()
	return mailboxID, shardURL, nil
}

func (t *FileRelayHTTPTransport) AttachMailbox(ctx context.Context, mailboxID, readSecret []byte, shardURL, routerURL string) error {
	if err := t.requireStarted(); err != nil {
		return err
	}
	if len(mailboxID) != 16 || len(readSecret) != 32 || strings.TrimSpace(shardURL) == "" {
		return &RPCError{Code: ErrInvalid, Detail: "bad FileRelay mailbox attachment"}
	}
	key := string(mailboxID)
	t.mu.Lock()
	t.mailboxes[key] = &frMailbox{
		readSecret: append([]byte(nil), readSecret...),
		shardURL:   strings.TrimSpace(shardURL),
		routerURL:  strings.TrimSpace(routerURL),
	}
	if t.routerURL == "" && strings.TrimSpace(routerURL) != "" {
		t.routerURL = strings.TrimSpace(routerURL)
	}
	t.mu.Unlock()
	return nil
}

func (t *FileRelayHTTPTransport) DetachMailbox(ctx context.Context, mailboxID []byte) error {
	if len(mailboxID) != 16 {
		return &RPCError{Code: ErrInvalid, Detail: "bad FileRelay mailbox id"}
	}
	t.mu.Lock()
	delete(t.mailboxes, string(mailboxID))
	t.mu.Unlock()
	return nil
}

func (t *FileRelayHTTPTransport) PollFrames(ctx context.Context, limit int, mailboxID []byte) ([][]byte, error) {
	if err := t.requireStarted(); err != nil {
		return nil, err
	}
	if limit <= 0 || limit > 32 {
		limit = 32
	}
	t.mu.RLock()
	var targets []struct {
		id []byte
		mb *frMailbox
	}
	if len(mailboxID) == 16 {
		if mb := t.mailboxes[string(mailboxID)]; mb != nil {
			targets = append(targets, struct {
				id []byte
				mb *frMailbox
			}{append([]byte(nil), mailboxID...), mb})
		}
	} else {
		keys := make([]string, 0, len(t.mailboxes))
		for key := range t.mailboxes {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		for _, key := range keys {
			targets = append(targets, struct {
				id []byte
				mb *frMailbox
			}{[]byte(key), t.mailboxes[key]})
		}
	}
	t.mu.RUnlock()
	if len(targets) == 0 {
		return nil, fmt.Errorf("filerelay: mailbox is not attached")
	}
	var frames [][]byte
	for _, target := range targets {
		if len(frames) >= limit {
			break
		}
		got, err := t.fetchBatch(ctx, target.mb.shardURL, target.id, target.mb.readSecret, limit-len(frames))
		if err != nil {
			return nil, err
		}
		frames = append(frames, got...)
	}
	return frames, nil
}

func (t *FileRelayHTTPTransport) fetchBatch(ctx context.Context, shardURL string, mailboxID, readSecret []byte, limit int) ([][]byte, error) {
	if limit <= 0 || limit > 32 {
		limit = 32
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, mailboxID)
	enc.AddID(2, readSecret)
	enc.AddID(3, []byte{byte(limit)})
	enc.AddID(4, []byte{0})
	body, err := enc.Bytes()
	if err != nil {
		return nil, err
	}
	raw, err := t.postBinary(ctx, shardURL, frReceive, 59, body)
	if err != nil {
		return nil, fmt.Errorf("receive: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return nil, fmt.Errorf("filerelay: decode receive response: %w", err)
	}
	count, err := frFieldU32(fields, 1)
	if err != nil {
		return nil, err
	}
	if count > 32 || len(fields[2]) != int(count)*16 {
		return nil, fmt.Errorf("filerelay: malformed receive batch")
	}
	payloads := fields[3]
	pos := 0
	out := make([][]byte, 0, count)
	for i := uint32(0); i < count; i++ {
		if pos+4 > len(payloads) {
			return nil, fmt.Errorf("filerelay: truncated receive payload list")
		}
		n := int(binary.BigEndian.Uint32(payloads[pos : pos+4]))
		pos += 4
		if n <= 0 || n > 32*1024 || pos+n > len(payloads) {
			return nil, fmt.Errorf("filerelay: receive frame out of bounds")
		}
		out = append(out, append([]byte(nil), payloads[pos:pos+n]...))
		pos += n
	}
	if pos != len(payloads) {
		return nil, fmt.Errorf("filerelay: trailing bytes in receive payload list")
	}
	return out, nil
}

func (t *FileRelayHTTPTransport) SendFrame(ctx context.Context, frame Frame, to RouteHint) error {
	if err := t.requireStarted(); err != nil {
		return err
	}
	if len(frame) == 0 || len(frame) > MaxFrameBytes {
		return &RPCError{Code: ErrInvalid, Detail: "FileRelay frame out of bounds"}
	}
	var mailboxID []byte
	var shardURL string
	if len(to.MailboxID) == 16 && strings.TrimSpace(to.ShardURL) != "" {
		mailboxID = append([]byte(nil), to.MailboxID...)
		shardURL = strings.TrimSpace(to.ShardURL)
	} else {
		if len(to.RecipientPub) != 32 {
			return fmt.Errorf("filerelay: recipient_pub or mailbox+shard required")
		}
		var err error
		mailboxID, shardURL, err = t.XferResolve(ctx, to.RecipientPub, "")
		if err != nil {
			return err
		}
	}
	if len(frame) > 32*1024 {
		return fmt.Errorf("filerelay: frame exceeds FileRelay message limit")
	}
	if l, ok := t.RelayLimits(shardURL); ok && len(frame) > l.MaxMessageBytes {
		return &RPCError{Code: ErrInvalid, Detail: fmt.Sprintf("frame exceeds relay message limit (%d bytes)", l.MaxMessageBytes)}
	}
	pub := t.courier.Public().(ed25519.PublicKey)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	ts := uint64(time.Now().UnixMilli())
	var mid [16]byte
	copy(mid[:], mailboxID)
	var sender [32]byte
	copy(sender[:], pub)
	sig := ed25519.Sign(t.courier, frCanonicalSend(sender[:], mid[:], ts, nonce[:], frame))
	enc := &nanopack.Encoder{}
	enc.AddID(1, mailboxID)
	enc.AddID(2, frame)
	enc.AddID(3, pub)
	enc.AddID(4, putU64(ts))
	enc.AddID(5, nonce[:])
	enc.AddID(6, sig)
	enc.AddID(7, putU32(uint32(14*24*60*60)))
	enc.AddID(8, []byte{1})
	body, err := enc.Bytes()
	if err != nil {
		return err
	}
	if _, err := t.postBinary(ctx, shardURL, frSend, 57, body); err != nil {
		return fmt.Errorf("send: %w", err)
	}
	return nil
}

func (t *FileRelayHTTPTransport) transfer(transferID []byte) (*frTransfer, error) {
	if len(transferID) != 16 {
		return nil, fmt.Errorf("filerelay: transfer id must be 16 bytes")
	}
	t.mu.RLock()
	bind := t.transfers[hex.EncodeToString(transferID)]
	t.mu.RUnlock()
	if bind == nil {
		return nil, fmt.Errorf("filerelay: unknown transfer; create it in this transport session or use a download ticket")
	}
	return bind, nil
}

func (t *FileRelayHTTPTransport) XferCreate(ctx context.Context, total uint64, chunkSize, chunkCount uint32, manifest, mailboxID, recipientPub []byte, shardURL string) (*XferCreated, error) {
	if err := t.requireStarted(); err != nil {
		return nil, err
	}
	if total == 0 || chunkSize == 0 || chunkCount == 0 || len(manifest) > 4096 {
		return nil, fmt.Errorf("filerelay: invalid transfer dimensions or manifest")
	}
	if uint64((total+uint64(chunkSize)-1)/uint64(chunkSize)) != uint64(chunkCount) {
		return nil, fmt.Errorf("filerelay: chunk_count does not match total size")
	}
	if len(mailboxID) != 16 || strings.TrimSpace(shardURL) == "" {
		if len(recipientPub) != 32 {
			return nil, fmt.Errorf("filerelay: mailbox+shard or recipient public key required")
		}
		var err error
		mailboxID, shardURL, err = t.XferResolve(ctx, recipientPub, "")
		if err != nil {
			return nil, err
		}
	}
	if l, ok := t.RelayLimits(shardURL); ok && (total > uint64(l.MaxFileBytes) || int(chunkSize) > l.MaxChunkBytes) {
		return nil, &RPCError{Code: ErrInvalid, Detail: fmt.Sprintf("relay limits: file %d bytes, chunk %d bytes", l.MaxFileBytes, l.MaxChunkBytes)}
	}
	pub := t.courier.Public().(ed25519.PublicKey)
	var sender [32]byte
	var mailbox [16]byte
	copy(sender[:], pub)
	copy(mailbox[:], mailboxID)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	ts := uint64(time.Now().UnixMilli())
	sig := ed25519.Sign(t.courier, frCanonicalCreate(sender[:], mailbox[:], total, chunkSize, chunkCount, ts, nonce[:], manifest))
	enc := &nanopack.Encoder{}
	enc.AddID(1, mailboxID)
	enc.AddID(2, putU64(total))
	enc.AddID(3, putU32(chunkSize))
	enc.AddID(4, putU32(chunkCount))
	enc.AddID(5, manifest)
	enc.AddID(6, pub)
	enc.AddID(7, putU64(ts))
	enc.AddID(8, nonce[:])
	enc.AddID(9, sig)
	body, err := enc.Bytes()
	if err != nil {
		return nil, err
	}
	raw, err := t.postBinary(ctx, shardURL, frCreate, 63, body)
	if err != nil {
		return nil, fmt.Errorf("xfer-create: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return nil, err
	}
	expires, err := frFieldU64(fields, 2)
	if err != nil {
		return nil, err
	}
	transferID := fields[1]
	downloadSecret := fields[4]
	if len(transferID) != 16 || len(downloadSecret) != 32 {
		return nil, fmt.Errorf("filerelay: incomplete transfer-create response")
	}
	t.mu.Lock()
	t.transfers[hex.EncodeToString(transferID)] = &frTransfer{
		mailboxID: append([]byte(nil), mailboxID...), shardURL: shardURL, chunkCount: chunkCount,
	}
	t.mu.Unlock()
	return &XferCreated{TransferID: transferID, Expires: expires, DownloadSecret: downloadSecret, ShardURL: shardURL}, nil
}

func (t *FileRelayHTTPTransport) XferPut(ctx context.Context, transferID []byte, index uint32, payload, hash []byte, offset uint64) (uint32, error) {
	if err := t.requireStarted(); err != nil {
		return 0, err
	}
	bind, err := t.transfer(transferID)
	if err != nil {
		return 0, err
	}
	if len(hash) != 32 {
		return 0, fmt.Errorf("filerelay: chunk hash must be 32 bytes")
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, transferID)
	enc.AddID(2, putU32(index))
	enc.AddID(3, payload)
	enc.AddID(4, hash)
	enc.AddID(5, putU64(offset))
	body, err := enc.Bytes()
	if err != nil {
		return 0, err
	}
	raw, err := t.postBinary(ctx, bind.shardURL, frPut, 65, body)
	if err != nil {
		return 0, fmt.Errorf("xfer-put: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return 0, err
	}
	return frFieldU32(fields, 2)
}

func (t *FileRelayHTTPTransport) xferResume(ctx context.Context, transferID, mailboxID, readSecret, ticket []byte, shardURL string) (uint32, uint32, [][2]uint32, error) {
	if len(ticket) == 32 {
		if shardURL == "" {
			return 0, 0, nil, fmt.Errorf("filerelay: shard_url required for download ticket")
		}
	} else {
		bind, err := t.transfer(transferID)
		if err != nil {
			return 0, 0, nil, err
		}
		if len(mailboxID) != 16 || len(readSecret) != 32 || !bytes.Equal(mailboxID, bind.mailboxID) {
			return 0, 0, nil, fmt.Errorf("filerelay: mailbox credentials do not match transfer")
		}
		shardURL = bind.shardURL
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, transferID)
	if len(ticket) == 32 {
		enc.AddID(4, ticket)
	} else {
		enc.AddID(2, mailboxID)
		enc.AddID(3, readSecret)
	}
	body, err := enc.Bytes()
	if err != nil {
		return 0, 0, nil, err
	}
	raw, err := t.postBinary(ctx, shardURL, frResume, 69, body)
	if err != nil {
		return 0, 0, nil, fmt.Errorf("xfer-resume: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return 0, 0, nil, err
	}
	count, err := frFieldU32(fields, 2)
	if err != nil {
		return 0, 0, nil, err
	}
	highest, err := frFieldU32(fields, 3)
	if err != nil {
		return 0, 0, nil, err
	}
	if len(fields[4]) != 1 {
		return 0, 0, nil, fmt.Errorf("filerelay: missing or invalid resume encoding")
	}
	var missing [][2]uint32
	switch fields[4][0] {
	case 0: // ResumeBitmap: one bit per chunk, 1 means present.
		missing, err = frMissingFromBitmap(fields[5], count)
	case 1: // ResumeRanges: flat [start,count] BE32 pairs.
		missing, err = decodeRanges(fields[6])
	default:
		return 0, 0, nil, fmt.Errorf("filerelay: unsupported resume encoding %d", fields[4][0])
	}
	if err != nil {
		return 0, 0, nil, err
	}
	return count, highest, missing, nil
}

// frMissingFromBitmap translates FileRelay's small-transfer bitmap (bit=1
// means a chunk is present) into the missing-range representation expected by
// NexTalk's FileTransport API.
func frMissingFromBitmap(bitmap []byte, count uint32) ([][2]uint32, error) {
	wantBytes := int((count + 7) / 8)
	if count == 0 || count > 1<<14 || len(bitmap) != wantBytes {
		return nil, fmt.Errorf("filerelay: invalid resume bitmap length")
	}
	var ranges [][2]uint32
	for i := uint32(0); i < count; {
		if bitmap[i/8]&(1<<(i%8)) != 0 {
			i++
			continue
		}
		start := i
		for i < count && bitmap[i/8]&(1<<(i%8)) == 0 {
			i++
		}
		ranges = append(ranges, [2]uint32{start, i - start})
	}
	return ranges, nil
}

func (t *FileRelayHTTPTransport) XferResume(ctx context.Context, transferID, mailboxID, readSecret []byte) (uint32, uint32, [][2]uint32, error) {
	if err := t.requireStarted(); err != nil {
		return 0, 0, nil, err
	}
	return t.xferResume(ctx, transferID, mailboxID, readSecret, nil, "")
}

func (t *FileRelayHTTPTransport) XferResumeByTicket(ctx context.Context, transferID, ticket []byte, shardURL string) (uint32, uint32, [][2]uint32, error) {
	if err := t.requireStarted(); err != nil {
		return 0, 0, nil, err
	}
	return t.xferResume(ctx, transferID, nil, nil, ticket, shardURL)
}

func (t *FileRelayHTTPTransport) xferGet(ctx context.Context, transferID []byte, index uint32, mailboxID, readSecret, ticket []byte, shardURL string) ([]byte, []byte, error) {
	if len(ticket) == 32 {
		if shardURL == "" {
			return nil, nil, fmt.Errorf("filerelay: shard_url required for download ticket")
		}
	} else {
		bind, err := t.transfer(transferID)
		if err != nil {
			return nil, nil, err
		}
		if len(mailboxID) != 16 || len(readSecret) != 32 || !bytes.Equal(mailboxID, bind.mailboxID) {
			return nil, nil, fmt.Errorf("filerelay: mailbox credentials do not match transfer")
		}
		shardURL = bind.shardURL
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, transferID)
	enc.AddID(2, putU32(index))
	enc.AddID(3, putU32(1))
	if len(ticket) == 32 {
		enc.AddID(6, ticket)
	} else {
		enc.AddID(4, mailboxID)
		enc.AddID(5, readSecret)
	}
	body, err := enc.Bytes()
	if err != nil {
		return nil, nil, err
	}
	raw, err := t.postBinary(ctx, shardURL, frGet, 67, body)
	if err != nil {
		return nil, nil, fmt.Errorf("xfer-get: %w", err)
	}
	fields, err := frDecodeFields(raw)
	if err != nil {
		return nil, nil, err
	}
	payload, hash := fields[3], fields[4]
	if len(payload) == 0 || len(hash) != 32 {
		return nil, nil, fmt.Errorf("filerelay: malformed chunk response")
	}
	sum := sha256.Sum256(payload)
	if !bytes.Equal(sum[:], hash) {
		return nil, nil, fmt.Errorf("filerelay: downloaded chunk hash mismatch")
	}
	return payload, hash, nil
}

func (t *FileRelayHTTPTransport) XferGet(ctx context.Context, transferID []byte, index uint32, mailboxID, readSecret []byte) ([]byte, []byte, error) {
	if err := t.requireStarted(); err != nil {
		return nil, nil, err
	}
	return t.xferGet(ctx, transferID, index, mailboxID, readSecret, nil, "")
}

func (t *FileRelayHTTPTransport) XferGetByTicket(ctx context.Context, transferID []byte, index uint32, ticket []byte, shardURL string) ([]byte, []byte, error) {
	if err := t.requireStarted(); err != nil {
		return nil, nil, err
	}
	return t.xferGet(ctx, transferID, index, nil, nil, ticket, shardURL)
}

func (t *FileRelayHTTPTransport) XferComplete(ctx context.Context, transferID, manifestHash []byte) error {
	if err := t.requireStarted(); err != nil {
		return err
	}
	bind, err := t.transfer(transferID)
	if err != nil {
		return err
	}
	if len(manifestHash) != 32 {
		return fmt.Errorf("filerelay: manifest hash must be 32 bytes")
	}
	pub := t.courier.Public().(ed25519.PublicKey)
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return err
	}
	ts := uint64(time.Now().UnixMilli())
	sig := ed25519.Sign(t.courier, frCanonicalComplete(pub, transferID, manifestHash, ts, nonce[:]))
	enc := &nanopack.Encoder{}
	enc.AddID(1, transferID)
	enc.AddID(2, manifestHash)
	enc.AddID(3, nil)
	enc.AddID(4, pub)
	enc.AddID(5, putU64(ts))
	enc.AddID(6, nonce[:])
	enc.AddID(7, sig)
	body, err := enc.Bytes()
	if err != nil {
		return err
	}
	if _, err := t.postBinary(ctx, bind.shardURL, frComplete, 71, body); err != nil {
		return fmt.Errorf("xfer-complete: %w", err)
	}
	return nil
}

func (t *FileRelayHTTPTransport) XferCancel(ctx context.Context, transferID, mailboxID, readSecret []byte) error {
	if err := t.requireStarted(); err != nil {
		return err
	}
	bind, err := t.transfer(transferID)
	if err != nil {
		return err
	}
	if len(mailboxID) != 16 || len(readSecret) != 32 || !bytes.Equal(mailboxID, bind.mailboxID) {
		return fmt.Errorf("filerelay: mailbox credentials do not match transfer")
	}
	enc := &nanopack.Encoder{}
	enc.AddID(1, transferID)
	enc.AddID(2, mailboxID)
	enc.AddID(3, []byte{0})
	enc.AddID(4, readSecret)
	body, err := enc.Bytes()
	if err != nil {
		return err
	}
	if _, err := t.postBinary(ctx, bind.shardURL, frCancel, 73, body); err != nil {
		return fmt.Errorf("xfer-cancel: %w", err)
	}
	return nil
}

var _ FrameTransport = (*FileRelayHTTPTransport)(nil)
var _ FileTransport = (*FileRelayHTTPTransport)(nil)
