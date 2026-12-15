package transport

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/erfanheydarzade/nanopack"
)

type frTestFieldValue struct {
	id   uint8
	data []byte
}

func frTestEncode(t *testing.T, fields ...frTestFieldValue) []byte {
	t.Helper()
	enc := &nanopack.Encoder{}
	for _, field := range fields {
		enc.AddID(field.id, field.data)
	}
	out, err := enc.Bytes()
	if err != nil {
		t.Errorf("encode test NanoPack: %v", err)
	}
	return out
}

func frTestField(id uint8, data []byte) frTestFieldValue {
	return frTestFieldValue{id: id, data: data}
}

func TestFileRelayHTTPIdentityMessageAndReceive(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	mailbox := bytes.Repeat([]byte{0x11}, 16)
	secret := bytes.Repeat([]byte{0x22}, 32)
	messageID := bytes.Repeat([]byte{0x33}, 16)
	frame := []byte{3, 0x41, 0x42, 0x43}
	var gotRegister, gotSend, gotReceive bool

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.Header.Get("Content-Type") != frContentType {
			t.Errorf("unexpected request method/content-type: %s %q", r.Method, r.Header.Get("Content-Type"))
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		wantSchemas := map[string]string{
			frRegister: "52", frSend: "57", frReceive: "59",
		}
		if want := wantSchemas[r.URL.Path]; want != "" && r.Header.Get("X-FileRelay-Schema") != want {
			t.Errorf("%s schema header = %q, want %q", r.URL.Path, r.Header.Get("X-FileRelay-Schema"), want)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		fields, err := frDecodeFields(body)
		if err != nil {
			t.Errorf("decode request: %v", err)
			http.Error(w, "bad nanopack", http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case frRegister:
			gotRegister = true
			ts, err := getU64(fields[2])
			if err != nil {
				t.Errorf("register timestamp: %v", err)
				return
			}
			if !ed25519.Verify(ed25519.PublicKey(fields[1]), FileRelayCanonicalRegister(fields[1], ts, fields[3]), fields[4]) {
				t.Error("register signature is invalid")
				http.Error(w, "bad signature", http.StatusForbidden)
				return
			}
			resp := frTestEncode(t,
				frTestField(1, mailbox),
				frTestField(2, secret),
				frTestField(3, []byte(server.URL)),
			)
			_, _ = w.Write(resp)
		case frSend:
			gotSend = true
			ts, err := getU64(fields[4])
			if err != nil {
				t.Errorf("send timestamp: %v", err)
				return
			}
			if !bytes.Equal(fields[1], mailbox) || !bytes.Equal(fields[2], frame) {
				t.Error("send mailbox or opaque frame does not match")
			}
			if !ed25519.Verify(ed25519.PublicKey(fields[3]), frCanonicalSend(fields[3], mailbox, ts, fields[5], frame), fields[6]) {
				t.Error("send signature is invalid")
				http.Error(w, "bad signature", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		case frReceive:
			gotReceive = true
			if !bytes.Equal(fields[1], mailbox) || !bytes.Equal(fields[2], secret) {
				t.Error("receive did not carry the attached mailbox bearer")
			}
			payloads := append(putU32(uint32(len(frame))), frame...)
			resp := frTestEncode(t,
				frTestField(1, putU32(1)),
				frTestField(2, messageID),
				frTestField(3, payloads),
				frTestField(4, []byte{1}),
			)
			_, _ = w.Write(resp)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	manifest := &Manifest{
		ID: "filerelay", Name: "FileRelay", Version: "2.0.0",
		APIVersion: "1", Entry: "filerelay.wasm",
		Capabilities: []string{"message", "binary-transfer"},
		Permissions:  []string{"network"},
	}
	tr, err := NewFileRelayHTTPTransport(manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer tr.Stop(context.Background())

	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		t.Fatal(err)
	}
	ts := uint64(time.Now().UnixMilli())
	signature := ed25519.Sign(priv, FileRelayCanonicalRegister(pub, ts, nonce[:]))
	gotMailbox, gotSecret, shardURL, routerURL, err := tr.IdentityRegister(
		context.Background(), pub, ts, nonce[:], signature, server.URL,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(gotMailbox, mailbox) || !bytes.Equal(gotSecret, secret) || shardURL != server.URL || routerURL != server.URL {
		t.Fatalf("unexpected registration: mailbox=%x secret=%x shard=%q router=%q", gotMailbox, gotSecret, shardURL, routerURL)
	}
	if err := tr.AttachMailbox(context.Background(), gotMailbox, gotSecret, shardURL, routerURL); err != nil {
		t.Fatal(err)
	}
	if err := tr.SendFrame(context.Background(), frame, RouteHint{MailboxID: mailbox, ShardURL: server.URL}); err != nil {
		t.Fatal(err)
	}
	frames, err := tr.PollFrames(context.Background(), 10, mailbox)
	if err != nil {
		t.Fatal(err)
	}
	if len(frames) != 1 || !bytes.Equal(frames[0], frame) {
		t.Fatalf("poll frames = %x, want [%x]", frames, frame)
	}
	if !gotRegister || !gotSend || !gotReceive {
		t.Fatalf("request coverage: register=%v send=%v receive=%v", gotRegister, gotSend, gotReceive)
	}
}

func TestFileRelayHTTPTransferTicketFlow(t *testing.T) {
	chunk := []byte("encrypted-file-chunk")
	chunkHash := sha256.Sum256(chunk)
	transferID := bytes.Repeat([]byte{0x44}, 16)
	downloadTicket := bytes.Repeat([]byte{0x55}, 32)
	mailbox := bytes.Repeat([]byte{0x66}, 16)
	var created, put, resumed, fetched, completed bool

	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		wantSchemas := map[string]string{
			frCreate: "63", frPut: "65", frResume: "69", frGet: "67", frComplete: "71",
		}
		if want := wantSchemas[r.URL.Path]; want != "" && r.Header.Get("X-FileRelay-Schema") != want {
			t.Errorf("%s schema header = %q, want %q", r.URL.Path, r.Header.Get("X-FileRelay-Schema"), want)
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read request body: %v", err)
			return
		}
		fields, err := frDecodeFields(body)
		if err != nil {
			t.Errorf("decode request: %v", err)
			return
		}
		switch r.URL.Path {
		case frCreate:
			created = true
			ts, err := getU64(fields[7])
			if err != nil {
				t.Errorf("create timestamp: %v", err)
				return
			}
			if !ed25519.Verify(ed25519.PublicKey(fields[6]), frCanonicalCreate(fields[6], mailbox, 20, 32, 1, ts, fields[8], fields[5]), fields[9]) {
				t.Error("xfer-create signature is invalid")
				http.Error(w, "bad signature", http.StatusForbidden)
				return
			}
			resp := frTestEncode(t,
				frTestField(1, transferID),
				frTestField(2, putU64(uint64(time.Now().Add(time.Hour).UnixMilli()))),
				frTestField(3, putU32(32)),
				frTestField(4, downloadTicket),
			)
			_, _ = w.Write(resp)
		case frPut:
			put = true
			if !bytes.Equal(fields[1], transferID) || !bytes.Equal(fields[3], chunk) || !bytes.Equal(fields[4], chunkHash[:]) {
				t.Error("xfer-put request does not match expected chunk")
			}
			resp := frTestEncode(t,
				frTestField(1, transferID),
				frTestField(2, putU32(1)),
				frTestField(3, nil),
				frTestField(4, nil),
				frTestField(5, []byte{0}),
			)
			_, _ = w.Write(resp)
		case frResume:
			resumed = true
			if !bytes.Equal(fields[1], transferID) || !bytes.Equal(fields[4], downloadTicket) {
				t.Error("xfer-resume did not use the download ticket")
			}
			resp := frTestEncode(t,
				frTestField(1, transferID),
				frTestField(2, putU32(1)),
				frTestField(3, putU32(1)),
				frTestField(4, []byte{0}),
				frTestField(5, []byte{0x01}),
				frTestField(6, nil),
			)
			_, _ = w.Write(resp)
		case frGet:
			fetched = true
			if !bytes.Equal(fields[1], transferID) || !bytes.Equal(fields[6], downloadTicket) {
				t.Error("xfer-get did not use the download ticket")
			}
			resp := frTestEncode(t,
				frTestField(1, transferID),
				frTestField(2, putU32(0)),
				frTestField(3, chunk),
				frTestField(4, chunkHash[:]),
			)
			_, _ = w.Write(resp)
		case frComplete:
			completed = true
			ts, err := getU64(fields[5])
			if err != nil {
				t.Errorf("complete timestamp: %v", err)
				return
			}
			if !ed25519.Verify(ed25519.PublicKey(fields[4]), frCanonicalComplete(fields[4], transferID, fields[2], ts, fields[6]), fields[7]) {
				t.Error("xfer-complete signature is invalid")
				http.Error(w, "bad signature", http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusOK)
		default:
			http.NotFound(w, r)
		}
	}))
	defer server.Close()

	manifest := &Manifest{
		ID: "filerelay", Name: "FileRelay", Version: "2.0.0",
		APIVersion: "1", Entry: "filerelay.wasm",
		Capabilities: []string{"message", "binary-transfer"},
		Permissions:  []string{"network"},
	}
	tr, err := NewFileRelayHTTPTransport(manifest, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := tr.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer tr.Stop(context.Background())

	createdTransfer, err := tr.XferCreate(
		context.Background(), 20, 32, 1, []byte("{\"name\":\"test\"}"),
		mailbox, nil, server.URL,
	)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(createdTransfer.TransferID, transferID) || !bytes.Equal(createdTransfer.DownloadSecret, downloadTicket) {
		t.Fatalf("unexpected create response: %+v", createdTransfer)
	}
	if _, err := tr.XferPut(context.Background(), transferID, 0, chunk, chunkHash[:], 0); err != nil {
		t.Fatal(err)
	}
	count, highest, missing, err := tr.XferResumeByTicket(context.Background(), transferID, downloadTicket, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if count != 1 || highest != 1 || len(missing) != 0 {
		t.Fatalf("resume = count %d highest %d missing %v", count, highest, missing)
	}
	got, gotHash, err := tr.XferGetByTicket(context.Background(), transferID, 0, downloadTicket, server.URL)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, chunk) || !bytes.Equal(gotHash, chunkHash[:]) {
		t.Fatalf("get returned %q hash %s", got, hex.EncodeToString(gotHash))
	}
	cipherHash := sha256.Sum256([]byte("ciphertext"))
	if err := tr.XferComplete(context.Background(), transferID, cipherHash[:]); err != nil {
		t.Fatal(err)
	}
	if !created || !put || !resumed || !fetched || !completed {
		t.Fatalf("request coverage: create=%v put=%v resume=%v get=%v complete=%v", created, put, resumed, fetched, completed)
	}
}

func TestNewFileRelayHTTPTransportRequiresNetworkPermission(t *testing.T) {
	manifest := &Manifest{
		ID: "filerelay", Name: "FileRelay", Version: "2.0.0",
		APIVersion: "1", Entry: "filerelay.wasm",
		Capabilities: []string{"message", "binary-transfer"},
	}
	if _, err := NewFileRelayHTTPTransport(manifest, nil); err == nil {
		t.Fatal("expected missing network permission to be rejected")
	}
}


func TestFileRelayResumeBitmapToMissingRanges(t *testing.T) {
	got, err := frMissingFromBitmap([]byte{0b00000101}, 4)
	if err != nil {
		t.Fatal(err)
	}
	want := [][2]uint32{{1, 1}, {3, 1}}
	if len(got) != len(want) {
		t.Fatalf("missing ranges = %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("missing ranges = %v, want %v", got, want)
		}
	}
}

func TestFileRelayResumeBitmapRejectsMalformedLength(t *testing.T) {
	if _, err := frMissingFromBitmap([]byte{0x01, 0x02}, 4); err == nil {
		t.Fatal("expected malformed bitmap length to be rejected")
	}
}
