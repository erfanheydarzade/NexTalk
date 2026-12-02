package crypto

import (
	"bytes"
	"crypto/hmac"
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/erfanheydarzade/nanopack"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/sha3"
)

type receiveStateSnapshot struct {
	RemoteDhPublic []byte
	RootKey        []byte
	RecvCk         []byte
	RecvNonce      int
	Skipped        map[string][]byte
	Pending        bool
}

func snapshotReceiveState(sp *SecurePeer) receiveStateSnapshot {
	s := receiveStateSnapshot{
		RemoteDhPublic: append([]byte(nil), sp.RemoteDhPublic...),
		RootKey:        append([]byte(nil), sp.RootKey...),
		RecvCk:         append([]byte(nil), sp.RecvCk...),
		RecvNonce:      sp.RecvNonce,
		Pending:        sp.pendingDhRatchet,
	}
	if sp.SkippedMessages != nil {
		s.Skipped = make(map[string][]byte, len(sp.SkippedMessages))
		for k, v := range sp.SkippedMessages {
			s.Skipped[k] = append([]byte(nil), v...)
		}
	}
	return s
}

func newRatchetTestPair() (*SecurePeer, *SecurePeer) {
	chain := bytes.Repeat([]byte{0x31}, 32)
	hmacKey := bytes.Repeat([]byte{0x72}, 32)
	dhPublic := bytes.Repeat([]byte{0x53}, 32)
	sender := &SecurePeer{
		SendCk:   append([]byte(nil), chain...),
		DhPublic: append([]byte(nil), dhPublic...),
		HmacKey:  append([]byte(nil), hmacKey...),
	}
	receiver := &SecurePeer{
		RecvCk:         append([]byte(nil), chain...),
		RemoteDhPublic: append([]byte(nil), dhPublic...),
		HmacKey:        append([]byte(nil), hmacKey...),
	}
	return sender, receiver
}

func encodeAuthenticatedTestFrame(t *testing.T, msg *SecureMessage, hmacKey []byte) []byte {
	t.Helper()
	canonical, err := secureMessageHmacPayload(msg)
	if err != nil {
		t.Fatal(err)
	}
	mac := hmac.New(sha3.New256, hmacKey)
	_, _ = mac.Write(canonical)
	msg.Tag = mac.Sum(nil)

	var enc nanopack.Encoder
	if err := msg.MarshalBinID(&enc); err != nil {
		t.Fatal(err)
	}
	enc.AddID(secureMessageFieldTag, msg.Tag)
	wire, err := enc.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return wire
}

func tamperAEADKeepHMACValid(t *testing.T, wire, hmacKey []byte) []byte {
	t.Helper()
	msg, err := parseSecureMessage(wire)
	if err != nil {
		t.Fatal(err)
	}
	if len(msg.Ciphertext) == 0 {
		t.Fatal("test frame has empty ciphertext")
	}
	msg.Ciphertext = append([]byte(nil), msg.Ciphertext...)
	msg.Ciphertext[0] ^= 0x80
	return encodeAuthenticatedTestFrame(t, msg, hmacKey)
}

func TestDecryptAcceptsMaximumSkippedGap(t *testing.T) {
	sender, receiver := newRatchetTestPair()
	var last []byte
	for i := 0; i <= maxSkip; i++ {
		wire, err := sender.Encrypt("sender", []byte("message"))
		if err != nil {
			t.Fatal(err)
		}
		last = wire
	}
	if _, plaintext, err := receiver.Decrypt(last); err != nil {
		t.Fatalf("gap %d should be accepted: %v", maxSkip, err)
	} else if !bytes.Equal(plaintext, []byte("message")) {
		t.Fatalf("unexpected plaintext %q", plaintext)
	}
	if got := len(receiver.SkippedMessages); got != maxSkip {
		t.Fatalf("cached skipped keys = %d, want %d", got, maxSkip)
	}
}

func TestDecryptRejectsGapAboveMaximumWithoutMutation(t *testing.T) {
	sender, receiver := newRatchetTestPair()
	var last []byte
	for i := 0; i <= maxSkip+1; i++ {
		wire, err := sender.Encrypt("sender", []byte("message"))
		if err != nil {
			t.Fatal(err)
		}
		last = wire
	}
	before := snapshotReceiveState(receiver)
	if _, _, err := receiver.Decrypt(last); err == nil {
		t.Fatal("expected oversized nonce gap to be rejected")
	}
	if after := snapshotReceiveState(receiver); !reflect.DeepEqual(after, before) {
		t.Fatalf("receive state changed after rejected gap:\nbefore: %#v\nafter:  %#v", before, after)
	}
}

func TestDecryptFailedAEADDoesNotMutateReceiveState(t *testing.T) {
	sender, receiver := newRatchetTestPair()
	wire, err := sender.Encrypt("sender", []byte("authenticated plaintext"))
	if err != nil {
		t.Fatal(err)
	}
	wire = tamperAEADKeepHMACValid(t, wire, sender.HmacKey)
	before := snapshotReceiveState(receiver)
	if _, _, err := receiver.Decrypt(wire); err == nil {
		t.Fatal("expected AEAD authentication failure")
	}
	if after := snapshotReceiveState(receiver); !reflect.DeepEqual(after, before) {
		t.Fatalf("receive state changed after failed AEAD:\nbefore: %#v\nafter:  %#v", before, after)
	}
}

func TestDecryptRetainsCachedSkippedKeyWhenAEADFails(t *testing.T) {
	sender, receiver := newRatchetTestPair()
	first, err := sender.Encrypt("sender", []byte("first"))
	if err != nil {
		t.Fatal(err)
	}
	second, err := sender.Encrypt("sender", []byte("second"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Decrypt(second); err != nil {
		t.Fatal(err)
	}
	msg, err := parseSecureMessage(first)
	if err != nil {
		t.Fatal(err)
	}
	key := receiver.getSkipKeyStr(base64.StdEncoding.EncodeToString(msg.RatchetKey), int(msg.Nonce))
	if _, ok := receiver.SkippedMessages[key]; !ok {
		t.Fatal("expected first message key to be cached")
	}

	bad := tamperAEADKeepHMACValid(t, first, sender.HmacKey)
	if _, _, err := receiver.Decrypt(bad); err == nil {
		t.Fatal("expected tampered cached message to fail AEAD")
	}
	if _, ok := receiver.SkippedMessages[key]; !ok {
		t.Fatal("cached key was consumed by failed AEAD")
	}
	if _, plaintext, err := receiver.Decrypt(first); err != nil {
		t.Fatalf("original frame should still decrypt: %v", err)
	} else if !bytes.Equal(plaintext, []byte("first")) {
		t.Fatalf("unexpected plaintext %q", plaintext)
	}
}

func newEpochRatchetTestPair(t *testing.T) (*SecurePeer, *SecurePeer, []byte) {
	t.Helper()
	root := bytes.Repeat([]byte{0x61}, 32)
	chain := bytes.Repeat([]byte{0x31}, 32)
	hmacKey := bytes.Repeat([]byte{0x72}, 32)
	oldDh := bytes.Repeat([]byte{0x53}, 32)
	receiverPrivate := bytes.Repeat([]byte{0x27}, 32)
	remotePrivate := bytes.Repeat([]byte{0x39}, 32)
	remotePublic, err := curve25519.X25519(remotePrivate, curve25519.Basepoint)
	if err != nil {
		t.Fatal(err)
	}
	receiver := &SecurePeer{
		DhPrivate:      receiverPrivate,
		RootKey:        root,
		RecvCk:         chain,
		RemoteDhPublic: oldDh,
		HmacKey:        hmacKey,
	}
	_, newSendChain, err := receiver.deriveReceiveRatchet(remotePublic)
	if err != nil {
		t.Fatal(err)
	}
	sender := &SecurePeer{
		SendCk:   newSendChain,
		DhPublic: remotePublic,
		HmacKey:  append([]byte(nil), hmacKey...),
	}
	return sender, receiver, oldDh
}

func TestDecryptFailedNewEpochAEADDoesNotMutateReceiveState(t *testing.T) {
	sender, receiver, _ := newEpochRatchetTestPair(t)
	wire, err := sender.Encrypt("sender", []byte("new epoch"))
	if err != nil {
		t.Fatal(err)
	}
	wire = tamperAEADKeepHMACValid(t, wire, sender.HmacKey)
	before := snapshotReceiveState(receiver)
	if _, _, err := receiver.Decrypt(wire); err == nil {
		t.Fatal("expected new-epoch AEAD authentication failure")
	}
	if after := snapshotReceiveState(receiver); !reflect.DeepEqual(after, before) {
		t.Fatalf("receive state changed after failed new-epoch AEAD:\nbefore: %#v\nafter:  %#v", before, after)
	}
}

func TestOldEpochReplayDoesNotPoisonCurrentRatchet(t *testing.T) {
	newSender, receiver, oldDh := newEpochRatchetTestPair(t)
	oldChain := bytes.Repeat([]byte{0x31}, 32)
	oldSender := &SecurePeer{
		SendCk:   append([]byte(nil), oldChain...),
		DhPublic: append([]byte(nil), oldDh...),
		HmacKey:  append([]byte(nil), receiver.HmacKey...),
	}
	oldFrame, err := oldSender.Encrypt("sender", []byte("old epoch message"))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := receiver.Decrypt(oldFrame); err != nil {
		t.Fatalf("initial old-epoch frame should decrypt: %v", err)
	}

	newFrame, err := newSender.Encrypt("sender", []byte("new epoch message"))
	if err != nil {
		t.Fatal(err)
	}
	if _, plaintext, err := receiver.Decrypt(newFrame); err != nil {
		t.Fatalf("new epoch frame should decrypt: %v", err)
	} else if !bytes.Equal(plaintext, []byte("new epoch message")) {
		t.Fatalf("unexpected plaintext %q", plaintext)
	}

	before := snapshotReceiveState(receiver)
	if _, _, err := receiver.Decrypt(oldFrame); err == nil {
		t.Fatal("replayed old-epoch frame should be rejected")
	}
	if after := snapshotReceiveState(receiver); !reflect.DeepEqual(after, before) {
		t.Fatalf("old-epoch replay changed current receive state:\nbefore: %#v\nafter:  %#v", before, after)
	}

	nextFrame, err := newSender.Encrypt("sender", []byte("next new epoch message"))
	if err != nil {
		t.Fatal(err)
	}
	if _, plaintext, err := receiver.Decrypt(nextFrame); err != nil {
		t.Fatalf("current epoch should remain usable after replay rejection: %v", err)
	} else if !bytes.Equal(plaintext, []byte("next new epoch message")) {
		t.Fatalf("unexpected plaintext %q", plaintext)
	}
}

func TestDecryptEnforcesTotalSkippedCacheAcrossEpochs(t *testing.T) {
	sender, receiver, _ := newEpochRatchetTestPair(t)
	receiver.SkippedMessages = make(map[string][]byte, maxSkippedKeys)
	for i := 0; i < maxSkippedKeys; i++ {
		receiver.SkippedMessages[string(rune(i+1))] = []byte{byte(i)}
	}

	if _, err := sender.Encrypt("sender", []byte("first new-epoch message")); err != nil {
		t.Fatal(err)
	}
	second, err := sender.Encrypt("sender", []byte("second new-epoch message"))
	if err != nil {
		t.Fatal(err)
	}

	before := snapshotReceiveState(receiver)
	if _, _, err := receiver.Decrypt(second); err == nil {
		t.Fatal("expected total skipped-key cache bound to reject cross-epoch derivation")
	}
	if after := snapshotReceiveState(receiver); !reflect.DeepEqual(after, before) {
		t.Fatalf("receive state changed after cross-epoch cache-cap rejection:\nbefore: %#v\nafter:  %#v", before, after)
	}
}

func TestSkipMessageKeysEnforcesTotalCacheBoundBeforeMutation(t *testing.T) {
	sp := &SecurePeer{
		RecvCk:          bytes.Repeat([]byte{0x41}, 32),
		RemoteDhPublic:  bytes.Repeat([]byte{0x42}, 32),
		SkippedMessages: make(map[string][]byte, maxSkippedKeys),
	}
	for i := 0; i < maxSkippedKeys; i++ {
		sp.SkippedMessages[string(rune(i+1))] = []byte{byte(i)}
	}
	before := snapshotReceiveState(sp)
	if err := sp.SkipMessageKeys(1); err == nil {
		t.Fatal("expected total skipped-key cache bound to reject operation")
	}
	if after := snapshotReceiveState(sp); !reflect.DeepEqual(after, before) {
		t.Fatalf("state changed after cache-cap rejection:\nbefore: %#v\nafter:  %#v", before, after)
	}
}
