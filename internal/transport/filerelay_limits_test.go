package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestFileRelayLimitsPiggyback(t *testing.T) {
	var sent []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sent = append(sent, r.Header.Get(frLimitsHeader))
		w.Header().Set(frLimitsHashHeader, "abc")
		if r.Header.Get(frLimitsHeader) != "abc" {
			w.Header().Set(frLimitsHeader, `{"max_message_bytes":2048}`)
		}
	}))
	defer srv.Close()
	tr := &FileRelayHTTPTransport{client: srv.Client(), limits: map[string]frLimitsEntry{}}
	for range 2 {
		if _, err := tr.postBinary(context.Background(), srv.URL, frSend, 57, nil); err != nil {
			t.Fatal(err)
		}
	}
	if sent[0] != "" || sent[1] != "abc" {
		t.Fatalf("headers sent: %q", sent)
	}
	if l, ok := tr.RelayLimits(srv.URL); !ok || l.MaxMessageBytes != 2048 {
		t.Fatal("limits not cached")
	}
}
