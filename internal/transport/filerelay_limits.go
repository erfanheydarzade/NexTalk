package transport

import (
	"encoding/json"
	"net/http"
)

// A FileRelay relay piggybacks its limits on ordinary responses: the hash is
// always present, the JSON only when our cached hash is missing or stale.
const (
	frLimitsHeader     = "X-FileRelay-Limits"
	frLimitsHashHeader = "X-FileRelay-Limits-Hash"
)

// FileRelayLimits are the limits advertised by one relay.
type FileRelayLimits struct {
	MaxMessageBytes    int   `json:"max_message_bytes"`
	MaxChunkBytes      int   `json:"max_chunk_bytes"`
	MaxFileBytes       int64 `json:"max_file_bytes"`
	MaxQueuedMessages  int   `json:"max_queued_messages"`
	MaxMailboxBytes    int64 `json:"max_mailbox_bytes"`
	MaxActiveTransfers int   `json:"max_active_transfers"`
	MessageTTLSeconds  int64 `json:"message_ttl_seconds"`
	UploadTTLSeconds   int64 `json:"upload_ttl_seconds"`
	FileTTLSeconds     int64 `json:"file_ttl_seconds"`
}

type frLimitsEntry struct {
	hash   string
	limits FileRelayLimits
}

// annotateLimits sends the cached hash, only to relays known to support it so
// older relays never fail a CORS preflight on an unknown header.
func (t *FileRelayHTTPTransport) annotateLimits(req *http.Request) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	if e, ok := t.limits[req.URL.Scheme+"://"+req.URL.Host]; ok {
		req.Header.Set(frLimitsHeader, e.hash)
	}
}

func (t *FileRelayHTTPTransport) learnLimits(req *http.Request, resp *http.Response) {
	raw, hash := resp.Header.Get(frLimitsHeader), resp.Header.Get(frLimitsHashHeader)
	if raw == "" || hash == "" {
		return
	}
	var l FileRelayLimits
	if json.Unmarshal([]byte(raw), &l) != nil || l.MaxMessageBytes <= 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	t.limits[req.URL.Scheme+"://"+req.URL.Host] = frLimitsEntry{hash, l}
}

// RelayLimits returns the limits last advertised by the relay at base.
func (t *FileRelayHTTPTransport) RelayLimits(base string) (FileRelayLimits, bool) {
	req, err := http.NewRequest(http.MethodGet, base, nil)
	if err != nil {
		return FileRelayLimits{}, false
	}
	t.mu.RLock()
	defer t.mu.RUnlock()
	e, ok := t.limits[req.URL.Scheme+"://"+req.URL.Host]
	return e.limits, ok
}
