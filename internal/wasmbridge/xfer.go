//go:build js && wasm

// NexTalk.xfer.* and NexTalk.ticket.* — file transfer over a
// "binary-transfer" transport, via internal/filetransfer (whole-file E2E
// encryption -> chunks -> xfer-create/put/complete). Logic lives in
// internal/ntxhost; this file is js.Value glue.
//
// Honest limitation: WASM ABI v1 has no xfer operations, so a .wasm
// package that declares "binary-transfer" is accepted at install but
// xfer.* against it fails with a clear error. xfer.* works against any
// runtime that implements transport.FileTransport (tests use a fake).
package wasmbridge

import (
	"context"
	"fmt"
	"syscall/js"

	"github.com/erfanheydarzade/NexTalk/internal/ntxhost"
)

// progressArg finds a trailing JS function argument and wraps it. A throwing
// callback must never abort the transfer, so its panics are swallowed.
func progressArg(args []js.Value) ntxhost.Progress {
	if len(args) == 0 {
		return nil
	}
	fn := args[len(args)-1]
	if fn.Type() != js.TypeFunction {
		return nil
	}
	return func(done, total int) {
		defer func() { _ = recover() }()
		fn.Invoke(done, total)
	}
}

// xferParallel is the number of chunk requests kept in flight. Browsers allow
// 6 connections per origin on HTTP/1.1 and many more streams on HTTP/2.
const xferParallel = 4

// xferInput accepts the file as a Uint8Array (preferred: one copy, no base64)
// or as a base64 string (legacy). Size is checked before anything is
// allocated or decoded.
func xferInput(v js.Value) ([]byte, error) {
	if v.IsUndefined() || v.IsNull() {
		return nil, fmt.Errorf("missing data")
	}
	if v.Type() == js.TypeString {
		s := v.String()
		// base64 inflates by 4/3.
		if len(s) > ntxhost.MaxXferBytes*4/3+8 {
			return nil, fmt.Errorf("file too large (max %d bytes)", ntxhost.MaxXferBytes)
		}
		d, err := b64d(s)
		if err != nil {
			return nil, fmt.Errorf("decode data: %w", err)
		}
		return d, nil
	}
	if !v.InstanceOf(js.Global().Get("Uint8Array")) {
		return nil, fmt.Errorf("data must be a Uint8Array or a base64 string")
	}
	n := v.Get("length").Int()
	if n > ntxhost.MaxXferBytes {
		return nil, fmt.Errorf("file too large (max %d bytes)", ntxhost.MaxXferBytes)
	}
	buf := make([]byte, n)
	js.CopyBytesToGo(buf, v)
	return buf, nil
}

// send(id, peer, { name, data: Uint8Array | base64, mailbox?, shard? }, onProgress?)
//
//	-> { ticket, transfer_id, expires }
func jsXferSend(this js.Value, args []js.Value) any {
	id, bad := needID(args)
	if id == "" {
		return bad
	}
	o := argObj(args, 2)
	data, err := xferInput(o.Get("data"))
	if err != nil {
		return fail(err)
	}
	res, err := host.XferSend(context.Background(), id, ntxhost.XferSendParams{
		Peer: argStr(args, 1), Name: objStr(o, "name"), Data: data,
		Mailbox: objStr(o, "mailbox"), Shard: objStr(o, "shard"),
		Parallel: xferParallel, Progress: progressArg(args),
	})
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"ticket": res.Ticket, "transfer_id": res.TransferID, "expires": res.Expires})
}

// receive(id, { ticket, from?, binary? }, onProgress?) -> { name, data }
// data is a Uint8Array when binary is true (no base64, no 4/3 inflation),
// otherwise a base64 string (legacy callers).
func jsXferReceive(this js.Value, args []js.Value) any {
	id, bad := needID(args)
	if id == "" {
		return bad
	}
	o := argObj(args, 1)
	name, data, err := host.XferReceive(context.Background(), id, ntxhost.XferReceiveParams{
		Ticket: objStr(o, "ticket"), From: objStr(o, "from"),
		Parallel: xferParallel, Progress: progressArg(args),
	})
	if err != nil {
		return fail(err)
	}
	if o.Type() == js.TypeObject && o.Get("binary").Truthy() {
		u8 := js.Global().Get("Uint8Array").New(len(data))
		js.CopyBytesToJS(u8, data)
		out := js.Global().Get("Object").New()
		out.Set("name", name)
		out.Set("data", u8)
		return out
	}
	return ok(map[string]any{"name": name, "data": b64e(data)})
}

// ticket.describe(ticketB64) -> { transfer_id, shard, name, size, sender, expires }
// Display only: contacts nothing, never reveals the download secret.
// `expires` is always null — tickets do not carry an expiry.
func jsTicketDescribe(this js.Value, args []js.Value) any {
	info, err := ntxhost.DescribeTicket(argStr(args, 0))
	if err != nil {
		return fail(err)
	}
	return ok(map[string]any{"transfer_id": info.TransferID, "shard": info.Shard, "name": info.Name,
		"size": info.Size, "sender": info.Sender, "expires": nil})
}
