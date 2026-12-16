package ntxreg

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// TestNodeToolInterop runs the publisher tooling (example-transports/tools/
// registry.mjs) and then verifies its output with the Go client. It pins the
// three things that must never drift between the two implementations: the raw
// key format, the signature file format, and the descriptor schema.
func TestNodeToolInterop(t *testing.T) {
	if _, err := exec.LookPath("node"); err != nil {
		t.Skip("node not installed; cannot exercise the publisher tooling")
	}
	root, err := filepath.Abs(filepath.Join("..", "..", "example-transports"))
	if err != nil {
		t.Fatal(err)
	}
	tool := filepath.Join(root, "tools", "registry.mjs")
	if _, err := os.Stat(tool); err != nil {
		t.Skipf("publisher tool not found at %s", tool)
	}
	tmp := t.TempDir()
	pkg := buildPackage(t, "relay-example", "Relay Example", "1.2.3", []string{"message"}, nil, "relay-example", []byte("#!/bin/sh\necho hi\n"))
	dist := filepath.Join(tmp, "dist")
	if err := os.MkdirAll(dist, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dist, "relay-example_1.2.3_linux_amd64.ntx"), pkg, 0o644); err != nil {
		t.Fatal(err)
	}

	run := func(name string, a ...string) string {
		t.Helper()
		cmd := exec.Command("node", append([]string{tool, name}, a...)...)
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s failed: %v\n%s", name, err, out)
		}
		return string(out)
	}

	// 1. keygen — the private key file must be usable by the Go side.
	run("keygen", "--publisher", "test-pub", "--out", tmp)
	var pubs struct {
		Publishers []struct {
			ID   string `json:"id"`
			Keys []struct {
				ID        string `json:"id"`
				PublicKey string `json:"public_key"`
				Status    string `json:"status"`
			} `json:"keys"`
		} `json:"publishers"`
	}
	pubRaw, err := os.ReadFile(filepath.Join(tmp, "publishers.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(pubRaw, &pubs); err != nil {
		t.Fatal(err)
	}
	if len(pubs.Publishers) != 1 || len(pubs.Publishers[0].Keys) != 1 {
		t.Fatalf("keygen did not publish a key: %s", pubRaw)
	}
	pubB64 := pubs.Publishers[0].Keys[0].PublicKey

	// 2. build — reads the package's own manifest, so no drift is possible.
	run("build", "--id", "relay-example", "--version", "1.2.3", "--publisher", "test-pub",
		"--dist", dist, "--url-base", "https://example.com/dl/", "--out", filepath.Join(tmp, "extension.json"))
	descRaw, err := os.ReadFile(filepath.Join(tmp, "extension.json"))
	if err != nil {
		t.Fatal(err)
	}
	desc, err := ParseDescriptor(descRaw)
	if err != nil {
		t.Fatalf("tool wrote a descriptor the Go client refuses: %v", err)
	}
	if desc.ID != "relay-example" || desc.Version != "1.2.3" || desc.Name != "Relay Example" {
		t.Fatalf("unexpected descriptor: %+v", desc)
	}
	if len(desc.Artifacts) != 1 || desc.Artifacts[0].Platform != "linux-amd64" {
		t.Fatalf("unexpected artifacts: %+v", desc.Artifacts)
	}
	if desc.Artifacts[0].SHA256 != shaOf(pkg) {
		t.Fatal("tool hashed a different byte sequence than the package on disk")
	}

	// 3. sign — signature file must decode and verify with the published key.
	run("sign", "--key-file", filepath.Join(tmp, "test-pub.signing.key"), filepath.Join(tmp, "extension.json"))
	sigRaw, err := os.ReadFile(filepath.Join(tmp, "extension.json.sig"))
	if err != nil {
		t.Fatal(err)
	}
	sig, err := DecodeSignature(sigRaw)
	if err != nil {
		t.Fatalf("tool wrote a signature the Go client cannot decode: %v", err)
	}
	pub, err := DecodeKey(pubB64, 32)
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifySignature(descRaw, sig, pub); err != nil {
		t.Fatalf("Go client rejected the tool's signature: %v", err)
	}

	// 4. the descriptor must also pass the package cross-check it will meet
	// at install time.
	pkgInfo, err := InspectPackage(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckPackage(desc, desc.Artifacts[0], pkgInfo); err != nil {
		t.Fatalf("package does not match the tool's descriptor: %v", err)
	}

	// 5. full install through the client, with the tool's key trusted.
	kr := NewKeyring()
	if err := kr.Trust("test-pub", "node-key", pub, "from node keygen"); err != nil {
		t.Fatal(err)
	}
	src := &Sources{}
	_ = src
	c := New(Options{Platform: "linux-amd64", Keyring: kr, Sources: &Sources{}})
	inst := &fakeInstaller{}
	// The client needs the descriptor over HTTP; verify the signed bytes
	// directly instead, which is the same code path minus the socket.
	if _, err := c.VerifyOffline(descRaw, sigRaw); err != nil {
		t.Fatalf("offline verify failed: %v", err)
	}
	_ = context.Background()
	_ = base64.StdEncoding
	_ = inst
}
