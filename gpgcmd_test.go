package main

// Hermetic command-keyring tests: a fake decrypt command (a /bin/sh
// script — not gpg) exercises the exec plumbing and the error mapping,
// and the auto chain (unset keyring: agent → command → secring) is
// pinned with the fake agent plus an unavailable command. No real
// gpg-agent, no gpg binary on the test machine is relied upon (the
// default command is pointed at a nonexistent path for the fallback
// cases, since the machine running the tests usually has gpg in PATH).

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
)

// writeFakeCommand writes an executable /bin/sh script with body and
// returns its path — the fake "gpg" for the command keyring tests.
func writeFakeCommand(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "fake-gpg")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// noAutoFallbacks pins the environment so an unset keyring auto-resolves
// to nothing behind the tested step: no agent (socket resolver → nil)
// and an unavailable default command.
func noAutoFallbacks(t *testing.T) {
	t.Helper()
	oldSock := gpgAgentSockets
	gpgAgentSockets = func() []string { return nil }
	t.Cleanup(func() { gpgAgentSockets = oldSock })
	oldCmd := vrfSkeyGpgCommand
	vrfSkeyGpgCommand = "/nonexistent-llt-gpg"
	t.Cleanup(func() { vrfSkeyGpgCommand = oldCmd })
}

// captureStderr swaps os.Stderr for a pipe and returns a function that
// returns what was written to it.
func captureStderr(t *testing.T) func() string {
	t.Helper()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	old := os.Stderr
	os.Stderr = w
	t.Cleanup(func() { os.Stderr = old })
	return func() string {
		w.Close()
		out, _ := io.ReadAll(r)
		return string(out)
	}
}

// TestVrfSkeyFromGpgFileCommand covers the command keyring: the script
// gets the encrypted file as its last argument and its stdout is the
// payload — both the default command (via the global) and a custom one.
func TestVrfSkeyFromGpgFileCommand(t *testing.T) {
	seed := []byte{0x2a, 0x2b, 0x2c}
	fake := writeFakeCommand(t, `cat "$1"`)
	// The "encrypted" file is the plaintext payload itself: the fake
	// command just cats it back, proving the file path passed through.
	f := filepath.Join(t.TempDir(), "vrf.skey.gpg")
	if err := os.WriteFile(f, []byte(skeyJSON(seed)), 0o600); err != nil {
		t.Fatal(err)
	}

	// A command with its own flags (like gpg itself): it must see the file
	// as the LAST argument, after its own options.
	flagged := writeFakeCommand(t, `while [ $# -gt 1 ]; do shift; done; cat "$1"`)
	for _, cmd := range []string{fake, flagged + " --batch --quiet --decrypt"} {
		old := vrfSkeyGpgCommand
		vrfSkeyGpgCommand = cmd
		t.Cleanup(func() { vrfSkeyGpgCommand = old })
		got, err := vrfSkeyFromGpgFile(f, "", gpgKeyringCommand, nil)
		if err != nil {
			t.Fatalf("command %q: %v", cmd, err)
		}
		if got != wantCborHexFor(seed) {
			t.Errorf("command %q: got %s, want %s", cmd, got, wantCborHexFor(seed))
		}
	}
}

// TestVrfSkeyFromGpgFileCommandErrors pins the command failure mapping:
// a nonzero exit surfaces the command's own stderr (where gpg explains
// itself), a canceled pinentry is recognized, and a silent success with
// no plaintext is an error.
func TestVrfSkeyFromGpgFileCommandErrors(t *testing.T) {
	f := filepath.Join(t.TempDir(), "vrf.skey.gpg")
	if err := os.WriteFile(f, []byte(skeyJSON([]byte{0x2a})), 0o600); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name, script, wantErr string
	}{
		{"failed", `echo "gpg: decryption failed: No secret key" >&2; exit 2`, "failed (exit status 2): gpg: decryption failed: No secret key"},
		{"canceled", `echo "gpg: decryption failed: Operation cancelled" >&2; exit 2`, "the pinentry was canceled"},
		{"no stdout", `echo "note to stderr" >&2`, "wrote no plaintext on stdout"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			old := vrfSkeyGpgCommand
			vrfSkeyGpgCommand = writeFakeCommand(t, tt.script)
			t.Cleanup(func() { vrfSkeyGpgCommand = old })
			_, err := vrfSkeyFromGpgFile(f, "", gpgKeyringCommand, nil)
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("got %v, want an error containing %q", err, tt.wantErr)
			}
		})
	}
}

// TestVrfSkeyFromGpgFileCommandKeySpecIgnored pins the keySpec warning:
// the command picks its own key, so the flag warns instead of silently
// doing something else.
func TestVrfSkeyFromGpgFileCommandKeySpecIgnored(t *testing.T) {
	f := filepath.Join(t.TempDir(), "vrf.skey.gpg")
	if err := os.WriteFile(f, []byte(skeyJSON([]byte{0x2a})), 0o600); err != nil {
		t.Fatal(err)
	}
	old := vrfSkeyGpgCommand
	vrfSkeyGpgCommand = writeFakeCommand(t, `cat "$1"`)
	t.Cleanup(func() { vrfSkeyGpgCommand = old })
	stderr := captureStderr(t)
	got, err := vrfSkeyFromGpgFile(f, "mbj@example.org", gpgKeyringCommand, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got != wantCborHexFor([]byte{0x2a}) {
		t.Errorf("got %s", got)
	}
	if !strings.Contains(stderr(), "is ignored by the command keyring") {
		t.Errorf("no keySpec warning on stderr: %q", stderr())
	}
}

// TestResolveGpgKeyring pins the four keyring modes: the explicit
// sentinels and paths pass through, and the unset keyring walks the
// auto chain agent → command → secring.
func TestResolveGpgKeyring(t *testing.T) {
	// A bare fake agent is enough for the probe (it answers the greeting).
	fake := startFakeGpgAgent(t, nil)
	oldSock := gpgAgentSockets
	gpgAgentSockets = func() []string { return []string{fake.sock} }
	t.Cleanup(func() { gpgAgentSockets = oldSock })
	cmd := writeFakeCommand(t, `cat "$1"`)
	oldCmd := vrfSkeyGpgCommand
	vrfSkeyGpgCommand = cmd
	t.Cleanup(func() { vrfSkeyGpgCommand = oldCmd })

	home := t.TempDir()
	t.Setenv("GNUPGHOME", home)
	wantSecring := filepath.Join(home, "secring.gpg")

	tests := []struct {
		name, keyring, wantMode, wantSecring string
	}{
		{"explicit agent", gpgKeyringAgent, gpgKeyringAgent, ""},
		{"explicit command", gpgKeyringCommand, gpgKeyringCommand, ""},
		{"explicit path", "/custom/secring.gpg", "", "/custom/secring.gpg"},
		{"auto: agent wins", "", gpgKeyringAgent, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mode, secring := resolveGpgKeyring(tt.keyring)
			if mode != tt.wantMode || secring != tt.wantSecring {
				t.Errorf("resolveGpgKeyring(%q) = (%q, %q), want (%q, %q)",
					tt.keyring, mode, secring, tt.wantMode, tt.wantSecring)
			}
		})
	}

	// No agent: the command takes over.
	gpgAgentSockets = func() []string { return nil }
	mode, _ := resolveGpgKeyring("")
	if mode != gpgKeyringCommand {
		t.Errorf("auto without agent: mode = %q, want command", mode)
	}
	// No agent and no command: the conventional secring.
	vrfSkeyGpgCommand = "/nonexistent-llt-gpg"
	mode, secring := resolveGpgKeyring("")
	if mode != "" || secring != wantSecring {
		t.Errorf("auto without agent or command: (%q, %q), want secring %q", mode, secring, wantSecring)
	}
}

// TestVrfSkeyFromGpgFileAuto pins the unset-keyring auto chain
// end-to-end: the agent when reachable (observable: the agent's command
// log), the command when not (observable: a command with a fixed
// payload), the secring as the last resort.
func TestVrfSkeyFromGpgFileAuto(t *testing.T) {
	seed := bytes.Repeat([]byte{0x2a}, 32)

	t.Run("auto with agent: the agent path runs", func(t *testing.T) {
		e, err := openpgp.NewEntity("llt test", "", "auto@example.org", nil)
		if err != nil {
			t.Fatal(err)
		}
		fx := newAgentFixture(t, e)
		stderr := captureStderr(t)
		got, err := vrfSkeyFromGpgFile(fx.msgPath, "", "", nil)
		if err != nil {
			t.Fatalf("auto with agent: %v", err)
		}
		if got != wantCborHexFor(seed) {
			t.Errorf("got %s", got)
		}
		if !strings.Contains(strings.Join(fx.agent.cmds(), "\n"), "PKDECRYPT") {
			t.Error("the agent never saw PKDECRYPT: the auto chain did not use the agent path")
		}
		if !strings.Contains(stderr(), "gpg keyring: the running gpg-agent") {
			t.Errorf("no auto note on stderr: %q", stderr())
		}
	})

	t.Run("auto without agent: the command path runs", func(t *testing.T) {
		noAutoFallbacks(t)
		other := []byte{0x11, 0x22, 0x33}
		// The command ignores its input and emits a fixed payload: if the
		// output is that payload, the command path (not a secring) ran.
		old := vrfSkeyGpgCommand
		vrfSkeyGpgCommand = writeFakeCommand(t, `printf %s "$FIXED"`)
		t.Cleanup(func() { vrfSkeyGpgCommand = old })
		t.Setenv("FIXED", skeyJSON(other))
		f := filepath.Join(t.TempDir(), "vrf.skey.gpg")
		if err := os.WriteFile(f, []byte("not the payload"), 0o600); err != nil {
			t.Fatal(err)
		}
		stderr := captureStderr(t)
		got, err := vrfSkeyFromGpgFile(f, "", "", nil)
		if err != nil {
			t.Fatalf("auto without agent: %v", err)
		}
		if got != wantCborHexFor(other) {
			t.Errorf("got %s, want the command's fixed payload", got)
		}
		if !strings.Contains(stderr(), fmt.Sprintf("gpg keyring: the command %q", vrfSkeyGpgCommand)) {
			t.Errorf("no auto note on stderr: %q", stderr())
		}
	})

	t.Run("auto with nothing: the secring path runs", func(t *testing.T) {
		noAutoFallbacks(t)
		e := newGpgTestEntity(t, "fallback@example.org") // unprotected: no prompt
		f := writeGpgSkeyMessage(t, e, e, skeyJSON(seed), false)
		kr := writeGpgKeyring(t, []*openpgp.Entity{e}, false)
		t.Setenv("GNUPGHOME", filepath.Dir(kr))
		stderr := captureStderr(t)
		got, err := vrfSkeyFromGpgFile(f, "", "", nil)
		if err != nil {
			t.Fatalf("auto with nothing: %v", err)
		}
		if got != wantCborHexFor(seed) {
			t.Errorf("got %s", got)
		}
		if !strings.Contains(stderr(), "gpg keyring: "+kr) {
			t.Errorf("no auto note naming the secring on stderr: %q", stderr())
		}
	})
}
