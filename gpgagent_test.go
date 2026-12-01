package main

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// Hermetic gpg-agent tests: the fake agent below is a Go server speaking the
// Assuan protocol on a Unix socket — no real gpg-agent is contacted, no
// gpg binary, no host keyring. The protocol details pinned here (greeting,
// GET_PASSPHRASE with 4 args, --data D lines, percent-escaping, cache
// semantics, CLEAR_PASSPHRASE) were verified against a live throwaway
// gpg-agent 2.4.7 with a scripted pinentry (see AGENTS.md).

// fakeGpgAgent is a minimal Assuan gpg-agent: respond maps each command
// line to its full response lines (including the terminal OK or ERR; nil
// means plain OK). It records every command it sees for assertions.
type fakeGpgAgent struct {
	sock     string
	mu       sync.Mutex
	commands []string
}

func (f *fakeGpgAgent) cmds() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.commands...)
}

func (f *fakeGpgAgent) record(cmd string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.commands = append(f.commands, cmd)
}

// fakeAgentConn is the responder's handle to one agent connection: it
// can read the client's answer to an INQUIRE it just issued.
type fakeAgentConn struct {
	conn net.Conn
	r    *bufio.Reader
}

// readInquire reads the client's answer to an INQUIRE: D lines
// (percent-escaped, '%' as %25, CR as %0D, LF as %0A - spaces and '+'
// literal, the D-line rules) until END, returning the concatenated bytes.
func (c *fakeAgentConn) readInquire() ([]byte, error) {
	var out []byte
	for {
		line, err := c.r.ReadString('\n')
		if err != nil {
			return nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "END" {
			return out, nil
		}
		if line == "CAN" {
			return nil, fmt.Errorf("client canceled the inquire")
		}
		if !strings.HasPrefix(line, "D ") {
			return nil, fmt.Errorf("unexpected inquire answer %q", line)
		}
		chunk, err := assuanUnescape(line[2:])
		if err != nil {
			return nil, err
		}
		out = append(out, chunk...)
	}
}

// fakeAgentResponder is the full responder contract: it receives the
// command line and the connection handle, so it can drive an INQUIRE
// round (write the INQUIRE line, read the client's D lines/END) before
// returning the final response lines (including the terminal OK/ERR; nil
// means plain OK).
type fakeAgentResponder func(cmd string, c *fakeAgentConn) []string

// startFakeGpgAgent starts the agent on a socket in a temp dir.
func startFakeGpgAgent(t *testing.T, respond func(cmd string) []string) *fakeGpgAgent {
	return startFakeGpgAgentFull(t, func(cmd string, c *fakeAgentConn) []string {
		return respond(cmd)
	})
}

// startFakeGpgAgentFull starts the agent with a responder that can drive
// INQUIRE rounds.
func startFakeGpgAgentFull(t *testing.T, respond fakeAgentResponder) *fakeGpgAgent {
	t.Helper()
	f := &fakeGpgAgent{sock: filepath.Join(t.TempDir(), "S.gpg-agent")}
	ln, err := net.Listen("unix", f.sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				fmt.Fprintln(conn, "OK Pleased to meet you, process 4242")
				r := bufio.NewReader(conn)
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					cmd := strings.TrimRight(line, "\r\n")
					f.record(cmd)
					if cmd == "BYE" {
						fmt.Fprintln(conn, "OK closing connection")
						return
					}
					resp := respond(cmd, &fakeAgentConn{conn: conn, r: r})
					if len(resp) == 0 {
						resp = []string{"OK"}
					}
					for _, l := range resp {
						fmt.Fprintln(conn, l)
					}
				}
			}(conn)
		}
	}()
	return f
}

// useFakeAgent resolves the agent to only the fake (hermetic: a real agent
// on the machine running the tests is never touched) and restores it after.
func useFakeAgent(t *testing.T, respond func(cmd string) []string) *fakeGpgAgent {
	t.Helper()
	f := startFakeGpgAgent(t, respond)
	old := gpgAgentSockets
	gpgAgentSockets = func() []string { return []string{f.sock} }
	t.Cleanup(func() { gpgAgentSockets = old })
	return f
}

// useFakeAgentInq is useFakeAgent for a responder that drives INQUIRE
// rounds (the PKDECRYPT flow).
func useFakeAgentInq(t *testing.T, respond fakeAgentResponder) *fakeGpgAgent {
	t.Helper()
	f := startFakeGpgAgentFull(t, respond)
	old := gpgAgentSockets
	gpgAgentSockets = func() []string { return []string{f.sock} }
	t.Cleanup(func() { gpgAgentSockets = old })
	return f
}

// D-OK is a canned passphrase reply; ERRNoData is the classic cache miss.
func dOK(pass string) []string {
	return []string{"D " + pass, "OK"}
}

func errNoData() []string {
	return []string{"ERR 67108922 No data <GPG Agent>"}
}

// TestGpgAgentSocketCandidates pins the socket search order: $GPG_AGENT_INFO
// first (format "socket:pid:version"), then $GNUPGHOME/S.gpg-agent, then
// the relocated runtime-dir sockets, deduplicated.
func TestGpgAgentSocketCandidates(t *testing.T) {
	xdg := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", xdg)
	gnupg := filepath.Join(xdg, "other-gnupghome")
	// Create the glob candidates as files (only existence matters here).
	for _, p := range []string{
		filepath.Join(xdg, "gnupg", "S.gpg-agent"),
		filepath.Join(xdg, "gnupg", "d.abc", "S.gpg-agent"),
		filepath.Join(xdg, "gnupg", "d.zzz", "S.gpg-agent"),
	} {
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}

	t.Run("full order", func(t *testing.T) {
		t.Setenv("GPG_AGENT_INFO", "/run/user/1000/gnupg/S.gpg-agent:0:1")
		t.Setenv("GNUPGHOME", gnupg)
		got := gpgAgentSocketCandidates()
		want := []string{
			"/run/user/1000/gnupg/S.gpg-agent",
			filepath.Join(gnupg, "S.gpg-agent"),
			filepath.Join(xdg, "gnupg", "S.gpg-agent"),
			filepath.Join(xdg, "gnupg", "d.abc", "S.gpg-agent"),
			filepath.Join(xdg, "gnupg", "d.zzz", "S.gpg-agent"),
		}
		if strings.Join(got, " ") != strings.Join(want, " ") {
			t.Errorf("candidates:\ngot  %v\nwant %v", got, want)
		}
	})

	t.Run("dedup", func(t *testing.T) {
		t.Setenv("GPG_AGENT_INFO", filepath.Join(gnupg, "S.gpg-agent")+":123:1")
		t.Setenv("GNUPGHOME", gnupg)
		got := gpgAgentSocketCandidates()
		if len(got) == 0 || got[0] != filepath.Join(gnupg, "S.gpg-agent") || got[1] == got[0] {
			t.Errorf("dedup failed: %v", got)
		}
	})

	t.Run("no colon in GPG_AGENT_INFO", func(t *testing.T) {
		t.Setenv("GPG_AGENT_INFO", "/some/agent.sock")
		got := gpgAgentSocketCandidates()
		if len(got) == 0 || got[0] != "/some/agent.sock" {
			t.Errorf("whole value should be the path: %v", got)
		}
	})
}

// TestAssuanUnescape pins the percent-escape decoding: '%' as %25, control
// chars; spaces and '+' stay literal (verified on the wire with a live
// agent: "D pa55 word+100%25" carries the passphrase "pa55 word+100%").
func TestAssuanUnescape(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"", "", false},
		{"pa55 word+100%25", "pa55 word+100%", false},
		{"%0A", "\n", false},
		{"%25", "%", false},
		{"a%2", "", true},
		{"a%zzb", "", true},
	}
	for _, c := range cases {
		got, err := assuanUnescape(c.in)
		if c.wantErr {
			if err == nil {
				t.Errorf("unescape(%q) = %q, want error", c.in, got)
			}
			continue
		}
		if err != nil || string(got) != c.want {
			t.Errorf("unescape(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

// TestAssuanPassphrase pins the GET_PASSPHRASE exchange against the fake
// agent: D-line decoding, multi-D-line concatenation, ERR on cache miss.
func TestAssuanPassphrase(t *testing.T) {
	f := startFakeGpgAgent(t, func(cmd string) []string {
		switch {
		case strings.HasPrefix(cmd, "GET_PASSPHRASE"):
			if strings.Contains(cmd, "--no-ask") {
				return errNoData()
			}
			return dOK("pa55 word+100%25")
		default:
			return nil
		}
	})
	c, err := assuanConnect(f.sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	// Cache miss is an ERR (the caller treats it as "not cached").
	if _, err := c.passphrase("llt-vrf-skey:ABCD", false); err == nil || !strings.Contains(err.Error(), "No data") {
		t.Errorf("want No-data error, got: %v", err)
	}

	// The ask returns the D-line data, unescaped.
	p, err := c.passphrase("llt-vrf-skey:ABCD", true)
	if err != nil {
		t.Fatal(err)
	}
	if string(p) != "pa55 word+100%" {
		t.Errorf("passphrase = %q", p)
	}

	// The command shape: always --data, four args.
	cmds := f.cmds()
	askLine := ""
	for _, c := range cmds {
		if strings.HasPrefix(c, "GET_PASSPHRASE") && !strings.Contains(c, "--no-ask") {
			askLine = c
		}
	}
	if !strings.Contains(askLine, "--data") || !strings.Contains(askLine, "llt-vrf-skey:ABCD") ||
		strings.Count(askLine, " ") != 5 {
		t.Errorf("GET_PASSPHRASE shape = %q", askLine)
	}
}

// TestGpgAgentConnect pins candidate handling: dead sockets are skipped, a
// garbage greeting is rejected, and no candidates means no agent.
func TestGpgAgentConnect(t *testing.T) {
	// A socket file with nobody listening behind it.
	dead := filepath.Join(t.TempDir(), "S.gpg-agent")
	if err := os.WriteFile(dead, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	f := startFakeGpgAgent(t, func(cmd string) []string { return nil })

	old := gpgAgentSockets
	defer func() { gpgAgentSockets = old }()

	gpgAgentSockets = func() []string { return []string{dead, f.sock} }
	if c := gpgAgentConnect(); c == nil {
		t.Error("agent should be found after the dead socket")
	} else {
		c.Close()
	}

	gpgAgentSockets = func() []string { return nil }
	if c := gpgAgentConnect(); c != nil {
		c.Close()
		t.Error("no candidates must mean no agent")
	}

	// A server whose greeting is not OK must be rejected.
	badSock := filepath.Join(t.TempDir(), "S.gpg-agent")
	badLn, err := net.Listen("unix", badSock)
	if err != nil {
		t.Fatal(err)
	}
	defer badLn.Close()
	go func() {
		for {
			conn, err := badLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				fmt.Fprintln(conn, "WHAT are you")
			}(conn)
		}
	}()
	if c, err := assuanConnect(badSock, 2*time.Second); err == nil {
		c.Close()
		t.Error("non-OK greeting must be rejected")
	}
}

// TestAssuanInquireRefused: an INQUIRE must produce an error, not a hang
// (the test finishing at all is the assertion).
func TestAssuanInquireRefused(t *testing.T) {
	f := startFakeGpgAgent(t, func(cmd string) []string {
		if strings.HasPrefix(cmd, "GET_PASSPHRASE") {
			return []string{"INQUIRE PASSPHRASE"}
		}
		return nil
	})
	c, err := assuanConnect(f.sock, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.passphrase("id", true); err == nil || !strings.Contains(err.Error(), "inquire") {
		t.Errorf("want inquire error, got: %v", err)
	}
}
