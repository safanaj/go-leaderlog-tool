package main

// A minimal gpg-agent client, speaking the Assuan protocol directly over
// the agent's Unix socket — pure Go, no `gpg` binary, no os/exec, no
// gpg-agent spawning. This is the same protocol GnuPG's own tools speak.
//
// The socket is located via $GPG_AGENT_INFO (format "socket:pid:version" —
// the classic value gpg-agent exports in the session, e.g.
// /run/user/1000/gnupg/S.gpg-agent:0:1), then the conventional locations:
// $GNUPGHOME/S.gpg-agent, ~/.gnupg/S.gpg-agent, and the relocated per-user
// sockets under $XDG_RUNTIME_DIR/gnupg (GnuPG >= 2.1 moves the socket there
// and leaves no S.gpg-agent in the homedir, so the env var is the reliable
// way to find it).
//
// When a usable agent is found it is THE passphrase source, and llt never
// prompts on its own terminal: GET_PASSPHRASE --no-ask probes the agent's
// cache (a hit means no prompt at all), and on a miss the agent's own
// pinentry asks the user — after which the agent caches the passphrase for
// its cache TTL, so subsequent runs within the TTL are silent. A wrong
// (stale) cached passphrase is cleared and re-asked once; a canceled
// pinentry aborts. With no usable agent socket, gpg.go falls back to the
// /dev/tty prompt (and LLT_GPG_PASSPHRASE always bypasses everything).

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"
)

// gpgAgentSockets resolves the agent sockets to try. A variable so tests
// can point it at a fake agent (and away from any real one).
var gpgAgentSockets = gpgAgentSocketCandidates

// gpgAgentSocketCandidates returns the gpg-agent sockets to try, in order:
// $GPG_AGENT_INFO's path, the classic homedir sockets, then the relocated
// per-user runtime-dir sockets (GnuPG >= 2.1). The first socket that
// connects and greets is used.
func gpgAgentSocketCandidates() []string {
	var out []string
	add := func(p string) {
		if p == "" {
			return
		}
		for _, seen := range out {
			if seen == p {
				return
			}
		}
		out = append(out, p)
	}
	// The classic session export: "socket:pid:version".
	if info := os.Getenv("GPG_AGENT_INFO"); info != "" {
		if i := strings.IndexByte(info, ':'); i > 0 {
			add(info[:i])
		} else {
			add(info)
		}
	}
	home := os.Getenv("GNUPGHOME")
	if home == "" {
		if uhd, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(uhd, ".gnupg")
		}
	}
	if home != "" {
		add(filepath.Join(home, "S.gpg-agent"))
	}
	run := os.Getenv("XDG_RUNTIME_DIR")
	if run == "" {
		run = "/run/user/" + strconv.Itoa(os.Getuid())
	}
	add(filepath.Join(run, "gnupg", "S.gpg-agent"))
	if dirs, err := filepath.Glob(filepath.Join(run, "gnupg", "d.*", "S.gpg-agent")); err == nil {
		for _, p := range dirs {
			add(p)
		}
	}
	return out
}

// gpgAgentConnect returns a client for the first usable agent socket, or
// nil when no agent is reachable (in which case gpg.go prompts on /dev/tty).
func gpgAgentConnect() *assuanClient {
	for _, sock := range gpgAgentSockets() {
		c, err := assuanConnect(sock, 2*time.Second)
		if err != nil {
			continue
		}
		return c
	}
	return nil
}

// assuanClient is a connection to a gpg-agent speaking Assuan: one command
// line in, status/data lines out, terminated by OK or ERR.
type assuanClient struct {
	conn net.Conn
	r    *bufio.Reader
}

// assuanConnect dials the socket and reads the server greeting ("OK ...").
func assuanConnect(sock string, timeout time.Duration) (*assuanClient, error) {
	conn, err := net.DialTimeout("unix", sock, timeout)
	if err != nil {
		return nil, err
	}
	c := &assuanClient{conn: conn, r: bufio.NewReader(conn)}
	conn.SetReadDeadline(time.Now().Add(timeout))
	greeting, err := c.r.ReadString('\n')
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("no greeting from %s: %w", sock, err)
	}
	if !strings.HasPrefix(strings.TrimRight(greeting, "\r\n"), "OK") {
		conn.Close()
		return nil, fmt.Errorf("unexpected greeting from %s: %q", sock, greeting)
	}
	conn.SetReadDeadline(time.Time{})
	return c, nil
}

func (c *assuanClient) Close() error { return c.conn.Close() }

// cmd sends one command and collects its reply. Data (D) lines are
// percent-unescaped and concatenated; status (S) lines are skipped; the
// reply ends at OK (nil error) or ERR (the raw line as the error). An
// INQUIRE would deadlock a client that cannot feed data, so it is refused.
func (c *assuanClient) cmd(timeout time.Duration, line string) ([]byte, error) {
	data, _, err := c.cmdWithStatus(timeout, line)
	return data, err
}

// cmdWithStatus is cmd but also collects the server's status (S) lines —
// with the "S " prefix stripped — for commands that reply on them
// (KEYINFO --list answers entirely with S lines).
func (c *assuanClient) cmdWithStatus(timeout time.Duration, line string) ([]byte, []string, error) {
	return c.cmdLoop(timeout, line, nil)
}

// cmdInquireData is cmd for commands that answer an INQUIRE with data:
// on "INQUIRE CIPHERTEXT" (PKDECRYPT) the client sends data as D lines
// followed by END — the D-line escaping (percent-only: '%', CR, LF; spaces
// and '+' literal) is what libassuan itself applies on send (verified
// against libassuan 2.5.7 assuan-buffer.c). Any other INQUIRE still gets
// CAN, matching the GnuPG tools' tolerance (the live PKDECRYPT runs never
// answered anything but CIPHERTEXT).
func (c *assuanClient) cmdInquireData(timeout time.Duration, line string, data []byte) ([]byte, []string, error) {
	return c.cmdLoop(timeout, line, data)
}

// cmdLoop drives one command round-trip. inquireData, when non-nil, is
// the answer to an INQUIRE CIPHERTEXT; without it an INQUIRE is refused
// with CAN (an inquire the client cannot answer would deadlock).
func (c *assuanClient) cmdLoop(timeout time.Duration, line string, inquireData []byte) ([]byte, []string, error) {
	if timeout > 0 {
		c.conn.SetReadDeadline(time.Now().Add(timeout))
	} else {
		c.conn.SetReadDeadline(time.Time{})
	}
	if _, err := c.conn.Write([]byte(line + "\n")); err != nil {
		return nil, nil, err
	}
	var data []byte
	var statuses []string
	for {
		resp, err := c.r.ReadString('\n')
		if err != nil {
			return data, statuses, err
		}
		resp = strings.TrimRight(resp, "\r\n")
		switch {
		case resp == "D" || strings.HasPrefix(resp, "D "):
			chunk, err := assuanUnescape(strings.TrimPrefix(strings.TrimPrefix(resp, "D"), " "))
			if err != nil {
				return data, statuses, err
			}
			data = append(data, chunk...)
		case resp == "S" || strings.HasPrefix(resp, "S "):
			statuses = append(statuses, strings.TrimPrefix(strings.TrimPrefix(resp, "S"), " "))
		case resp == "#":
			// comment line: ignore
		case strings.HasPrefix(resp, "INQUIRE"):
			if inquireData != nil && strings.HasPrefix(resp, "INQUIRE CIPHERTEXT") {
				if err := c.writeInquireData(inquireData); err != nil {
					return data, statuses, err
				}
				inquireData = nil
				continue
			}
			_, _ = c.conn.Write([]byte("CAN\n"))
			return data, statuses, fmt.Errorf("unexpected inquire: %q", resp)
		case strings.HasPrefix(resp, "OK"):
			return data, statuses, nil
		case strings.HasPrefix(resp, "ERR"):
			return data, statuses, fmt.Errorf("%s", resp)
		default:
			// unknown line: ignore, the terminal OK/ERR is what matters
		}
	}
}

// assuanInquireChunk is the D-line chunk size for INQUIRE answers (well
// below the 1002-byte Assuan line limit). A variable so tests can exercise
// the chunking path.
var assuanInquireChunk = 512

// writeInquireData sends data as the answer to an INQUIRE: percent-escaped
// D lines (chunked well below the 1002-byte Assuan line limit; only '%',
// CR and LF are escaped, spaces and '+' stay literal on D lines) followed
// by the terminating END.
func (c *assuanClient) writeInquireData(data []byte) error {
	for len(data) > 0 {
		chunk := data
		if len(chunk) > assuanInquireChunk {
			chunk = chunk[:assuanInquireChunk]
		}
		var line strings.Builder
		line.WriteString("D ")
		for _, b := range chunk {
			switch b {
			case '%':
				line.WriteString("%25")
			case '\r':
				line.WriteString("%0D")
			case '\n':
				line.WriteString("%0A")
			default:
				line.WriteByte(b)
			}
		}
		if _, err := c.conn.Write([]byte(line.String() + "\n")); err != nil {
			return err
		}
		data = data[len(chunk):]
	}
	_, err := c.conn.Write([]byte("END\n"))
	return err
}

// passphrase runs GET_PASSPHRASE (always with --data: the passphrase comes
// back on percent-escaped D lines). With ask=false it adds --no-ask, i.e.
// it only consults the agent's cache (a miss is an ERR, which the caller
// treats as "not cached"). With ask=true the agent's pinentry prompts the
// user — unbounded read deadline, thinking at a pinentry is allowed — and
// the agent caches the passphrase under the cache id afterwards.
//
// cacheID must be a single token (no spaces); the display strings are
// passed through verbatim by the agent, so they stay single words too.
func (c *assuanClient) passphrase(cacheID string, ask bool) ([]byte, error) {
	line := "GET_PASSPHRASE --data"
	timeout := 5 * time.Second
	if ask {
		line += " " + cacheID + " retry Passphrase: llt-vrf-skey"
		timeout = 0
	} else {
		line += " --no-ask " + cacheID + " retry Passphrase: llt-vrf-skey"
	}
	return c.cmd(timeout, line)
}

// assuanEscape encodes an Assuan command argument the way GnuPG's own
// tools do (verified against a live agent: SETKEYDESC round-trips with
// these escapes; '+' decodes back to a space, %0A to a newline):
// '%' as %25, space as '+', CR/LF as %0D/%0A.
func assuanEscape(s string) string {
	return strings.NewReplacer("%", "%25", " ", "+", "\r", "%0D", "\n", "%0A").Replace(s)
}

// keygrips lists the keygrips of the secret keys the agent serves from its
// private-keys-v1.d directory. Keys living on a smartcard (type C) are
// skipped: READKEY cannot match them to a public keyring candidate.
func (c *assuanClient) keygrips() ([]string, error) {
	_, statuses, err := c.cmdWithStatus(5*time.Second, "KEYINFO --list")
	if err != nil {
		return nil, err
	}
	var grips []string
	for _, s := range statuses {
		// "KEYINFO <hexgrip> <type> <serial> <idstr> <cache> <protection> ..."
		// with type D for a private-keys-v1.d key, C for a card one.
		f := strings.Fields(s)
		if len(f) >= 3 && f[0] == "KEYINFO" && f[2] == "D" {
			grips = append(grips, f[1])
		}
	}
	return grips, nil
}

// readKey returns the public part of grip's key as a canonical
// S-expression. It never asks a passphrase — the public part is cached in
// the agent's private-keys-v1.d metadata.
func (c *assuanClient) readKey(grip string) ([]byte, error) {
	return c.cmd(5*time.Second, "READKEY "+grip)
}

// pkdecrypt asks the agent to perform the private-key decryption of encval
// (the canonical (enc-val ...) S-expression of the message's session-key
// packet) with grip's secret key, returning the raw value the agent
// computed: the still-PKCS#1-padded RSA frame, or the ECDH shared point.
// This is the command `gpg -d` itself uses, with the same division of
// labor: the private key never leaves the agent (the post-processing —
// unpadding, KDF, unwrap — is the caller's, exactly as it is g10's).
// Because the key is *used* in the agent rather than exported, the
// unprotect runs with CACHE_MODE_NORMAL and lands in the agent's RAM
// cache: the pinentry fires at most once per agent lifetime, and keys on
// smartcards decrypt too (the agent diverts to the card). padding reports
// the agent's "S PADDING" status: -1 unknown (the software path), 0 when
// the card already stripped the PKCS#1 padding.
func (c *assuanClient) pkdecrypt(grip string, encval []byte, desc string) (value []byte, padding int, err error) {
	padding = -1
	if _, err := c.cmd(2*time.Second, "SETKEY "+grip); err != nil {
		return nil, 0, err
	}
	_, _ = c.cmd(2*time.Second, "SETKEYDESC "+assuanEscape(desc))
	data, statuses, err := c.cmdInquireData(0, "PKDECRYPT", encval)
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "cancel") {
			return nil, 0, fmt.Errorf("the pinentry was canceled: %w", err)
		}
		return nil, 0, err
	}
	for _, s := range statuses {
		if v, e := strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(s, "PADDING "))); e == nil {
			padding = v
		}
	}
	root, err := parseCanonicalSexp(data)
	if err != nil {
		return nil, 0, fmt.Errorf("parsing the gpg-agent's PKDECRYPT answer: %w", err)
	}
	if a, _ := root.atom(0); string(a) != "value" {
		return nil, 0, fmt.Errorf("unexpected PKDECRYPT answer (want a (value ...) S-expression)")
	}
	v, ok := root.atom(1)
	if !ok || len(v) == 0 {
		return nil, 0, fmt.Errorf("the PKDECRYPT answer carries no value")
	}
	return v, padding, nil
}

// (best effort — errors are ignored): the controlling terminal for tty
// pinentries, and DISPLAY for GUI ones. GnuPG's tools do the same.
func (c *assuanClient) setPinentryContext() {
	if tty := controllingTTY(); tty != "" {
		_, _ = c.cmd(2*time.Second, "OPTION ttyname="+tty)
		if t := os.Getenv("TERM"); t != "" {
			_, _ = c.cmd(2*time.Second, "OPTION ttytype="+t)
		}
	}
	if d := os.Getenv("DISPLAY"); d != "" {
		_, _ = c.cmd(2*time.Second, "OPTION display="+d)
	}
}

// controllingTTY returns the terminal llt is running on, if any (checked on
// stdin, stdout and stderr in turn).
func controllingTTY() string {
	for _, f := range []*os.File{os.Stdin, os.Stdout, os.Stderr} {
		if term.IsTerminal(int(f.Fd())) {
			if tty, err := os.Readlink(fmt.Sprintf("/dev/fd/%d", f.Fd())); err == nil && strings.HasPrefix(tty, "/dev/") {
				return tty
			}
		}
	}
	return ""
}

// assuanUnescape decodes Assuan percent-escaping: %XX sequences (the agent
// escapes '%' as %25 and control chars; spaces and '+' are literal on the
// wire, verified against a live gpg-agent).
func assuanUnescape(s string) ([]byte, error) {
	var out []byte
	for i := 0; i < len(s); i++ {
		if s[i] != '%' {
			out = append(out, s[i])
			continue
		}
		if i+2 >= len(s) {
			return nil, fmt.Errorf("truncated percent-escape in %q", s)
		}
		v, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
		if err != nil {
			return nil, fmt.Errorf("invalid percent-escape in %q", s)
		}
		out = append(out, byte(v))
		i += 2
	}
	return out, nil
}
