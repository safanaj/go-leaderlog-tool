package main

// The command keyring (--vrf-skey-gpg-keyring command, config
// vrf-skey.keyring: command): an explicit, optional opt-out of the
// in-process decryption — llt runs the configured command (default:
// `gpg --batch --quiet --decrypt`) with the encrypted file path as its
// LAST argument and reads the decrypted payload from stdout. The gpg
// binary then handles everything itself: keyboxd homes (no pubring.gpg
// bridge), smartcards, and any algorithm it will ever support. This is
// the ONLY os/exec in llt, and only by explicit user choice (or as the
// middle step of the unset-keyring auto chain); the built-in paths
// (agent, secring) stay pure Go.
//
// The contract is deliberately minimal: no shell is involved (the
// command string is split on spaces, no quoting — put wrappers in a
// script file if they need spaces), the file arrives as a single argv
// element, the plaintext must land on stdout, diagnostics on stderr
// are surfaced in errors (gpg explains its own failures there), and
// the passphrase is gpg's business (its agent/pinentry — the same
// at-most-once-per-agent-lifetime silence; never argv, never env).

import (
	"bytes"
	"fmt"
	"os/exec"
	"strings"
)

// gpgKeyringCommand is the --vrf-skey-gpg-keyring sentinel value that
// selects the command keyring: run the configured command to decrypt.
const gpgKeyringCommand = "command"

// gpgDefaultCommand is the command the command keyring uses when
// --vrf-skey-gpg-command / vrf-skey.command is unset. --batch so gpg
// fails instead of waiting on a prompt that cannot be answered; --quiet
// keeps the "encrypted with ..." commentary out of the stderr tail.
var gpgDefaultCommand = "gpg --batch --quiet --decrypt"

// gpgCommandOrDefault returns the configured command, or the default.
func gpgCommandOrDefault() string {
	if vrfSkeyGpgCommand != "" {
		return vrfSkeyGpgCommand
	}
	return gpgDefaultCommand
}

// resolveGpgKeyring picks the keyring behavior for keyringPath:
// gpgKeyringAgent, gpgKeyringCommand, or a secring path. An *unset*
// keyring auto-resolves — the running gpg-agent, else the command
// binary, else the conventional secring location — so the default
// behavior on a desktop is the pure-Go agent path and os/exec only
// happens when there is no agent to talk to. Explicit values are taken
// literally: "agent"/"command" never fall back, a path that cannot be
// read is an error like today.
func resolveGpgKeyring(keyringPath string) (mode, secringPath string) {
	switch {
	case keyringPath == gpgKeyringAgent:
		return gpgKeyringAgent, ""
	case keyringPath == gpgKeyringCommand:
		return gpgKeyringCommand, ""
	case keyringPath == "":
		if c := gpgAgentConnect(); c != nil {
			c.Close() // a probe only: the decrypt opens its own connection
			return gpgKeyringAgent, ""
		}
		if gpgCommandAvailable(gpgCommandOrDefault()) {
			return gpgKeyringCommand, ""
		}
		return "", defaultGpgKeyringPath()
	default:
		return "", keyringPath
	}
}

// gpgKeyringLabel renders the auto-resolved mode for the one-line note
// (mirrors "using config file: ..."): which of the three behaviors the
// unset keyring picked.
func gpgKeyringLabel(mode, secringPath string) string {
	switch mode {
	case gpgKeyringAgent:
		return "the running gpg-agent"
	case gpgKeyringCommand:
		return fmt.Sprintf("the command %q", gpgCommandOrDefault())
	default:
		return secringPath
	}
}

// gpgCommandAvailable reports whether the command's binary can be
// found (the auto chain's "command if available" test). A command with
// a path separator is checked directly, a bare name via PATH.
func gpgCommandAvailable(command string) bool {
	fields := strings.Fields(command)
	if len(fields) == 0 {
		return false
	}
	_, err := exec.LookPath(fields[0])
	return err == nil
}

// gpgCommandDecrypt runs command with file as its last argument and
// returns the plaintext it wrote to stdout. gpg's stderr is kept for
// the error paths (it names the missing key, the bad passphrase, the
// canceled pinentry — everything llt would otherwise diagnose itself),
// and a canceled pinentry is mapped to the same message shape the agent
// path uses.
func gpgCommandDecrypt(file, command string) ([]byte, error) {
	argv := strings.Fields(command)
	if len(argv) == 0 {
		return nil, fmt.Errorf("the command keyring needs --vrf-skey-gpg-command (config vrf-skey.command) to be non-empty")
	}
	// gpg (and any sane tool) does not expand "~" — that is a shell thing;
	// the path is one argv element, so expand it here.
	argv = append(argv, expandHomePath(file))
	cmd := exec.Command(argv[0], argv[1:]...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		if strings.Contains(strings.ToLower(stderr.String()), "cancel") {
			return nil, fmt.Errorf("the pinentry was canceled: %s", gpgStderrTail(&stderr))
		}
		return nil, fmt.Errorf("%s failed (%w): %s", argv[0], err, gpgStderrTail(&stderr))
	}
	if stdout.Len() == 0 {
		return nil, fmt.Errorf("%s wrote no plaintext on stdout: %s", argv[0], gpgStderrTail(&stderr))
	}
	return stdout.Bytes(), nil
}

// gpgStderrTail renders the tail of a command's stderr for an error:
// trimmed, with newlines folded to "; ", bounded so a verbose command
// cannot flood the message.
func gpgStderrTail(stderr *bytes.Buffer) string {
	s := stderr.String()
	if len(s) > 500 {
		s = "…" + s[len(s)-500:]
	}
	s = strings.TrimSpace(s)
	s = strings.Join(strings.Fields(s), " ")
	if s == "" {
		return "(no output on stderr)"
	}
	return s
}
