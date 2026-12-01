package main

// GPG-encrypted VRF signing keys.
//
// A pool's VRF skey can be kept encrypted at rest (e.g. the output of
// `gpg -e vrf.skey > vrf.skey.gpg`) and decrypted in-process at run time, so
// the plaintext key never appears on a command line, in a config file or in
// a process listing — --vrf-skey-cborhex can be dropped from daily
// invocations entirely.
//
// Decryption uses the ProtonMail/go-crypto OpenPGP implementation in this
// process: no `gpg` binary is executed, no keyring daemon or environment is
// assumed. The tool reads a secret-keyring file, selects the private key
// (--vrf-skey-gpg-key: key id, fingerprint or identity substring; the
// message itself also carries the recipient key ids), unlocks it with a
// passphrase taken from the LLT_GPG_PASSPHRASE environment variable
// (automation), from a usable gpg-agent ($GPG_AGENT_INFO etc. — see
// gpgagent.go: its cache or its pinentry, no llt prompt), or from a /dev/tty
// prompt when no agent is reachable; and decrypts — and, when the file is
// signed, verifies — the message. The decrypted payload is the standard
// cardano-cli skey JSON ({"cborHex": ...}) or a raw CBOR-hex string, which
// flows into the same vrfSeedFromCborHex path as --vrf-skey-cborhex.
//
// NOTE on GnuPG >= 2.1: secret keys no longer live in secring.gpg (they are
// split across private-keys-v1.d/), which no OpenPGP library parses. Export
// the needed key once into the classic transferable-secret-key format this
// tool reads (gpg asks for the key's passphrase during the export; the
// exported material stays passphrase-protected, and llt asks for that same
// passphrase at run time — via the gpg-agent when one is running, else on
// the terminal):
//
//	gpg --export-secret-keys 0xKEYID > ~/.gnupg/secring.gpg
//	chmod 600 ~/.gnupg/secring.gpg

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
	"golang.org/x/term"
)

// gpgPassphraseEnv is the environment variable supplying the secret-keyring
// passphrase for non-interactive use. The passphrase is never stored in the
// config file.
const gpgPassphraseEnv = "LLT_GPG_PASSPHRASE"

// vrfSkeyFromGpgFile decrypts the GPG-encrypted VRF skey at file and returns
// its CBOR hex. keySpec optionally selects the private key in the keyring
// (key id / fingerprint / identity substring; ignored by the command
// keyring — gpg picks its own key). keyringPath selects the behavior (see
// resolveGpgKeyring): "agent" (gpgKeyringAgent) has the running gpg-agent
// perform the private-key decryption itself via its PKDECRYPT command
// (gpgagentpkd.go) — the secret key never leaves the agent; "command"
// (gpgKeyringCommand) runs the configured command (gpgcmd.go); a path is a
// secret-keyring file; unset auto-resolves agent → command → the default
// secring. prompt supplies the passphrase and unlocks keys on the secring
// path (see gpgPassphrasePrompt; the parameter exists so tests can inject
// one; the agent and command paths never prompt — their passphrase is the
// agent's/gpg's own pinentry).
func vrfSkeyFromGpgFile(file, keySpec, keyringPath string, prompt openpgp.PromptFunction) (string, error) {
	msg, err := os.ReadFile(expandHomePath(file))
	if err != nil {
		return "", fmt.Errorf("reading the encrypted VRF skey %s: %w", file, err)
	}
	mode, secringPath := resolveGpgKeyring(keyringPath)
	if keyringPath == "" {
		fmt.Fprintf(os.Stderr, "gpg keyring: %s (auto: agent → command → secring)\n", gpgKeyringLabel(mode, secringPath))
	}
	switch mode {
	case gpgKeyringAgent:
		// The agent path is self-contained: it resolves the public keyring
		// candidates itself, asks the agent to PKDECRYPT the session key, and
		// decrypts the payload with go-crypto's packet API. Its passphrase
		// (to unprotect the key in the agent) is asked by the agent's own
		// pinentry, and only the first time the agent uses that key.
		plain, err := gpgAgentDecryptMessage(file, msg, keySpec)
		if err != nil {
			return "", err
		}
		cborHex, err := cborHexFromSkeyBytes(plain)
		if err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
		return cborHex, nil
	case gpgKeyringCommand:
		if keySpec != "" {
			fmt.Fprintf(os.Stderr, "warning: --vrf-skey-gpg-key %q is ignored by the command keyring (gpg picks the key; add -u/--local-user to the command if you need it)\n", keySpec)
		}
		plain, err := gpgCommandDecrypt(file, gpgCommandOrDefault())
		if err != nil {
			return "", err
		}
		cborHex, err := cborHexFromSkeyBytes(plain)
		if err != nil {
			return "", fmt.Errorf("%s: %w", file, err)
		}
		return cborHex, nil
	}
	keyringPath = secringPath
	keyringDesc := keyringPath
	ents, err := gpgKeyringEntities(keyringPath)
	if err != nil {
		return "", err
	}
	if keySpec != "" {
		ents = gpgFilterEntities(ents, keySpec)
		if len(ents) == 0 {
			return "", fmt.Errorf("no private key matching %q in %s", keySpec, keyringDesc)
		}
	}

	msgReader, err := gpgMessageReader(msg)
	if err != nil {
		return "", fmt.Errorf("%s: %w", file, err)
	}
	md, err := openpgp.ReadMessage(msgReader, ents, prompt, nil)
	if err != nil {
		return "", fmt.Errorf("decrypting %s: %w (private key for it in %s?)", file, err, keyringDesc)
	}
	if !md.IsEncrypted {
		return "", fmt.Errorf("%s is not an encrypted message; refusing to treat a plaintext key file as --vrf-skey-gpg-file", file)
	}
	plain, err := io.ReadAll(md.UnverifiedBody)
	if err != nil {
		return "", fmt.Errorf("reading the decrypted VRF skey from %s: %w", file, err)
	}
	if md.IsSigned && md.SignedBy == nil {
		// Integrity is still guaranteed by the encryption (the private key
		// and passphrase), but say so instead of failing silently.
		fmt.Fprintf(os.Stderr, "warning: %s is signed by a key not in %s; signature not verified\n", file, keyringDesc)
	}
	if md.SignatureError != nil {
		return "", fmt.Errorf("signature check failed for %s: %w", file, md.SignatureError)
	}
	cborHex, err := cborHexFromSkeyBytes(plain)
	if err != nil {
		return "", fmt.Errorf("%s: %w", file, err)
	}
	return cborHex, nil
}

// defaultGpgKeyringPath returns the conventional secret keyring location:
// $GNUPGHOME/secring.gpg, else ~/.gnupg/secring.gpg.
func defaultGpgKeyringPath() string {
	home := os.Getenv("GNUPGHOME")
	if home == "" {
		if uhd, err := os.UserHomeDir(); err == nil {
			home = filepath.Join(uhd, ".gnupg")
		} else {
			return "secring.gpg" // no home: the read error will say so
		}
	}
	return filepath.Join(home, "secring.gpg")
}

// gpgKeyringEntities reads a secret keyring in binary or armored form.
func gpgKeyringEntities(path string) (openpgp.EntityList, error) {
	data, err := os.ReadFile(expandHomePath(path))
	if err != nil {
		return nil, fmt.Errorf("reading the GPG secret keyring %s: %w", path, err)
	}
	if ents, err := openpgp.ReadKeyRing(bytes.NewReader(data)); err == nil {
		return ents, nil
	}
	ents, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("parsing the GPG secret keyring %s (want a binary or armored keyring, e.g. `gpg --export-secret-keys KEYID > %s`): %w", path, path, err)
	}
	return ents, nil
}

// gpgMessageReader returns a reader of the OpenPGP message in data, which
// may be binary packets or ASCII-armored. Binary data that cannot be an
// OpenPGP packet stream (the first packet's tag byte always has the high bit
// set) is rejected up front with a helpful message — e.g. a plaintext skey
// JSON offered by mistake.
func gpgMessageReader(data []byte) (io.Reader, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && bytes.HasPrefix(trimmed, []byte("-----BEGIN")) {
		block, err := armor.Decode(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("decoding the ASCII armor: %w", err)
		}
		if block.Type != "PGP MESSAGE" {
			return nil, fmt.Errorf("armored block is %q, want \"PGP MESSAGE\"", block.Type)
		}
		return block.Body, nil
	}
	if len(trimmed) == 0 || trimmed[0]&0x80 == 0 {
		return nil, fmt.Errorf("not an encrypted message (does not look like OpenPGP data — a plaintext skey belongs in --vrf-skey-cborhex)")
	}
	return bytes.NewReader(data), nil
}

// gpgFilterEntities returns the entities matching the key spec: a key id
// (long or short), a fingerprint or unambiguous fingerprint prefix (all hex,
// 0x optional, case-insensitive), or a case-insensitive substring of a user
// id (name, comment or email).
func gpgFilterEntities(el openpgp.EntityList, spec string) openpgp.EntityList {
	norm := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(spec), "0x")))
	out := openpgp.EntityList{}
	for _, e := range el {
		if gpgKeySpecMatches(norm, e) {
			out = append(out, e)
		}
	}
	return out
}

// gpgKeySpecMatches reports whether norm (already lowercased, 0x stripped)
// matches the entity. Hex specs of at least 8 characters match key ids and
// fingerprint prefixes of the primary key or any subkey; anything else
// matches as a user-id substring.
func gpgKeySpecMatches(norm string, e *openpgp.Entity) bool {
	if norm == "" {
		return false
	}
	hexish := len(norm) >= 8 && isHexString(norm)
	if !hexish {
		for name := range e.Identities {
			if strings.Contains(strings.ToLower(name), norm) {
				return true
			}
		}
		return false
	}
	for _, pk := range gpgEntityPublicKeys(e) {
		fp := fmt.Sprintf("%x", pk.Fingerprint)
		id := fmt.Sprintf("%016x", pk.KeyId)
		short := fmt.Sprintf("%08x", uint32(pk.KeyId))
		if norm == id || norm == short || norm == fp || strings.HasPrefix(fp, norm) {
			return true
		}
	}
	return false
}

// gpgEntityPublicKeys returns the entity's primary public key and its
// subkeys' public keys.
func gpgEntityPublicKeys(e *openpgp.Entity) []*packet.PublicKey {
	out := []*packet.PublicKey{e.PrimaryKey}
	for i := range e.Subkeys {
		out = append(out, e.Subkeys[i].PublicKey)
	}
	return out
}

// isHexString reports whether s consists solely of hex digits.
func isHexString(s string) bool {
	for _, c := range s {
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// gpgPassphrasePrompt is the PromptFunction handed to openpgp.ReadMessage.
// The ProtonMail/go-crypto contract has the prompt *itself* unlock the
// candidate keys (returning a passphrase only serves symmetric encryption,
// which we refuse); a prompt that unlocks nothing must error, or ReadMessage
// would loop. The passphrase is resolved in order: the LLT_GPG_PASSPHRASE
// env var; a usable gpg-agent (gpgagent.go — its cache, or its pinentry,
// which the agent then caches: no llt prompt at all); and only when no
// agent is reachable, a no-echo prompt on the controlling terminal.
func gpgPassphrasePrompt(keys []openpgp.Key, symmetric bool) ([]byte, error) {
	if symmetric {
		return nil, fmt.Errorf("the encrypted VRF skey is symmetrically encrypted; encrypt it to your own public key instead")
	}
	if len(keys) == 0 {
		return nil, fmt.Errorf("no encrypted private key to unlock")
	}
	keyID := fmt.Sprintf("%016X", keys[0].PublicKey.KeyId)
	unlock := func(pass []byte) bool {
		unlocked := 0
		for i := range keys {
			if keys[i].PrivateKey == nil {
				continue
			}
			if err := keys[i].PrivateKey.Decrypt(pass); err == nil {
				unlocked++
			}
		}
		return unlocked > 0
	}

	// 1. the environment variable — explicit override for automation.
	if p := os.Getenv(gpgPassphraseEnv); p != "" {
		if !unlock([]byte(p)) {
			return nil, fmt.Errorf("the passphrase from %s did not unlock key %s — wrong passphrase?", gpgPassphraseEnv, keyID)
		}
		return nil, nil
	}

	// 2. a usable gpg-agent is THE passphrase source: cached value, or its
	//    pinentry (the agent caches the answer for its TTL, so later runs in
	//    the same window are prompt-free). llt never prompts on its own here.
	if c := gpgAgentConnect(); c != nil {
		defer c.Close()
		c.setPinentryContext()
		cacheID := gpgPassphraseCacheID(keys[0])
		// Any ERR from --no-ask just means "not cached".
		p, _ := c.passphrase(cacheID, false)
		for attempt := 0; attempt < 2; attempt++ {
			if p == nil {
				var err error
				p, err = c.passphrase(cacheID, true)
				if err != nil {
					return nil, gpgAgentAskError(err)
				}
				if len(p) == 0 {
					return nil, fmt.Errorf("gpg-agent returned an empty passphrase for key %s", keyID)
				}
			}
			if unlock(p) {
				return nil, nil
			}
			// A stale cached passphrase: drop the agent's entry and ask fresh.
			_, _ = c.cmd(2*time.Second, "CLEAR_PASSPHRASE "+cacheID)
			p = nil
		}
		return nil, fmt.Errorf("the passphrase from gpg-agent did not unlock key %s — wrong passphrase?", keyID)
	}

	// 3. no agent: the terminal prompt (injectable for tests).
	pass, err := gpgTtyPassphrase()
	if err != nil {
		return nil, err
	}
	if !unlock(pass) {
		return nil, fmt.Errorf("the passphrase did not unlock key %s — wrong passphrase for this keyring?", keyID)
	}
	return nil, nil
}

// gpgPassphraseCacheID is the gpg-agent cache id for the passphrase of the
// key the message is encrypted to: "llt-vrf-skey:<key id>". Stable across
// runs, unique per key (a key-id collision would at worst serve a wrong
// cached passphrase, which is cleared and re-asked). Kept under 50 chars:
// a live gpg-agent rejects longer cache ids ("invalid length of cacheID").
func gpgPassphraseCacheID(k openpgp.Key) string {
	return fmt.Sprintf("llt-vrf-skey:%016X", k.PublicKey.KeyId)
}

// gpgAgentAskError turns an ERR from the agent's ask into a user-facing
// error. A canceled pinentry is the user saying stop — no fallback prompt.
func gpgAgentAskError(err error) error {
	if strings.Contains(strings.ToLower(err.Error()), "cancel") {
		return fmt.Errorf("the pinentry was canceled: %w", err)
	}
	return fmt.Errorf("gpg-agent did not provide the passphrase: %w (set %s to bypass the agent)", err, gpgPassphraseEnv)
}

// gpgTtyPassphrase is the terminal-prompt function used by the no-agent
// path; a variable so tests can inject one instead of needing a /dev/tty.
var gpgTtyPassphrase = gpgPassphrase

// gpgPassphrase prompts for the secret-keyring passphrase on the
// controlling terminal, no echo. It is never read from the config file,
// and the env var is handled by the callers.
func gpgPassphrase() ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("cannot prompt for the GPG passphrase (no agent and no controlling terminal): set %s", gpgPassphraseEnv)
	}
	defer tty.Close()
	fmt.Fprintf(tty, "gpg keyring passphrase: ")
	b, err := term.ReadPassword(int(tty.Fd()))
	fmt.Fprintln(tty)
	if err != nil {
		return nil, fmt.Errorf("reading the passphrase: %w", err)
	}
	if len(b) == 0 {
		return nil, fmt.Errorf("empty passphrase")
	}
	return b, nil
}
