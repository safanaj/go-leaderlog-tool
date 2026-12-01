package main

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
)

// All fixtures here are generated in-process with ProtonMail/go-crypto —
// no gpg binary, no GNUPGHOME, no host keyring is touched.
//
// The fixtures mirror the real-world flow: a message is signed/encrypted
// while the key is unlocked (gpg does that with its passphrase), then the
// key is passphrase-protected and written to the secret keyring, and llt
// unlocks it again at read time.

// newGpgTestEntity creates a fresh, unprotected OpenPGP entity. Protect it
// with protectEntity *after* signing messages and *before* writing the
// keyring.
func newGpgTestEntity(t *testing.T, email string) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("llt test", "fixtures", email, nil)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// protectEntity passphrase-protects the entity's private keys.
func protectEntity(t *testing.T, e *openpgp.Entity, passphrase string) {
	t.Helper()
	if err := e.EncryptPrivateKeys([]byte(passphrase), nil); err != nil {
		t.Fatal(err)
	}
}

// writeGpgKeyring serializes the entities (private material included) into a
// secret-keyring file, binary or armored. Protected entities serialize
// without re-signing (an encrypted key cannot re-sign its self-signatures).
func writeGpgKeyring(t *testing.T, ents []*openpgp.Entity, armored bool) string {
	t.Helper()
	var buf bytes.Buffer
	var out io.Writer = &buf
	if armored {
		aw, err := armor.Encode(&buf, "PGP PRIVATE KEY BLOCK", nil)
		if err != nil {
			t.Fatal(err)
		}
		out = aw
	}
	for _, e := range ents {
		if err := e.SerializePrivateWithoutSigning(out, nil); err != nil {
			t.Fatal(err)
		}
	}
	if aw, ok := out.(io.Closer); ok {
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	p := filepath.Join(t.TempDir(), "secring.gpg")
	if err := os.WriteFile(p, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// writeGpgSkeyMessage encrypts (and optionally signs) the skey payload to
// the recipient entity, writing a binary or armored message file. The
// signer's key must be unprotected at call time.
func writeGpgSkeyMessage(t *testing.T, to, signer *openpgp.Entity, payload string, armored bool) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "vrf.skey.gpg")
	f, err := os.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out io.Writer = f
	if armored {
		aw, err := armor.Encode(f, "PGP MESSAGE", nil)
		if err != nil {
			t.Fatal(err)
		}
		out = aw
	}
	ew, err := openpgp.Encrypt(out, []*openpgp.Entity{to}, signer, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if aw, ok := out.(io.Closer); ok {
		if err := aw.Close(); err != nil {
			t.Fatal(err)
		}
	}
	return p
}

// testPrompt is an injectable passphrase prompt matching the
// ProtonMail/go-crypto contract: it unlocks the candidate keys itself and
// must error when nothing unlocks (else ReadMessage would loop forever).
func testPrompt(passphrase string) openpgp.PromptFunction {
	return func(keys []openpgp.Key, symmetric bool) ([]byte, error) {
		if symmetric {
			return nil, fmt.Errorf("unexpected symmetric prompt")
		}
		unlocked := 0
		for i := range keys {
			if err := keys[i].PrivateKey.Decrypt([]byte(passphrase)); err == nil {
				unlocked++
			}
		}
		if unlocked == 0 {
			return nil, fmt.Errorf("the passphrase did not unlock the key")
		}
		return nil, nil
	}
}

// skeyJSON builds a cardano-cli-style skey JSON payload for a seed. The
// trailing 32 bytes are a stand-in public key — irrelevant to the CBOR
// parsing, which takes the leading seed.
func skeyJSON(seed []byte) string {
	return fmt.Sprintf(`{"type":"VrfSigningKey_PraosVRF","description":"VRF Signing Key","cborHex":"5840%[1]s%[1]s"}`,
		hex.EncodeToString(seed))
}

func wantCborHexFor(seed []byte) string {
	return fmt.Sprintf("5840%[1]s%[1]s", hex.EncodeToString(seed))
}

// TestVrfSkeyFromGpgFile covers the happy paths: protected key, signed and
// encrypted, binary and armored messages, JSON and raw-hex payloads, and an
// unprotected key (no prompt needed).
func TestVrfSkeyFromGpgFile(t *testing.T) {
	seed := bytes.Repeat([]byte{0x2a}, 32)
	payload := skeyJSON(seed)
	want := wantCborHexFor(seed)

	ent := newGpgTestEntity(t, "pool@example.org")
	f := writeGpgSkeyMessage(t, ent, ent, payload, false)
	af := writeGpgSkeyMessage(t, ent, ent, payload, true)
	protectEntity(t, ent, "passphrase-1")
	keyring := writeGpgKeyring(t, []*openpgp.Entity{ent}, false)

	t.Run("binary signed+encrypted JSON", func(t *testing.T) {
		got, err := vrfSkeyFromGpgFile(f, "", keyring, testPrompt("passphrase-1"))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("cborHex = %q, want %q", got, want)
		}
	})

	t.Run("armored signed+encrypted", func(t *testing.T) {
		got, err := vrfSkeyFromGpgFile(af, "", keyring, testPrompt("passphrase-1"))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("cborHex = %q, want %q", got, want)
		}
	})

	t.Run("armored keyring", func(t *testing.T) {
		kr := writeGpgKeyring(t, []*openpgp.Entity{ent}, true)
		got, err := vrfSkeyFromGpgFile(f, "", kr, testPrompt("passphrase-1"))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("cborHex = %q, want %q", got, want)
		}
	})

	t.Run("raw hex payload", func(t *testing.T) {
		hf := writeGpgSkeyMessage(t, ent, nil, hex.EncodeToString(seed), false)
		got, err := vrfSkeyFromGpgFile(hf, "", keyring, testPrompt("passphrase-1"))
		if err != nil {
			t.Fatal(err)
		}
		if got != hex.EncodeToString(seed) {
			t.Errorf("cborHex = %q, want the bare seed hex", got)
		}
	})

	t.Run("unprotected key needs no prompt", func(t *testing.T) {
		plainEnt := newGpgTestEntity(t, "nopass@example.org")
		pf := writeGpgSkeyMessage(t, plainEnt, plainEnt, payload, false)
		kr := writeGpgKeyring(t, []*openpgp.Entity{plainEnt}, false)
		got, err := vrfSkeyFromGpgFile(pf, "", kr, nil)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("cborHex = %q, want %q", got, want)
		}
	})

	t.Run("signature by unknown key warns but proceeds", func(t *testing.T) {
		// Signed by a third party whose key is not in the keyring: the
		// encryption still authenticates (only the key owner can read it),
		// so this proceeds (with a warning on stderr).
		other := newGpgTestEntity(t, "signer@example.org")
		sf := writeGpgSkeyMessage(t, ent, other, payload, false)
		got, err := vrfSkeyFromGpgFile(sf, "", keyring, testPrompt("passphrase-1"))
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("cborHex = %q, want %q", got, want)
		}
	})
}

// TestVrfSkeyFromGpgKeySpec pins the key-spec selection: identity substring,
// key id, fingerprint (with 0x, upper/lower case, prefixes) of the primary
// key or the encryption subkey — and specs that do not help.
func TestVrfSkeyFromGpgKeySpec(t *testing.T) {
	seed := bytes.Repeat([]byte{0x33}, 32)
	payload := skeyJSON(seed)
	want := wantCborHexFor(seed)

	ent := newGpgTestEntity(t, "pool@example.org")
	other := newGpgTestEntity(t, "other@example.org")
	f := writeGpgSkeyMessage(t, ent, ent, payload, false)
	protectEntity(t, ent, "passphrase-1")
	protectEntity(t, other, "passphrase-2")
	keyring := writeGpgKeyring(t, []*openpgp.Entity{ent, other}, false)
	prompt := testPrompt("passphrase-1")

	// The message is encrypted to ent's encryption subkey; specs may name
	// the entity via identity or any of its key ids / fingerprints.
	encSubkeyID := fmt.Sprintf("%016X", ent.Subkeys[0].PublicKey.KeyId)
	primaryID := fmt.Sprintf("%016X", ent.PrimaryKey.KeyId)
	primaryFP := fmt.Sprintf("%X", ent.PrimaryKey.Fingerprint)
	fpPrefix := primaryFP[:16]

	for _, spec := range []string{
		"pool@example.org",
		"POOL@EXAMPLE.ORG", // identity match is case-insensitive
		"pool@",
		primaryID,
		"0x" + primaryID,
		strings.ToLower(primaryID),
		encSubkeyID, // the subkey the message is actually encrypted to
		primaryFP,
		"0x" + primaryFP,
		strings.ToLower(primaryFP),
		fpPrefix, // unambiguous fingerprint prefix
	} {
		got, err := vrfSkeyFromGpgFile(f, spec, keyring, prompt)
		if err != nil {
			t.Errorf("spec %q: %v", spec, err)
			continue
		}
		if got != want {
			t.Errorf("spec %q: cborHex = %q", spec, got)
		}
	}

	// A spec that selects a key the message is not encrypted to cannot
	// decrypt it.
	if _, err := vrfSkeyFromGpgFile(f, "other@example.org", keyring, testPrompt("passphrase-2")); err == nil {
		t.Error("selecting a key the message is not encrypted to should fail")
	}

	// No match at all.
	if _, err := vrfSkeyFromGpgFile(f, "nobody@nowhere", keyring, prompt); err == nil ||
		!strings.Contains(err.Error(), "no private key matching") {
		t.Errorf("want no-matching-key error, got: %v", err)
	}
}

// TestVrfSkeyFromGpgErrors pins the failure modes: wrong passphrase, missing
// file, missing/unparseable keyring, plaintext (unencrypted) file, JSON
// without cborHex.
func TestVrfSkeyFromGpgErrors(t *testing.T) {
	seed := bytes.Repeat([]byte{0x44}, 32)
	payload := skeyJSON(seed)
	ent := newGpgTestEntity(t, "pool@example.org")
	f := writeGpgSkeyMessage(t, ent, ent, payload, false)
	protectEntity(t, ent, "passphrase-1")
	keyring := writeGpgKeyring(t, []*openpgp.Entity{ent}, false)

	// Wrong passphrase.
	if _, err := vrfSkeyFromGpgFile(f, "", keyring, testPrompt("wrong")); err == nil {
		t.Error("wrong passphrase should fail")
	}

	// Missing encrypted file.
	if _, err := vrfSkeyFromGpgFile("/does/not/exist.gpg", "", keyring, testPrompt("x")); err == nil ||
		!strings.Contains(err.Error(), "reading the encrypted VRF skey") {
		t.Errorf("want missing-file error, got: %v", err)
	}

	// Missing keyring.
	if _, err := vrfSkeyFromGpgFile(f, "", "/does/not/exist.gpg", testPrompt("x")); err == nil ||
		!strings.Contains(err.Error(), "reading the GPG secret keyring") {
		t.Errorf("want missing-keyring error, got: %v", err)
	}

	// Unparseable keyring.
	badKR := filepath.Join(t.TempDir(), "secring.gpg")
	if err := os.WriteFile(badKR, []byte("not a keyring"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vrfSkeyFromGpgFile(f, "", badKR, testPrompt("x")); err == nil ||
		!strings.Contains(err.Error(), "parsing the GPG secret keyring") {
		t.Errorf("want unparseable-keyring error, got: %v", err)
	}

	// A plaintext file offered as --vrf-skey-gpg-file must be refused, not
	// silently read.
	plainFile := filepath.Join(t.TempDir(), "vrf.skey")
	if err := os.WriteFile(plainFile, []byte(payload), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vrfSkeyFromGpgFile(plainFile, "", keyring, testPrompt("x")); err == nil ||
		!strings.Contains(err.Error(), "not an encrypted message") {
		t.Errorf("want not-encrypted error, got: %v", err)
	}

	// Decrypted JSON without a cborHex field.
	noHex := writeGpgSkeyMessage(t, ent, nil, `{"type":"VrfSigningKey_PraosVRF"}`, false)
	if _, err := vrfSkeyFromGpgFile(noHex, "", keyring, testPrompt("passphrase-1")); err == nil ||
		!strings.Contains(err.Error(), "no cborHex field") {
		t.Errorf("want no-cborHex error, got: %v", err)
	}
}

// TestGpgPassphraseEnv pins the env-var path of the default prompt (the
// /dev/tty prompt itself needs a terminal and is not hermetically testable;
// wrong-passphrase behaviour via the prompt contract is covered above).
// TestGpgPassphraseResolution pins the full passphrase resolution order of
// the real prompt (gpgPassphrasePrompt): env var beats a usable agent; the
// agent serves a cached passphrase without asking; a miss is asked via the
// agent's pinentry; a stale cached passphrase is cleared and re-asked; a
// canceled pinentry aborts (no tty fallback); with no agent at all the
// terminal prompt is the last resort.
func TestGpgPassphraseResolution(t *testing.T) {
	// A fixture whose keyring passphrase matches what the fake agent serves.
	const pass = "pa55 word+100%"
	ent := newGpgTestEntity(t, "pool@example.org")
	payload := skeyJSON(bytes.Repeat([]byte{0x55}, 32))
	f := writeGpgSkeyMessage(t, ent, ent, payload, false)
	protectEntity(t, ent, pass)
	keyring := writeGpgKeyring(t, []*openpgp.Entity{ent}, false)
	decrypt := func(t *testing.T, prompt openpgp.PromptFunction) (string, error) {
		cborHex, err := vrfSkeyFromGpgFile(f, "", keyring, prompt)
		return cborHex, err
	}

	t.Run("env var beats the agent", func(t *testing.T) {
		t.Setenv(gpgPassphraseEnv, pass)
		fa := useFakeAgent(t, func(cmd string) []string { return nil })
		if _, err := decrypt(t, gpgPassphrasePrompt); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range fa.cmds() {
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") {
				t.Errorf("agent must not be consulted when %s is set, saw %q", gpgPassphraseEnv, cmd)
			}
		}
	})

	t.Run("wrong env passphrase errors", func(t *testing.T) {
		t.Setenv(gpgPassphraseEnv, "nope")
		if _, err := decrypt(t, gpgPassphrasePrompt); err == nil ||
			!strings.Contains(err.Error(), gpgPassphraseEnv) {
			t.Errorf("want %s-unlock error, got: %v", gpgPassphraseEnv, err)
		}
	})

	t.Run("agent cache hit, no ask", func(t *testing.T) {
		fa := useFakeAgent(t, func(cmd string) []string {
			return dOK("pa55 word+100%25") // every lookup is a hit
		})
		if _, err := decrypt(t, gpgPassphrasePrompt); err != nil {
			t.Fatal(err)
		}
		for _, cmd := range fa.cmds() {
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") && !strings.Contains(cmd, "--no-ask") {
				t.Errorf("cache hit must not ask, saw %q", cmd)
			}
		}
	})

	t.Run("cache miss is asked via the agent", func(t *testing.T) {
		useFakeAgent(t, func(cmd string) []string {
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") {
				if strings.Contains(cmd, "--no-ask") {
					return errNoData()
				}
				return dOK("pa55 word+100%25")
			}
			return nil
		})
		if _, err := decrypt(t, gpgPassphrasePrompt); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("stale cached passphrase is cleared and re-asked", func(t *testing.T) {
		fa := useFakeAgent(t, func(cmd string) []string {
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") {
				if strings.Contains(cmd, "--no-ask") {
					return dOK("stale%25pass")
				}
				return dOK("pa55 word+100%25")
			}
			return nil
		})
		if _, err := decrypt(t, gpgPassphrasePrompt); err != nil {
			t.Fatal(err)
		}
		sawClear, sawAsk := false, false
		for _, cmd := range fa.cmds() {
			if strings.HasPrefix(cmd, "CLEAR_PASSPHRASE") {
				sawClear = true
			}
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") && !strings.Contains(cmd, "--no-ask") {
				sawAsk = true
			}
		}
		if !sawClear || !sawAsk {
			t.Errorf("want clear+re-ask, saw clear=%v ask=%v in %v", sawClear, sawAsk, fa.cmds())
		}
	})

	t.Run("canceled pinentry aborts without tty fallback", func(t *testing.T) {
		useFakeAgent(t, func(cmd string) []string {
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") {
				return []string{"ERR 83886179 canceled"}
			}
			return nil
		})
		_, err := decrypt(t, gpgPassphrasePrompt)
		if err == nil || !strings.Contains(err.Error(), "canceled") {
			t.Fatalf("want cancel error, got: %v", err)
		}
		if strings.Contains(err.Error(), "controlling terminal") {
			t.Errorf("cancel must not fall back to the tty prompt: %v", err)
		}
	})

	t.Run("agent cannot ask", func(t *testing.T) {
		useFakeAgent(t, func(cmd string) []string {
			if strings.HasPrefix(cmd, "GET_PASSPHRASE") {
				return []string{"ERR 67109142 No pinentry"}
			}
			return nil
		})
		_, err := decrypt(t, gpgPassphrasePrompt)
		if err == nil || !strings.Contains(err.Error(), gpgPassphraseEnv) {
			t.Errorf("want an error hinting %s, got: %v", gpgPassphraseEnv, err)
		}
	})

	t.Run("no agent falls back to the terminal prompt", func(t *testing.T) {
		old := gpgAgentSockets
		gpgAgentSockets = func() []string { return nil }
		t.Cleanup(func() { gpgAgentSockets = old })

		ttyOld := gpgTtyPassphrase
		gpgTtyPassphrase = func() ([]byte, error) { return []byte(pass), nil }
		t.Cleanup(func() { gpgTtyPassphrase = ttyOld })

		if _, err := decrypt(t, gpgPassphrasePrompt); err != nil {
			t.Fatal(err)
		}

		ttyErr := gpgTtyPassphrase
		gpgTtyPassphrase = func() ([]byte, error) { return nil, fmt.Errorf("tty unavailable") }
		t.Cleanup(func() { gpgTtyPassphrase = ttyErr })
		if _, err := decrypt(t, gpgPassphrasePrompt); err == nil || !strings.Contains(err.Error(), "tty unavailable") {
			t.Errorf("want the tty prompt error, got: %v", err)
		}
	})
}

// TestGpgFixtureGenerator writes a self-contained GPG fixture (secret keyring
// + encrypted+signed skey file + a sample config) into the directory named
// by LLT_GPG_FIXTURE_DIR, for manual end-to-end runs of the real binary.
// The passphrase is "llt-fixture" and the skey is the repeated-0x2a seed.
// Skipped unless the env var is set:
//
//	LLT_GPG_FIXTURE_DIR=/tmp/gpgfix go test -run TestGpgFixtureGenerator .
//	LLT_GPG_PASSPHRASE=llt-fixture ./llt --vrf-skey-gpg-file /tmp/gpgfix/vrf.skey.gpg \
//	  --vrf-skey-gpg-keyring /tmp/gpgfix/secring.gpg --vrf-skey-gpg-key pool@example.org ...
func TestGpgFixtureGenerator(t *testing.T) {
	dir := os.Getenv("LLT_GPG_FIXTURE_DIR")
	if dir == "" {
		t.Skip("set LLT_GPG_FIXTURE_DIR to generate the manual-run fixture")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	seed := bytes.Repeat([]byte{0x2a}, 32)
	pass := os.Getenv("LLT_GPG_FIXTURE_PASSPHRASE")
	if pass == "" {
		pass = "llt-fixture"
	}
	ent := newGpgTestEntity(t, "pool@example.org")

	msg := filepath.Join(dir, "vrf.skey.gpg")
	mf, err := os.Create(msg)
	if err != nil {
		t.Fatal(err)
	}
	ew, err := openpgp.Encrypt(mf, []*openpgp.Entity{ent}, ent, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ew.Write([]byte(skeyJSON(seed))); err != nil {
		t.Fatal(err)
	}
	if err := ew.Close(); err != nil {
		t.Fatal(err)
	}
	if err := mf.Close(); err != nil {
		t.Fatal(err)
	}

	protectEntity(t, ent, pass)
	keyring := filepath.Join(dir, "secring.gpg")
	var buf bytes.Buffer
	if err := ent.SerializePrivateWithoutSigning(&buf, nil); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyring, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg := fmt.Sprintf(`pool-id-bech32: %s
vrf-skey:
  file: %s
  key: pool@example.org
  keyring: %s
`, "pool1...", msg, keyring)
	if err := os.WriteFile(filepath.Join(dir, "llt.yaml"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Logf("fixture written to %s (passphrase: llt-fixture)", dir)
}
