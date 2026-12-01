package main

// Hermetic tests for the gpg-agent-as-keyring path (--vrf-skey-gpg-keyring
// agent): the fake gpg-agent from gpgagent_test.go — upgraded to drive the
// real PKDECRYPT protocol (INQUIRE CIPHERTEXT, the client's D lines, the
// `(value ...)` answer) and to perform the private-key operation itself
// with the test key — plus a synthetic pubring.kbx (kbx_test.go builders)
// serving the message's recipient, with the message encrypted by
// go-crypto itself. No real agent, no gpg binary, no host keyring is
// touched. The ECDH shape (ECDSA primary + ECDH subkey) is the realistic
// one for a GnuPG >= 2.1 user; RSA covers the rest.

import (
	"bytes"
	"crypto/elliptic"
	"crypto/rsa"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/ecdh"
	ecdsapgp "github.com/ProtonMail/go-crypto/openpgp/ecdsa"
	"github.com/ProtonMail/go-crypto/openpgp/eddsa"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// assuanEscapeBytes percent-escapes raw data for a fake agent's D line the
// way the real agent does ('%' as %25, CR as %0D, LF as %0A — spaces and
// '+' literal), so the client's assuanUnescape recovers the exact bytes.
func assuanEscapeBytes(b []byte) string {
	var sb strings.Builder
	for _, c := range b {
		switch c {
		case '%':
			sb.WriteString("%25")
		case '\r':
			sb.WriteString("%0D")
		case '\n':
			sb.WriteString("%0A")
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

// dLine is a D line carrying raw bytes.
func dLine(b []byte) []string {
	return []string{"D " + assuanEscapeBytes(b), "OK"}
}

// sexpAtomRaw renders v as a canonical atom: "<len>:<raw bytes>".
func sexpAtomRaw(v []byte) string {
	return fmt.Sprintf("%d:%s", len(v), v)
}

// sexpSized renders an advanced-format list "(<len>:<name><len>:<raw>)".
func sexpSized(name string, v []byte) string {
	return "(" + sexpAtomRaw([]byte(name)) + sexpAtomRaw(v) + ")"
}

// ecdsaP256 builds an ECDSA P-256 entity (with its ECDH subkey) like
// kbx_test.go's ecdsaConfig fixture.
func ecdsaP256(t *testing.T, email string) *openpgp.Entity {
	t.Helper()
	e, err := openpgp.NewEntity("Hermetic Test", "", email, &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// eccSexp renders the gpg-agent sexp for an ECDSA/ECDH/EdDSA key. The
// curve name is informational for llt (matching goes by the public
// point), but it is realistic.
func eccSexp(kind, curve string, q []byte) string {
	return "(" + sexpAtomRaw([]byte(kind)) + "(3:ecc" +
		sexpSized("curve", []byte(curve)) + sexpSized("q", q) + "))"
}

// rsaSexpParams extracts the gcrypt sexp parameters from an RSA private
// key packet: n, e, d, p, q and u (in gcrypt order).
func rsaSexpParams(pk *packet.PrivateKey) (n, e, d, p, q, u []byte) {
	rk := pk.PrivateKey.(*rsa.PrivateKey)
	e = new(big.Int).SetInt64(int64(rk.E)).Bytes()
	d = rk.D.Bytes()
	p = rk.Primes[0].Bytes()
	q = rk.Primes[1].Bytes()
	u = new(big.Int).ModInverse(rk.Primes[0], rk.Primes[1]).Bytes()
	return rk.N.Bytes(), e, d, p, q, u
}

// rsaSexp renders the gpg-agent sexp for an RSA key.
func rsaSexp(kind string, n, e []byte) string {
	return "(" + sexpAtomRaw([]byte(kind)) + "(3:rsa" +
		sexpSized("n", n) + sexpSized("e", e) + "))"
}

// agentKeyMaterial is the per-key state the fake agent serves: the READKEY
// answer and the private material its PKDECRYPT computes with (the raw
// RSA operation for RSA keys, the scalar multiplication for ECDH keys).
type agentKeyMaterial struct {
	grip   string
	pubS   string // READKEY answer: (public-key ...)
	rsaKey *rsa.PrivateKey
	d      []byte // ECDH: the private scalar
	cancel bool   // answer PKDECRYPT with a pinentry cancel
}

// agentKey builds the fake agent's serving material for one packet key:
// the public sexp for READKEY plus what the fake PKDECRYPT computes with.
func agentKey(t *testing.T, grip string, pub *packet.PublicKey, priv *packet.PrivateKey) *agentKeyMaterial {
	t.Helper()
	mat, err := newPubMaterial(pub)
	if err != nil {
		t.Fatalf("newPubMaterial: %v", err)
	}
	km := &agentKeyMaterial{grip: grip}
	switch k := priv.PrivateKey.(type) {
	case *rsa.PrivateKey:
		n, e, _, _, _, _ := rsaSexpParams(priv)
		km.pubS = rsaSexp("public-key", n, e)
		km.rsaKey = k
	case *ecdsapgp.PrivateKey: // go-crypto ecdsa: D is the scalar
		km.pubS = eccSexp("public-key", "NIST P-256", mat.q)
	case *ecdh.PrivateKey: // D is the raw scalar
		km.pubS = eccSexp("public-key", "NIST P-256", mat.q)
		km.d = k.D
	case *eddsa.PrivateKey: // D is the raw seed
		km.pubS = eccSexp("public-key", "Ed25519", mat.q)
	default:
		t.Fatalf("unsupported private key type %T for the fake agent", priv.PrivateKey)
	}
	return km
}

// fakeAgentState is the fake agent's connection state: the keys it
// serves, the current SETKEY grip and the last PKDECRYPT ciphertext (for
// assertions).
type fakeAgentState struct {
	keys   []*agentKeyMaterial
	mu     sync.Mutex
	grip   string
	encval []byte
}

func (st *fakeAgentState) keyOf(grip string) *agentKeyMaterial {
	for _, k := range st.keys {
		if k.grip == strings.TrimSpace(grip) {
			return k
		}
	}
	return nil
}

// fakeAgentServing returns a responder that serves keys: KEYINFO lists
// their grips (the agent's exported-key type D), READKEY answers the
// public S-expression, and PKDECRYPT drives the real protocol —
// INQUIRE_MAXLEN, INQUIRE CIPHERTEXT, the client's D lines/END — and
// performs the private-key operation with the test key (the raw RSA
// result, the ECDH shared point), answering `D (value <bytes>)` like
// gpg-agent 2.4.7.
func fakeAgentServing(keys ...*agentKeyMaterial) (fakeAgentResponder, *fakeAgentState) {
	st := &fakeAgentState{keys: keys}
	return st.respond, st
}

func (st *fakeAgentState) respond(cmd string, c *fakeAgentConn) []string {
	st.mu.Lock()
	defer st.mu.Unlock()
	switch {
	case cmd == "KEYINFO --list":
		var out []string
		for _, k := range st.keys {
			out = append(out, fmt.Sprintf("S KEYINFO %s D - - - P - - -", k.grip))
		}
		return append(out, "OK")
	case strings.HasPrefix(cmd, "READKEY "):
		k := st.keyOf(cmd[len("READKEY "):])
		if k == nil {
			return []string{"ERR 67108939 Unknown key <GPG Agent>"}
		}
		return dLine([]byte(k.pubS))
	case strings.HasPrefix(cmd, "SETKEY "):
		st.grip = strings.TrimSpace(cmd[len("SETKEY "):])
		return nil
	case strings.HasPrefix(cmd, "SETKEYDESC "):
		return nil // plain OK
	case cmd == "PKDECRYPT":
		k := st.keyOf(st.grip)
		if k == nil {
			return []string{"ERR 67108739 Unknown keygrip <GPG Agent>"}
		}
		if k.cancel {
			return []string{"ERR 83886179 Operation cancelled <Pinentry>"}
		}
		if k.rsaKey == nil && k.d == nil {
			// A signing-only key (ECDSA/EdDSA) cannot decrypt.
			return []string{"ERR 67108782 Unusable secret key <GPG Agent>"}
		}
		fmt.Fprintln(c.conn, "S INQUIRE_MAXLEN 4096")
		fmt.Fprintln(c.conn, "INQUIRE CIPHERTEXT")
		encval, err := c.readInquire()
		if err != nil {
			return []string{"ERR 67108735 Internal error <GPG Agent>"}
		}
		st.encval = encval
		value, err := fakeAgentPkdecryptValue(k, encval)
		if err != nil {
			return []string{"ERR 67108735 Internal error <GPG Agent>"}
		}
		return dLine([]byte(fmt.Sprintf("(5:value%d:%s)", len(value), value)))
	}
	return nil
}

// fakeAgentPkdecryptValue performs the private-key operation the fake
// agent's PKDECRYPT computes, from the client's (enc-val ...) S-expression
// (see gpgEncValSexp for the shapes).
func fakeAgentPkdecryptValue(k *agentKeyMaterial, encval []byte) ([]byte, error) {
	root, err := parseCanonicalSexp(encval)
	if err != nil {
		return nil, err
	}
	if key := root.findList("rsa"); key != nil {
		a, ok := key.value("a")
		if !ok {
			return nil, fmt.Errorf("no (a ...) in the enc-val")
		}
		m := new(big.Int).SetBytes(a)
		if m.Cmp(k.rsaKey.N) >= 0 {
			return nil, fmt.Errorf("ciphertext exceeds the modulus")
		}
		return new(big.Int).Exp(m, k.rsaKey.D, k.rsaKey.N).Bytes(), nil
	}
	if key := root.findList("ecdh"); key != nil {
		e, ok := key.value("e")
		if !ok {
			return nil, fmt.Errorf("no (e ...) in the enc-val")
		}
		x, y := elliptic.Unmarshal(elliptic.P256(), e)
		if x == nil {
			return nil, fmt.Errorf("malformed ephemeral point")
		}
		sx, sy := elliptic.P256().Params().ScalarMult(x, y, k.d)
		out := make([]byte, 65)
		out[0] = 0x04
		sx.FillBytes(out[1:33])
		sy.FillBytes(out[33:65])
		return out, nil
	}
	return nil, fmt.Errorf("unsupported enc-val")
}

// writePublicKbx writes pubring.kbx for the entities into home and points
// GNUPGHOME there.
func writePublicKbx(t *testing.T, home string, ents ...*openpgp.Entity) {
	t.Helper()
	var keys []synthKey
	for _, e := range ents {
		block, uidOff, uidLen := buildKeyBlock(t, e)
		keys = append(keys, synthKey{entity: e, block: block, uidOff: uidOff, uidLen: uidLen})
	}
	if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), buildSyntheticKeybox(t, 1, keys...), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GNUPGHOME", home)
}

// agentFixture is a fully wired hermetic scenario: one entity whose
// public key is in the synthetic pubring.kbx, whose private keys the fake
// agent serves, and an encrypted message to it.
type agentFixture struct {
	entity   *openpgp.Entity
	material []*agentKeyMaterial
	agent    *fakeGpgAgent
	state    *fakeAgentState
	msgPath  string
}

// newAgentFixture builds the fixture for one entity (ECDSA+ECDH or RSA):
// synthetic kbx in a GNUPGHOME, fake agent serving its keys, message file
// encrypted to the entity.
func newAgentFixture(t *testing.T, e *openpgp.Entity) *agentFixture {
	t.Helper()
	seed := bytes.Repeat([]byte{0x2a}, 32)
	msgPath := writeGpgSkeyMessage(t, e, nil, skeyJSON(seed), false)
	home := t.TempDir()
	writePublicKbx(t, home, e)

	// The agent serves the primary and the encryption subkey, with
	// realistic 40-hex grips.
	var material []*agentKeyMaterial
	material = append(material, agentKey(t, "A1"+strings.Repeat("B", 38), e.PrimaryKey, e.PrivateKey))
	for _, sk := range e.Subkeys {
		material = append(material, agentKey(t, "C3"+strings.Repeat("D", 38), sk.PublicKey, sk.PrivateKey))
	}
	respond, st := fakeAgentServing(material...)
	fx := &agentFixture{entity: e, material: material, state: st, msgPath: msgPath}
	fx.agent = useFakeAgentInq(t, respond)
	return fx
}

// wantHex is the expected CBOR hex for the fixture seed.
func wantHex() string {
	return wantCborHexFor(bytes.Repeat([]byte{0x2a}, 32))
}

// TestVrfSkeyFromGpgFileAgentECDH is the realistic happy path: an
// ECDSA/ECDH entity, the message encrypted to its ECDH subkey, decrypted
// by the running (fake) agent performing PKDECRYPT.
func TestVrfSkeyFromGpgFileAgentECDH(t *testing.T) {
	fx := newAgentFixture(t, ecdsaP256(t, "ecdh@example.org"))

	got, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil)
	if err != nil {
		t.Fatalf("vrfSkeyFromGpgFile(agent): %v", err)
	}
	if got != wantHex() {
		t.Errorf("got %s, want %s", got, wantHex())
	}
	// The agent path must have driven the whole PKDECRYPT round.
	cmds := strings.Join(fx.agent.cmds(), "\n")
	if !strings.Contains(cmds, "PKDECRYPT") ||
		!strings.Contains(cmds, "SETKEY C3"+strings.Repeat("D", 38)) {
		t.Errorf("agent commands: %v", fx.agent.cmds())
	}
	if fx.state.encval == nil || !bytes.HasPrefix(fx.state.encval, []byte("(7:enc-val(4:ecdh")) {
		t.Errorf("PKDECRYPT inquire data: %q", fx.state.encval)
	}
}

// TestVrfSkeyFromGpgFileAgentRSA covers the RSA shape end-to-end.
func TestVrfSkeyFromGpgFileAgentRSA(t *testing.T) {
	fx := newAgentFixture(t, newGpgTestEntity(t, "rsa@example.org"))

	got, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil)
	if err != nil {
		t.Fatalf("vrfSkeyFromGpgFile(agent): %v", err)
	}
	if got != wantHex() {
		t.Errorf("got %s, want %s", got, wantHex())
	}
	if !bytes.HasPrefix(fx.state.encval, []byte("(7:enc-val(3:rsa(1:a")) {
		t.Errorf("PKDECRYPT inquire data: %q", fx.state.encval)
	}
}

// TestVrfSkeyFromGpgFileAgentSigned covers the signature verification: a
// signed+encrypted message verifies against the signer's public keyring
// copy.
func TestVrfSkeyFromGpgFileAgentSigned(t *testing.T) {
	e := newGpgTestEntity(t, "signed@example.org")
	seed := bytes.Repeat([]byte{0x2a}, 32)
	msgPath := writeGpgSkeyMessage(t, e, e, skeyJSON(seed), false)
	home := t.TempDir()
	writePublicKbx(t, home, e)
	var material []*agentKeyMaterial
	material = append(material, agentKey(t, "A1"+strings.Repeat("B", 38), e.PrimaryKey, e.PrivateKey))
	for _, sk := range e.Subkeys {
		material = append(material, agentKey(t, "C3"+strings.Repeat("D", 38), sk.PublicKey, sk.PrivateKey))
	}
	respond, _ := fakeAgentServing(material...)
	useFakeAgentInq(t, respond)

	got, err := vrfSkeyFromGpgFile(msgPath, "", "agent", nil)
	if err != nil {
		t.Fatalf("signed message: %v", err)
	}
	if got != wantCborHexFor(seed) {
		t.Errorf("got %s", got)
	}
}

// TestVrfSkeyFromGpgFileAgentChunkedInquire forces the D-line chunking
// path of the INQUIRE answer (many small D lines instead of one).
func TestVrfSkeyFromGpgFileAgentChunkedInquire(t *testing.T) {
	old := assuanInquireChunk
	assuanInquireChunk = 7
	t.Cleanup(func() { assuanInquireChunk = old })
	fx := newAgentFixture(t, newGpgTestEntity(t, "chunked@example.org"))

	got, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil)
	if err != nil {
		t.Fatalf("chunked inquire: %v", err)
	}
	if got != wantHex() {
		t.Errorf("got %s, want %s", got, wantHex())
	}
}

// TestVrfSkeyFromGpgFileAgentKeySpec covers --vrf-skey-gpg-key filtering
// against the public keyring: an identity substring and a key id.
func TestVrfSkeyFromGpgFileAgentKeySpec(t *testing.T) {
	e1 := ecdsaP256(t, "one@example.org")
	e2 := ecdsaP256(t, "two@example.org")
	home := t.TempDir()
	writePublicKbx(t, home, e1, e2)
	seed := bytes.Repeat([]byte{0x2a}, 32)
	msgPath := writeGpgSkeyMessage(t, e2, nil, skeyJSON(seed), false)
	material := []*agentKeyMaterial{
		agentKey(t, "A1"+strings.Repeat("A", 38), e2.PrimaryKey, e2.PrivateKey),
	}
	for _, sk := range e2.Subkeys {
		material = append(material, agentKey(t, "B2"+strings.Repeat("B", 38), sk.PublicKey, sk.PrivateKey))
	}
	respond, _ := fakeAgentServing(material...)
	useFakeAgentInq(t, respond)

	// Identity substring selects the right entity among two.
	got, err := vrfSkeyFromGpgFile(msgPath, "two@", "agent", nil)
	if err != nil {
		t.Fatalf("identity spec: %v", err)
	}
	if got != wantCborHexFor(seed) {
		t.Errorf("identity spec: got %s", got)
	}

	// Key id (short form of the subkey) also works.
	sub := fmt.Sprintf("%08x", uint32(e2.Subkeys[0].PublicKey.KeyId))
	got, err = vrfSkeyFromGpgFile(msgPath, sub, "agent", nil)
	if err != nil {
		t.Fatalf("keyid spec: %v", err)
	}
	if got != wantCborHexFor(seed) {
		t.Errorf("keyid spec: got %s", got)
	}

	// A spec matching nothing is an error naming the public keyring.
	_, err = vrfSkeyFromGpgFile(msgPath, "three@", "agent", nil)
	if err == nil || !strings.Contains(err.Error(), "no key matching") {
		t.Errorf("bad spec: got %v", err)
	}
}

// TestVrfSkeyFromGpgFileAgentErrors pins the failure modes: no agent, no
// public keyring, a decoy key, empty KEYINFO, a canceled pinentry and a
// wrong-key RSA/ECDH result.
func TestVrfSkeyFromGpgFileAgentErrors(t *testing.T) {
	fx := newAgentFixture(t, ecdsaP256(t, "err@example.org"))

	// No reachable agent.
	gpgAgentSocketsOld := gpgAgentSockets
	gpgAgentSockets = func() []string { return nil }
	t.Cleanup(func() { gpgAgentSockets = gpgAgentSocketsOld })
	if _, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil); err == nil ||
		!strings.Contains(err.Error(), "no gpg-agent is reachable") {
		t.Errorf("no agent: got %v", err)
	}
	gpgAgentSockets = gpgAgentSocketsOld

	// No public keyring (GNUPGHOME without pubring.kbx).
	t.Setenv("GNUPGHOME", t.TempDir())
	if _, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil); err == nil ||
		!strings.Contains(err.Error(), "no GnuPG public keyring found") {
		t.Errorf("no kbx: got %v", err)
	}
	writePublicKbx(t, os.Getenv("GNUPGHOME"), fx.entity)

	// The message names none of the agent's keys (agent serves a decoy).
	other := ecdsaP256(t, "decoy@example.org")
	respond, _ := fakeAgentServing(agentKey(t, "EE"+strings.Repeat("E", 38), other.PrimaryKey, other.PrivateKey))
	useFakeAgentInq(t, respond)
	if _, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil); err == nil ||
		!strings.Contains(err.Error(), "can decrypt") {
		t.Errorf("decoy: got %v", err)
	}

	// The agent serves no keys at all.
	respond, _ = fakeAgentServing()
	useFakeAgentInq(t, respond)
	if _, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil); err == nil ||
		!strings.Contains(err.Error(), "serves no secret keys") {
		t.Errorf("empty KEYINFO: got %v", err)
	}

	// A canceled pinentry aborts without trying more keys.
	respond, _ = fakeAgentServing(fx.material...)
	useFakeAgentInq(t, respond)
	fx.material[0].cancel = true
	fx.material[1].cancel = true
	if _, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil); err == nil ||
		!strings.Contains(err.Error(), "cancel") {
		t.Errorf("cancel: got %v", err)
	}
	fx.material[0].cancel = false
	fx.material[1].cancel = false

	// A wrong-key answer: the agent computes the private-key operation
	// with another key's material, so the checksum/padding checks fail.
	wrong := newGpgTestEntity(t, "wrong@example.org")
	fx.material[1].rsaKey = nil // not RSA anyway; guard the fake math
	oldD := fx.material[1].d
	fx.material[1].d = bytes.Repeat([]byte{0x07}, 32)
	if _, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil); err == nil ||
		!strings.Contains(err.Error(), "can decrypt") {
		t.Errorf("wrong key: got %v", err)
	}
	fx.material[1].d = oldD
	_ = wrong
}

// TestGpgEskKeyIds pins the ESK peek: the ids of the session-key packets
// before the encrypted payload, binary or armored.
func TestGpgEskKeyIds(t *testing.T) {
	e := ecdsaP256(t, "esk@example.org")
	seed := bytes.Repeat([]byte{0x2a}, 32)
	for _, armored := range []bool{false, true} {
		msgPath := writeGpgSkeyMessage(t, e, nil, skeyJSON(seed), armored)
		msg, err := os.ReadFile(msgPath)
		if err != nil {
			t.Fatal(err)
		}
		ids, err := gpgEskKeyIds(msg)
		if err != nil {
			t.Fatalf("gpgEskKeyIds: %v", err)
		}
		if len(ids) == 0 {
			t.Fatalf("armored=%v: no ids", armored)
		}
		want := e.Subkeys[0].PublicKey.KeyId
		found := false
		for _, id := range ids {
			if id == want {
				found = true
			}
		}
		if !found {
			t.Errorf("armored=%v: key ids %x do not include the subkey %x", armored, ids, want)
		}
	}
}

// TestAssuanEscape pins the SETKEYDESC argument encoding.
func TestAssuanEscape(t *testing.T) {
	got := assuanEscape("llt: unlocking the GPG secret key, 100% of it")
	want := "llt:+unlocking+the+GPG+secret+key,+100%25+of+it"
	if got != want {
		t.Errorf("assuanEscape: got %q, want %q", got, want)
	}
}

// TestGpgRsaDecodeDEK pins the RSA answer post-processing: PKCS#1 v1.5
// type-2 unpadding, the [algo][key][sum16] validation, the smartcard
// already-unpadded shape, and the rejections (type-1 frame, corrupted
// checksum — the "wrong key" detectors).
func TestGpgRsaDecodeDEK(t *testing.T) {
	key := make([]byte, 16)
	for i := range key {
		key[i] = byte(i + 1)
	}
	var sum uint16
	for _, b := range key {
		sum += uint16(b)
	}
	block := append(append([]byte{7}, key...), byte(sum>>8), byte(sum))
	frame := append([]byte{0, 2, 0xAB, 0xCD, 0}, block...)
	cf, got, err := gpgRsaDecodeDEK(frame, false)
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if cf != packet.CipherAES128 || !bytes.Equal(got, key) {
		t.Errorf("got %v %x, want AES-128 %x", cf, got, key)
	}
	// The smartcard shape: the card stripped the padding itself.
	cf, got, err = gpgRsaDecodeDEK(block, true)
	if err != nil || cf != packet.CipherAES128 || !bytes.Equal(got, key) {
		t.Errorf("already-unpadded: got %v %x %v", cf, got, err)
	}
	// A type-1 (signature) frame is not a session key.
	if _, _, err := gpgRsaDecodeDEK(append([]byte{0, 1, 0}, block...), false); err == nil {
		t.Error("a type-1 frame decoded without error")
	}
	// A corrupted checksum must fail.
	frame[len(frame)-1] ^= 1
	if _, _, err := gpgRsaDecodeDEK(frame, false); err == nil {
		t.Error("a corrupted checksum decoded without error")
	}
}

// TestVrfSkeyFromGpgFileAgentDiagnostics pins the self-diagnosing "no
// key" errors: a keySpec that filters out the message's actual recipient,
// and a message whose ESK ids name nothing in the public keyring.
func TestVrfSkeyFromGpgFileAgentDiagnostics(t *testing.T) {
	e1 := ecdsaP256(t, "diag1@example.org")
	e2 := ecdsaP256(t, "diag2@example.org")
	seed := bytes.Repeat([]byte{0x2a}, 32)

	// keySpec selects e1 but the message is encrypted to e2: the error
	// names the filtered-out entity.
	home := t.TempDir()
	writePublicKbx(t, home, e1, e2)
	msgPath := writeGpgSkeyMessage(t, e2, nil, skeyJSON(seed), false)
	t.Setenv("GNUPGHOME", home)
	_, err := vrfSkeyFromGpgFile(msgPath, "diag1@", "agent", nil)
	if err == nil || !strings.Contains(err.Error(), "filtered out") ||
		!strings.Contains(err.Error(), "diag2@example.org") {
		t.Errorf("filtered out: got %v", err)
	}

	// The message names a key no pubring entity carries: the error lists
	// the ESK ids and the keyring contents.
	home2 := t.TempDir()
	writePublicKbx(t, home2, e1)
	t.Setenv("GNUPGHOME", home2)
	_, err = vrfSkeyFromGpgFile(msgPath, "", "agent", nil)
	if err == nil || !strings.Contains(err.Error(), "names no key") ||
		!strings.Contains(err.Error(), fmt.Sprintf("0x%016X", e2.Subkeys[0].PublicKey.KeyId)) ||
		!strings.Contains(err.Error(), "diag1@example.org") {
		t.Errorf("names no key: got %v", err)
	}
}

// TestVrfSkeyFromGpgFileAgentHiddenRecipient pins the hidden-recipient
// error: an ESK with a zeroed key id (gpg --throw-keyids) cannot be
// matched to a key, so llt refuses it with a precise diagnosis instead
// of a confusing decrypt-time failure.
func TestVrfSkeyFromGpgFileAgentHiddenRecipient(t *testing.T) {
	fx := newAgentFixture(t, ecdsaP256(t, "throw@example.org"))
	msg, err := os.ReadFile(fx.msgPath)
	if err != nil {
		t.Fatal(err)
	}
	// Zero the key id in the first PKESK (old-format header 0xC1, then
	// length, then version 3: <8-byte key id> ...).
	if msg[0] != 0xc1 || msg[2] != 3 {
		t.Fatalf("unexpected message prefix: % x", msg[:3])
	}
	for i := 3; i < 11; i++ {
		msg[i] = 0
	}
	ids, err := gpgEskKeyIds(msg)
	if err != nil || len(ids) != 1 || ids[0] != 0 {
		t.Fatalf("gpgEskKeyIds: %v %v", ids, err)
	}

	throwPath := filepath.Join(t.TempDir(), "vrf.skey.gpg")
	if err := os.WriteFile(throwPath, msg, 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = vrfSkeyFromGpgFile(throwPath, "", "agent", nil)
	if err == nil || !strings.Contains(err.Error(), "throw-keyids") {
		t.Errorf("hidden recipient: got %v", err)
	}
}

// v3PrimaryPacket crafts a v3 RSA public-key packet: go-crypto rejects
// v3 keys as unsupported (public_key.go), which makes openpgp.ReadKeyRing
// silently drop the whole key — the agent keyring's own walk must survive
// it (the primary stays unreadable, the subkeys stay usable).
func v3PrimaryPacket() []byte {
	body := []byte{
		3,                      // version 3 — unsupported by go-crypto
		0x5f, 0x5f, 0x5f, 0x5f, // creation time
		0, 0, // days of validity
		1,                      // RSA
		0x00, 0x20, 1, 2, 3, 4, // MPI: modulus n
		0x00, 0x20, 5, 6, 7, 8, // MPI: exponent e
	}
	return append([]byte{0xc6, byte(len(body))}, body...) // old-format tag 6
}

// TestVrfSkeyFromGpgFileAgentV3PrimarySalvage pins the unreadable-primary
// salvage: a key block whose primary packet is v3 (dropped silently by
// openpgp.ReadKeyRing) still decrypts through its v4 subkey, including
// the identity keySpec against the block's user id.
func TestVrfSkeyFromGpgFileAgentV3PrimarySalvage(t *testing.T) {
	e := ecdsaP256(t, "vthree@example.org")
	seed := bytes.Repeat([]byte{0x2a}, 32)

	// A key block: v3 primary (unreadable), uid, the entity's real ECDH
	// subkey and its binding signature.
	var blk bytes.Buffer
	v3 := v3PrimaryPacket()
	uid := &packet.UserId{Id: "vthree <vthree@example.org>"}
	blk.Write(v3)
	uidOff := blk.Len()
	if err := uid.Serialize(&blk); err != nil {
		t.Fatal(err)
	}
	uidLen := blk.Len() - uidOff
	sub := e.Subkeys[0]
	if err := sub.PublicKey.Serialize(&blk); err != nil {
		t.Fatal(err)
	}
	if err := sub.Sig.Serialize(&blk); err != nil {
		t.Fatal(err)
	}

	home := t.TempDir()
	kbx := buildSyntheticKeybox(t, 1, synthKey{entity: e, block: blk.Bytes(), uidOff: uidOff, uidLen: uidLen})
	if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), kbx, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GNUPGHOME", home)

	// openpgp.ReadKeyRing would return nothing for this keyring: prove the
	// salvage walk is what carries the agent path.
	if el, err := openpgp.ReadKeyRing(bytes.NewReader(blk.Bytes())); err == nil && len(el) > 0 {
		t.Fatalf("ReadKeyRing unexpectedly parsed %d entities", len(el))
	}

	msgPath := writeGpgSkeyMessage(t, e, nil, skeyJSON(seed), false)
	respond, _ := fakeAgentServing(agentKey(t, "A1"+strings.Repeat("B", 38), sub.PublicKey, sub.PrivateKey))
	useFakeAgentInq(t, respond)

	for _, spec := range []string{"", "vthree@"} {
		got, err := vrfSkeyFromGpgFile(msgPath, spec, "agent", nil)
		if err != nil {
			t.Fatalf("spec %q: %v", spec, err)
		}
		if got != wantCborHexFor(seed) {
			t.Errorf("spec %q: got %s", spec, got)
		}
	}
}

// TestGpgKeyringV3PrimaryDiagnostics pins the summary labels for a block
// with an unreadable primary: the error names the reason and the
// salvaged subkey ids.
func TestGpgKeyringV3PrimaryDiagnostics(t *testing.T) {
	e := ecdsaP256(t, "vthree@example.org")
	var blk bytes.Buffer
	blk.Write(v3PrimaryPacket())
	uidOff := blk.Len()
	uid := &packet.UserId{Id: "vthree <vthree@example.org>"}
	if err := uid.Serialize(&blk); err != nil {
		t.Fatal(err)
	}
	_ = blk.Len() - uidOff
	if err := e.Subkeys[0].PublicKey.Serialize(&blk); err != nil {
		t.Fatal(err)
	}

	blocks, err := gpgParseKeyBlocks(blk.Bytes())
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 {
		t.Fatalf("got %d blocks, want 1", len(blocks))
	}
	b := blocks[0]
	if b.primary != nil {
		t.Fatal("primary should be unreadable")
	}
	if len(b.subs) != 1 || b.subs[0].pub.KeyId != e.Subkeys[0].PublicKey.KeyId {
		t.Fatalf("salvaged subkeys: %+v", b.subs)
	}
	label := b.label()
	if !strings.Contains(label, "public key version 3") ||
		!strings.Contains(label, fmt.Sprintf("0x%016X", e.Subkeys[0].PublicKey.KeyId)) {
		t.Errorf("label: %q", label)
	}
}

// TestVrfSkeyFromGpgFileAgentKeyboxdHome pins the GnuPG ≥ 2.5 keyboxd
// shapes: pubring.kbx is a stub with no OpenPGP key blocks (the keys live
// in public-keys-v1.db, served by the keyboxd daemon llt does not speak).
// A one-time public-only export to pubring.gpg restores the agent path;
// without it the error names the exact command.
func TestVrfSkeyFromGpgFileAgentKeyboxdHome(t *testing.T) {
	fx := newAgentFixture(t, ecdsaP256(t, "keyboxd@example.org"))

	// Simulate the keyboxd home: a stub kbx (header blob only) in the
	// fixture home, the public key exported to pubring.gpg.
	home := t.TempDir()
	t.Setenv("GNUPGHOME", home)
	if err := os.WriteFile(filepath.Join(home, "pubring.kbx"), buildSyntheticKeybox(t, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	block, _, _ := buildKeyBlock(t, fx.entity)
	if err := os.WriteFile(filepath.Join(home, "pubring.gpg"), block, 0o600); err != nil {
		t.Fatal(err)
	}
	respond, _ := fakeAgentServing(fx.material...)
	useFakeAgentInq(t, respond)
	got, err := vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil)
	if err != nil {
		t.Fatalf("keyboxd home with pubring.gpg export: %v", err)
	}
	if got != wantHex() {
		t.Errorf("got %s", got)
	}

	// Without the export: the error names the public-keys-v1.db cause and
	// the gpg --export command. (The stub kbx plus the db marker file.)
	home2 := t.TempDir()
	t.Setenv("GNUPGHOME", home2)
	if err := os.WriteFile(filepath.Join(home2, "pubring.kbx"), buildSyntheticKeybox(t, 1), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home2, "public-keys-v1.db"), []byte("SQLite format 3\x00"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err = vrfSkeyFromGpgFile(fx.msgPath, "", "agent", nil)
	if err == nil || !strings.Contains(err.Error(), "keyboxd") ||
		!strings.Contains(err.Error(), "gpg --export") {
		t.Errorf("keyboxd without export: got %v", err)
	}
}
