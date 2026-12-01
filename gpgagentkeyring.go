package main

// The gpg-agent as the secret keyring: with --vrf-skey-gpg-keyring agent
// (config key vrf-skey.keyring), llt takes the *secret* key needed to
// decrypt the VRF skey directly from the running gpg-agent — no one-time
// `gpg --export-secret-keys` secring export. Everything stays pure Go:
// the Assuan commands KEYWRAP_KEY / KEYINFO / READKEY / EXPORT_KEY are
// spoken over the agent's Unix socket (gpgagent.go), the exported key is
// RFC 3394-unwrapped (gpgkw.go) and its canonical S-expression parsed
// (gpgsexp.go), and the key is re-assembled into a standard OpenPGP
// secret-key packet so the ProtonMail/go-crypto machinery in gpg.go
// decrypts it exactly like a secring key.
//
// Why the public keyring is involved: the agent's S-expressions carry only
// the raw key parameters — no creation time, no key ids, no user ids —
// and a v4 fingerprint (hence the key id a message's session-key packet
// names) depends on the creation time. `gpg --export-secret-keys` faces
// the same problem and solves it the same way: it merges the agent's
// secret parameters into the *public* key it already has. llt reads the
// public keyring (pubring.kbx, via kbx.go; pubring.gpg fallback) for the
// public half, matches the message's session-key packets against those
// key ids, finds the agent key whose public point (READKEY, no passphrase)
// matches, exports only that one grip, and reassembles the packet from
// the public keyring's own serialization plus the agent's secret.
//
// The passphrase (for the agent to unprotect the exported key) is asked
// by the agent's own pinentry once per run: the unprotect is never cached
// by the agent (CACHE_MODE_IGNORE), so unlike the secring path there is
// no TTL-window of silence — the secring path and this path complement
// each other.

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// gpgKeyringAgent is the --vrf-skey-gpg-keyring sentinel value that
// selects the running gpg-agent as the secret keyring.
const gpgKeyringAgent = "agent"

// gpgAgentResolveCandidates resolves which public keyring keys the
// message's session-key packets name, applying the keySpec filter: the
// public half of the flow in gpgAgentDecryptMessage (gpgagentpkd.go).
// Every failure self-diagnoses - the ESK ids, the keyring contents, the
// exact fix - because on a real keyring "no key" is where a one-line
// error strands the operator.
func gpgAgentResolveCandidates(ids []uint64, keySpec string) (*gpgKeyring, []gpgAgentCandidate, error) {
	if len(ids) == 0 {
		return nil, nil, fmt.Errorf("the encrypted VRF skey carries no public-key-encrypted session key, so no keyring can decrypt it")
	}
	for _, id := range ids {
		if id == 0 {
			// A hidden recipient (gpg --throw-keyids): which key decrypts
			// the message cannot be told from it. (Trial-decrypting with
			// every agent key would prompt for unrelated keys' passphrases;
			// re-encrypting the file without --throw-keyids is trivial.)
			return nil, nil, fmt.Errorf("the encrypted VRF skey hides its recipient (gpg --throw-keyids): llt cannot tell which secret key to unlock - re-encrypt the file without --throw-keyids, or decrypt it once with gpg and pass the seed via --vrf-skey-cborhex")
		}
	}

	kr, err := gpgPublicKeyring()
	if err != nil {
		return nil, nil, err
	}
	wanted := make(map[uint64]bool, len(ids))
	for _, id := range ids {
		wanted[id] = true
	}
	cands, err := gpgAgentCandidates(kr.blocks, wanted)
	if err != nil {
		return nil, nil, err
	}
	if keySpec != "" {
		blocks := gpgKeyringFilterBlocks(kr.blocks, keySpec)
		if len(blocks) == 0 {
			return nil, nil, fmt.Errorf("no key matching %q in the GnuPG public keyring: %s serves %s; the message addresses %s (see `gpg -k`)",
				keySpec, kr.src, kr.summary(), gpgEskIdList(ids))
		}
		filtered, err := gpgAgentCandidates(blocks, wanted)
		if err != nil {
			return nil, nil, err
		}
		if len(filtered) == 0 && len(cands) > 0 {
			return nil, nil, fmt.Errorf("the encrypted VRF skey names a key of %s, which --vrf-skey-gpg-key %q filtered out",
				cands[0].label(), keySpec)
		}
		cands = filtered
	}
	if len(cands) == 0 {
		return nil, nil, fmt.Errorf("the encrypted VRF skey names no key in the GnuPG public keyring: it addresses %s; %s serves %s (see `gpg -k`)%s",
			gpgEskIdList(ids), kr.src, kr.summary(), gpgSpecSuffix(keySpec))
	}
	return kr, cands, nil
}

// gpgSpecSuffix renders the --vrf-skey-gpg-key context for "no key"
// errors (the spec may have filtered candidates away).
func gpgSpecSuffix(keySpec string) string {
	if keySpec == "" {
		return ""
	}
	return fmt.Sprintf(" (--vrf-skey-gpg-key %q filtered the candidates)", keySpec)
}

// gpgAgentCandidates collects, in block order (primary first, then
// subkeys), the public keys the message's ESK ids name. A key the message
// names explicitly but that cannot be matched (unknown curve/version) is
// a hard error — the id-level match already succeeded, so it is
// genuinely the key to use.
func gpgAgentCandidates(blocks []*gpgKeyringBlock, wanted map[uint64]bool) ([]gpgAgentCandidate, error) {
	var cands []gpgAgentCandidate
	for _, b := range blocks {
		for _, k := range b.allKeys() {
			if !wanted[k.pub.KeyId] {
				continue
			}
			mat, err := newPubMaterial(k.pub)
			if err != nil {
				return nil, fmt.Errorf("the message names key 0x%016X, which llt cannot use: %w", k.pub.KeyId, err)
			}
			cands = append(cands, gpgAgentCandidate{pub: k.pub, sig: k.sig, primary: b.primaryPub(), uids: b.uids, mat: mat})
		}
	}
	return cands, nil
}

// gpgEskIdList renders ESK key ids for diagnostics: hidden recipients
// (gpg --throw-keyids) as such, real ones as gpg-style long ids.
func gpgEskIdList(ids []uint64) string {
	parts := make([]string, len(ids))
	for i, id := range ids {
		if id == 0 {
			parts[i] = "a hidden recipient (--throw-keyids)"
		} else {
			parts[i] = fmt.Sprintf("0x%016X", id)
		}
	}
	return strings.Join(parts, ", ")
}

// label renders a candidate for diagnostics: the block's first user id
// and the key id.
func (cd *gpgAgentCandidate) label() string {
	id := fmt.Sprintf("0x%016X", cd.pub.KeyId)
	if len(cd.uids) > 0 {
		return fmt.Sprintf("%q (%s)", cd.uids[0], id)
	}
	return id
}

// gpgKeyring is the parsed GnuPG public keyring.
type gpgKeyring struct {
	src    string             // where it came from, for diagnostics
	blocks []*gpgKeyringBlock // one per primary key in the keyring
}

// summary renders the keyring's key blocks (up to five) for diagnostics.
func (kr *gpgKeyring) summary() string {
	if len(kr.blocks) == 0 {
		return "no keys at all"
	}
	parts := make([]string, 0, len(kr.blocks))
	for i, b := range kr.blocks {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("+%d more", len(kr.blocks)-5))
			break
		}
		parts = append(parts, b.label())
	}
	return fmt.Sprintf("%d key block(s): %s", len(kr.blocks), strings.Join(parts, "; "))
}

// gpgKeyringBlock is one key of the public keyring: the primary key
// packet, its user ids, and the subkeys (with their parsed binding
// signatures). err records why a strict OpenPGP parser would reject the
// whole block (openpgp.ReadKeyRing silently drops such keys); a block
// whose primary packet is unreadable still contributes its subkeys.
type gpgKeyringBlock struct {
	uids    []string
	primary *packet.PublicKey // nil when the primary packet is unreadable
	subs    []*gpgKeyringKey
	err     error
}

// gpgKeyringKey is one parseable public key of a block: the primary, or
// a subkey with its parsed binding signature (nil when absent).
type gpgKeyringKey struct {
	pub *packet.PublicKey
	sig *packet.Signature
}

// allKeys returns the block's parseable public keys: primary first
// (when present), then subkeys.
func (b *gpgKeyringBlock) allKeys() []gpgKeyringKey {
	var out []gpgKeyringKey
	if b.primary != nil {
		out = append(out, gpgKeyringKey{pub: b.primary})
	}
	for _, s := range b.subs {
		out = append(out, *s)
	}
	return out
}

// primaryPub returns the block's primary key packet, nil when
// unreadable.
func (b *gpgKeyringBlock) primaryPub() *packet.PublicKey {
	return b.primary
}

// label renders the block for diagnostics.
func (b *gpgKeyringBlock) label() string {
	if b.primary != nil {
		id := fmt.Sprintf("0x%016X", b.primary.KeyId)
		if len(b.uids) > 0 {
			return fmt.Sprintf("%q (%s)", b.uids[0], id)
		}
		return id
	}
	if b.err != nil && len(b.subs) > 0 {
		sids := make([]string, len(b.subs))
		for i, s := range b.subs {
			sids[i] = fmt.Sprintf("0x%016X", s.pub.KeyId)
		}
		return fmt.Sprintf("an unreadable primary (%v), subkeys %s", b.err, strings.Join(sids, ", "))
	}
	if b.err != nil {
		return fmt.Sprintf("an unreadable key block (%v)", b.err)
	}
	return "an empty key block"
}

// gpgPublicKeyring reads and parses the GnuPG public keyring: pubring.kbx
// (the keybox format, kbx.go) with a pubring.gpg fallback. The public
// keys carry the key ids, fingerprints, user ids and creation times the
// agent does not expose; the message's ESK key ids are matched against
// them. It deliberately does not use openpgp.ReadKeyRing: that parser
// silently drops every key it cannot fully parse (an unsupported primary
// version, an unreadable signature, …) and only errors when nothing at
// all survives — the agent keyring needs to see those keys too, both to
// match their subkeys and to name what it could not read.
func gpgPublicKeyring() (*gpgKeyring, error) {
	home := os.Getenv("GNUPGHOME")
	if home == "" {
		uhd, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolving the GnuPG home: %w", err)
		}
		home = filepath.Join(uhd, ".gnupg")
	}
	kbxPath := filepath.Join(home, "pubring.kbx")
	kbxEmpty := false
	if data, err := os.ReadFile(kbxPath); err == nil {
		raw, err := kbxKeyBlocks(data)
		if err != nil {
			return nil, fmt.Errorf("parsing the keybox %s: %w", kbxPath, err)
		}
		if len(raw) > 0 {
			var all bytes.Buffer
			for _, b := range raw {
				all.Write(b)
			}
			blocks, err := gpgParseKeyBlocks(all.Bytes())
			if err != nil {
				return nil, fmt.Errorf("parsing the keys in %s: %w (run `gpg -k` to rebuild it?)", kbxPath, err)
			}
			return &gpgKeyring{src: fmt.Sprintf("%s (%d OpenPGP key block(s))", kbxPath, len(raw)), blocks: blocks}, nil
		}
		// A keybox with no OpenPGP key blocks: on a GnuPG ≥ 2.5 keyboxd home
		// the keys live in public-keys-v1.db (served by the keyboxd daemon)
		// and pubring.kbx is a stub — try the classic pubring.gpg export.
		kbxEmpty = true
	}
	gpgPath := filepath.Join(home, "pubring.gpg")
	if data, err := os.ReadFile(gpgPath); err == nil {
		blocks, err := gpgParseKeyBlocks(data)
		if err != nil {
			return nil, fmt.Errorf("parsing the keys in %s: %w", gpgPath, err)
		}
		src := gpgPath
		if kbxEmpty {
			src += " (pubring.kbx holds no OpenPGP key blocks)"
		}
		return &gpgKeyring{src: src, blocks: blocks}, nil
	}
	if kbxEmpty {
		if _, err := os.Stat(filepath.Join(home, "public-keys-v1.db")); err == nil {
			return nil, fmt.Errorf("%s holds no OpenPGP key blocks and this is a GnuPG ≥ 2.5 keyboxd home (public-keys-v1.db): llt reads the keybox file, not the keyboxd daemon. Export your public keys once with `gpg --export > %s` and retry (public material only, safe to keep)", kbxPath, gpgPath)
		}
		return nil, fmt.Errorf("%s holds no OpenPGP key blocks and %s does not exist; export your public keys once with `gpg --export > %s` and retry (public material only, safe to keep)", kbxPath, gpgPath, gpgPath)
	}
	if _, err := os.Stat(filepath.Join(home, "public-keys-v1.db")); err == nil {
		return nil, fmt.Errorf("no pubring.kbx and this is a GnuPG ≥ 2.5 keyboxd home (public-keys-v1.db): llt reads the keybox file, not the keyboxd daemon. Export your public keys once with `gpg --export > %s` and retry (public material only, safe to keep)", gpgPath)
	}
	return nil, fmt.Errorf("no GnuPG public keyring found in %s (the gpg-agent keyring needs it: it carries the key ids and creation times the agent does not expose; run `gpg -k` once)", home)
}

// gpgParseKeyBlocks walks the OpenPGP packets of one or more key blocks
// (primary public key, user ids, signatures, subkeys), splitting at
// primary public-key packets. Unparseable packets do not abort the walk
// (the packet reader consumes a failed packet's body before reporting
// the error, so the stream stays in sync): unsupported packets — which
// packet.Reader.Next would silently skip — are surfaced through
// NextWithUnsupported and recorded on the block, whose subkeys stay
// usable even when the primary packet is unreadable.
func gpgParseKeyBlocks(data []byte) ([]*gpgKeyringBlock, error) {
	pr := packet.NewReader(bytes.NewReader(data))
	var blocks []*gpgKeyringBlock
	var b *gpgKeyringBlock
	var lastSub *gpgKeyringKey
	cur := func() *gpgKeyringBlock {
		if b == nil {
			b = &gpgKeyringBlock{}
			blocks = append(blocks, b)
		}
		return b
	}
	for {
		p, err := pr.NextWithUnsupported()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("walking the OpenPGP packets: %w", err)
		}
		switch pk := p.(type) {
		case *packet.PublicKey:
			if pk.IsSubkey {
				k := &gpgKeyringKey{pub: pk}
				cur().subs = append(cur().subs, k)
				lastSub = k
			} else {
				b = &gpgKeyringBlock{primary: pk}
				blocks = append(blocks, b)
				lastSub = nil
			}
		case *packet.UserId:
			cur().uids = append(cur().uids, pk.Id)
			lastSub = nil // the next signature is this uid's, not a subkey binding
		case *packet.Signature:
			if lastSub != nil && lastSub.sig == nil {
				lastSub.sig = pk
			}
		case *packet.UnsupportedPacket:
			cur().err = pk.Error
			lastSub = nil
		}
	}
	return blocks, nil
}

// gpgKeyringFilterBlocks filters key blocks by the --vrf-skey-gpg-key
// spec, mirroring gpgFilterEntities for the secring path: hex specs of
// at least 8 characters match key ids and fingerprint prefixes of the
// primary or any subkey (salvaged subkeys of an unreadable primary
// included); anything else matches as a user-id substring.
func gpgKeyringFilterBlocks(blocks []*gpgKeyringBlock, spec string) []*gpgKeyringBlock {
	norm := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(spec), "0x")))
	var out []*gpgKeyringBlock
	for _, b := range blocks {
		if gpgBlockSpecMatches(norm, b) {
			out = append(out, b)
		}
	}
	return out
}

// gpgBlockSpecMatches reports whether norm (already lowercased, 0x
// stripped) matches the block.
func gpgBlockSpecMatches(norm string, b *gpgKeyringBlock) bool {
	if norm == "" {
		return false
	}
	if !(len(norm) >= 8 && isHexString(norm)) {
		for _, uid := range b.uids {
			if strings.Contains(strings.ToLower(uid), norm) {
				return true
			}
		}
		return false
	}
	for _, k := range b.allKeys() {
		fp := fmt.Sprintf("%x", k.pub.Fingerprint)
		id := fmt.Sprintf("%016x", k.pub.KeyId)
		short := fmt.Sprintf("%08x", uint32(k.pub.KeyId))
		if norm == id || norm == short || norm == fp || strings.HasPrefix(fp, norm) {
			return true
		}
	}
	return false
}

// gpgAgentCandidate is a public keyring key the message names, waiting to
// be matched to a gpg-agent keygrip.
type gpgAgentCandidate struct {
	pub     *packet.PublicKey
	sig     *packet.Signature // subkey binding signature, nil when absent
	primary *packet.PublicKey // the block's primary key packet; nil when unreadable, or pub itself for primaries
	uids    []string          // the block's user ids
	mat     *pubMaterial
}

// pubMaterial is the public material that identifies a key across the two
// halves of the flow: the packet half (from the public keyring) and the
// S-expression half (from the agent's READKEY).
type pubMaterial struct {
	rsa bool
	n   []byte // RSA modulus, minimal big-endian bytes
	q   []byte // ECC public point / X25519 public value
}

// newPubMaterial extracts pub's identifying public material from its v4
// packet serialization.
func newPubMaterial(pub *packet.PublicKey) (*pubMaterial, error) {
	if pub.Version != 4 {
		return nil, fmt.Errorf("key %016x has unsupported version %d (only v4 keys can be taken from the gpg-agent)", pub.KeyId, pub.Version)
	}
	var h bytes.Buffer
	if err := pub.SerializeForHash(&h); err != nil {
		return nil, fmt.Errorf("serializing public key %016x: %w", pub.KeyId, err)
	}
	body := h.Bytes()[3:]
	if len(body) < 6 {
		return nil, fmt.Errorf("public key %016x is truncated", pub.KeyId)
	}
	rest := body[6:] // version, creation time, algorithm
	switch pub.PubKeyAlgo {
	case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		n, _, ok := readMPI(rest)
		if !ok {
			return nil, fmt.Errorf("malformed RSA public key %016x", pub.KeyId)
		}
		return &pubMaterial{rsa: true, n: minimalBytes(n)}, nil
	case packet.PubKeyAlgoECDH, packet.PubKeyAlgoECDSA, packet.PubKeyAlgoEdDSA:
		if len(rest) < 1 {
			return nil, fmt.Errorf("malformed ECC public key %016x", pub.KeyId)
		}
		q, _, ok := readMPI(rest[1+int(rest[0]):])
		if !ok {
			return nil, fmt.Errorf("malformed ECC public key %016x", pub.KeyId)
		}
		return &pubMaterial{q: q}, nil
	case packet.PubKeyAlgoX25519:
		if len(rest) < 32 {
			return nil, fmt.Errorf("malformed X25519 public key %016x", pub.KeyId)
		}
		return &pubMaterial{q: rest[:32]}, nil
	default:
		return nil, fmt.Errorf("key %016x has unsupported algorithm %v for the gpg-agent keyring", pub.KeyId, pub.PubKeyAlgo)
	}
}

// sexpPublicMaterial extracts the identifying public material from the
// agent's READKEY answer ((public-key (ecc (curve ..)(q ..)) ...) or the
// rsa equivalent).
func sexpPublicMaterial(sexp []byte) (*pubMaterial, error) {
	root, err := parseCanonicalSexp(sexp)
	if err != nil {
		return nil, fmt.Errorf("parsing the gpg-agent's READKEY answer: %w", err)
	}
	if a, _ := root.atom(0); string(a) != "public-key" {
		return nil, fmt.Errorf("unexpected READKEY answer (want a public-key S-expression)")
	}
	if key := root.findList("rsa"); key != nil {
		n, ok := key.value("n")
		if !ok {
			return nil, fmt.Errorf("the READKEY answer has no RSA modulus")
		}
		return &pubMaterial{rsa: true, n: minimalBytes(n)}, nil
	}
	for _, name := range []string{"ecc", "eddsa"} {
		if key := root.findList(name); key != nil {
			q, ok := key.value("q")
			if !ok {
				return nil, fmt.Errorf("the READKEY answer has no public point")
			}
			return &pubMaterial{q: q}, nil
		}
	}
	return nil, fmt.Errorf("the READKEY answer is neither an ecc, eddsa nor rsa key")
}

// matches reports whether the packet half and the S-expression half
// describe the same key: equal RSA modulus, or equal public point (with
// the 0x40 MPI prefix and insignificant zero bytes normalized away — the
// agent stores Ed25519 points unprefixed, OpenPGP MPIs carry 0x40).
func (m *pubMaterial) matches(other *pubMaterial) bool {
	if m.rsa != other.rsa {
		return false
	}
	if m.rsa {
		return bytes.Equal(m.n, other.n)
	}
	return bytes.Equal(normalizePoint(m.q), normalizePoint(other.q))
}

// normalizePoint strips an EdDSA 0x40 prefix and insignificant leading
// zero bytes from a public point.
func normalizePoint(q []byte) []byte {
	q = minimalBytes(q)
	if len(q) == 33 && q[0] == 0x40 {
		return minimalBytes(q[1:])
	}
	return q
}

// readMPI reads an RFC 4880 MPI from data, returning its value bytes.
func readMPI(data []byte) (v []byte, rest []byte, ok bool) {
	if len(data) < 2 {
		return nil, nil, false
	}
	bits := int(data[0])<<8 | int(data[1])
	n := (bits + 7) / 8
	if len(data) < 2+n {
		return nil, nil, false
	}
	return data[2 : 2+n], data[2+n:], true
}

// minimalBytes strips leading zero bytes (keeping at least one byte).
func minimalBytes(b []byte) []byte {
	for len(b) > 1 && b[0] == 0 {
		b = b[1:]
	}
	return b
}

// newFormatPacket wraps body in a new-format OpenPGP packet header for
// tag (e.g. 5, the secret-key packet).
func newFormatPacket(tag byte, body []byte) []byte {
	n := len(body)
	var hdr []byte
	switch {
	case n < 192:
		hdr = []byte{0xC0 | tag, byte(n)}
	case n < 8384:
		n -= 192
		hdr = []byte{0xC0 | tag, byte(192 + n>>8), byte(n & 0xFF)}
	default:
		hdr = []byte{0xC0 | tag, 255, byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}
	}
	return append(hdr, body...)
}
