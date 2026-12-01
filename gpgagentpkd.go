package main

// Decrypting the GPG-encrypted VRF skey through the gpg-agent's PKDECRYPT:
// the agent-as-keyring path's message half. The agent performs the
// private-key operation itself (the secret never leaves it, and the
// unprotect is cached in its RAM, so the pinentry fires at most once per
// agent lifetime — exactly the `gpg -d` experience), and llt replicates
// the post-processing g10 does on the agent's answer (verified against
// the GnuPG 2.4.7 sources):
//
//   - the enc-val S-expressions g10 sends: `(enc-val (rsa (a <mpi>)))`
//     and `(enc-val (ecdh (s <m>)(e <point>)))` (g10/pubkey-enc.c get_it);
//   - RSA: the agent returns the RAW private-key operation (the PKCS#1
//     v1.5 frame with the leading zero stripped by its MPI encoding —
//     libgcrypt's rsa_decrypt without flags takes the raw path); g10's
//     get_it() strips the `02 || PS || 00` padding and validates
//     [algo][key][sum16]; a PADDING status of 0 (the smartcard path)
//     means the card already stripped it;
//   - ECDH: the agent returns the shared point (`04||X||Y` field-padded
//     for NIST curves, `40||X` for the legacy Curve25519 dialect); g10's
//     pk_ecdh_decrypt() then derives the KEK — param = curve OID ||
//     0x12 || [03 01 hash kek] || "Anonymous Sender    " || fingerprint,
//     KEK = H(00000001 || x || param)[:keklen], the retry variants for
//     the historical zero-stripping bugs included — and RFC 3394-unwraps
//     the session key, which is [algo][key][sum16][pkcs5 padding].
//
// The payload is then decrypted with go-crypto's own packet API
// (SymmetricallyEncrypted.Decrypt / AEADEncrypted.Decrypt), the
// decrypted packet stream is walked for the literal data, and embedded
// message signatures are verified against the public keyring.

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"fmt"
	"hash"
	"io"
	"os"
	"strings"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// gpgAgentDecryptMessage decrypts the GPG-encrypted VRF skey msg with the
// running gpg-agent and returns the plaintext payload. See the file
// comment for the protocol; gpgagentkeyring.go for the public-keyring
// half (candidate resolution and grip matching).
func gpgAgentDecryptMessage(file string, msg []byte, keySpec string) ([]byte, error) {
	esks, edp, err := gpgAgentMessagePackets(msg)
	if err != nil {
		return nil, fmt.Errorf("reading the packets of %s: %w", file, err)
	}
	ids := make([]uint64, len(esks))
	for i, esk := range esks {
		ids[i] = esk.keyId
	}
	kr, cands, err := gpgAgentResolveCandidates(ids, keySpec)
	if err != nil {
		return nil, err
	}

	c := gpgAgentConnect()
	if c == nil {
		return nil, fmt.Errorf("no gpg-agent is reachable, and the %q secret keyring needs one (export a secring once with `gpg --export-secret-keys KEYID` and pass --vrf-skey-gpg-keyring FILE instead)", gpgKeyringAgent)
	}
	defer c.Close()
	c.setPinentryContext()

	grips, err := c.keygrips()
	if err != nil {
		return nil, fmt.Errorf("gpg-agent KEYINFO: %w", err)
	}
	if len(grips) == 0 {
		return nil, fmt.Errorf("the gpg-agent serves no secret keys")
	}

	var lastErr error
	for _, grip := range grips {
		raw, err := c.readKey(grip)
		if err != nil {
			continue // not matchable (a card key, or a key mid-deletion)
		}
		mat, err := sexpPublicMaterial(raw)
		if err != nil {
			continue
		}
		for i := range cands {
			if !cands[i].mat.matches(mat) {
				continue
			}
			for _, esk := range esks {
				if esk.keyId != cands[i].pub.KeyId {
					continue
				}
				res, err := gpgAgentDecryptWith(c, grip, &cands[i], esk, edp)
				if err != nil {
					if strings.Contains(strings.ToLower(err.Error()), "cancel") {
						return nil, err
					}
					lastErr = err
					continue // a padding/checksum failure: a wrong key, try the next
				}
				if err := gpgVerifyMessageSignatures(kr, res, file); err != nil {
					return nil, err
				}
				return res.plain, nil
			}
		}
	}
	if lastErr != nil {
		return nil, fmt.Errorf("none of the gpg-agent's %d secret keys can decrypt %s (the public keyring candidate is %s; last attempt: %v): the secret may be under another GNUPGHOME - `gpg -L` lists what the agent serves%s",
			len(grips), file, cands[0].label(), lastErr, gpgSpecSuffix(keySpec))
	}
	return nil, fmt.Errorf("none of the gpg-agent's %d secret keys can decrypt %s (the public keyring candidate is %s): the secret may be under another GNUPGHOME - `gpg -L` lists what the agent serves%s",
		len(grips), file, cands[0].label(), gpgSpecSuffix(keySpec))
}

// gpgDecryptResult is the decrypted message: the literal payload plus the
// signature packets needed to verify it.
type gpgDecryptResult struct {
	plain []byte
	lit   *packet.LiteralData
	ops   []*packet.OnePassSignature
	sigs  []*packet.Signature
}

// gpgAgentDecryptWith runs one PKDECRYPT round: the enc-val S-expression
// for esk, the agent call, the g10 post-processing, and the payload
// decryption.
func gpgAgentDecryptWith(c *assuanClient, grip string, cd *gpgAgentCandidate, esk gpgEskData, edp packet.EncryptedDataPacket) (*gpgDecryptResult, error) {
	encval, err := gpgEncValSexp(esk, cd)
	if err != nil {
		return nil, err
	}
	value, padding, err := c.pkdecrypt(grip, encval, "llt: unlocking the GPG secret key to decrypt the VRF skey")
	if err != nil {
		return nil, err
	}
	cf, key, err := gpgAgentSessionKey(esk, cd, value, padding)
	if err != nil {
		return nil, err
	}
	return gpgDecryptPayload(edp, cf, key)
}

// gpgEncValSexp builds the canonical (enc-val ...) S-expression g10 sends
// for the message's session-key packet (g10/pubkey-enc.c get_it):
// `(enc-val (rsa (a <mpi>)))` or `(enc-val (ecdh (s <m>)(e <point>)))` —
// the atom values are the raw ESK fields.
func gpgEncValSexp(esk gpgEskData, cd *gpgAgentCandidate) ([]byte, error) {
	var b bytes.Buffer
	switch esk.algo {
	case 1, 2: // RSA, RSA-encrypt-only (the same enc-val)
		switch cd.pub.PubKeyAlgo {
		case packet.PubKeyAlgoRSA, packet.PubKeyAlgoRSAEncryptOnly, packet.PubKeyAlgoRSASignOnly:
		default:
			return nil, fmt.Errorf("the session-key packet is RSA but key %016x is %v", cd.pub.KeyId, cd.pub.PubKeyAlgo)
		}
		b.WriteString("(7:enc-val(3:rsa(1:a")
		writeCanonSexpAtom(&b, esk.mpi1)
		b.WriteString(")))")
	case 18: // ECDH
		if cd.pub.PubKeyAlgo != packet.PubKeyAlgoECDH {
			return nil, fmt.Errorf("the session-key packet is ECDH but key %016x is %v", cd.pub.KeyId, cd.pub.PubKeyAlgo)
		}
		b.WriteString("(7:enc-val(4:ecdh(1:s")
		writeCanonSexpAtom(&b, esk.mpi2)
		b.WriteString(")(1:e")
		writeCanonSexpAtom(&b, esk.mpi1)
		b.WriteString(")))")
	default:
		return nil, fmt.Errorf("the session-key packet uses public-key algorithm %d, which the agent keyring does not support; use the secring keyring (`gpg --export-secret-keys`) instead", esk.algo)
	}
	return b.Bytes(), nil
}

// writeCanonSexpAtom appends one canonical S-expression atom: the decimal
// byte length, a colon, the raw bytes.
func writeCanonSexpAtom(b *bytes.Buffer, v []byte) {
	fmt.Fprintf(b, "%d:", len(v))
	b.Write(v)
}

// gpgAgentSessionKey post-processes the agent's PKDECRYPT answer into the
// session key, the way g10 does: RSA unpadding for RSA packets, the RFC
// 6637 KDF plus RFC 3394 unwrap for ECDH ones.
func gpgAgentSessionKey(esk gpgEskData, cd *gpgAgentCandidate, value []byte, padding int) (packet.CipherFunction, []byte, error) {
	switch esk.algo {
	case 1, 2:
		return gpgRsaDecodeDEK(value, padding == 0)
	case 18:
		return gpgEcdhDecodeDEK(cd, esk, value)
	default:
		return 0, nil, fmt.Errorf("unsupported session-key algorithm %d", esk.algo)
	}
}

// gpgRsaDecodeDEK strips the PKCS#1 v1.5 type-2 padding from frame — the
// raw private-key operation the agent returned, its leading zero already
// stripped by the MPI encoding (a smartcard's answer may carry it; and
// with padding status 0 the card stripped the PKCS#1 layer itself) — and
// validates the [algo][key][sum16] session-key block, exactly g10's
// get_it().
func gpgRsaDecodeDEK(frame []byte, alreadyUnpadded bool) (packet.CipherFunction, []byte, error) {
	if len(frame) < 4 {
		return 0, nil, fmt.Errorf("the agent's RSA answer is too short to hold a session key")
	}
	n := 0
	if !alreadyUnpadded {
		if frame[0] == 0 {
			n = 1 // a smartcard returns the leading zero the MPI encoding strips
		}
		if frame[n] == 1 && frame[len(frame)-1] == 2 {
			return 0, nil, fmt.Errorf("the session key uses the pre-RFC4880 old-style encoding, which is not supported")
		}
		if frame[n] != 2 {
			return 0, nil, fmt.Errorf("the RSA frame is not PKCS#1 v1.5 type-2 padded (wrong key?)")
		}
		n++
		for n < len(frame) && frame[n] != 0 { // the non-zero random padding
			n++
		}
		if n >= len(frame) {
			return 0, nil, fmt.Errorf("the RSA frame has no padding separator (wrong key?)")
		}
		n++ // the zero separator
	}
	return gpgDecodeChecksumDEK(frame[n:])
}

// gpgDecodeChecksumDEK validates and splits the v3 session-key block
// [algo][key][sum16] (the checksum is the mod-65536 sum of the key
// bytes, big-endian at the end — the same check go-crypto and g10 do).
func gpgDecodeChecksumDEK(b []byte) (packet.CipherFunction, []byte, error) {
	if len(b) < 4 {
		return 0, nil, fmt.Errorf("truncated session-key block")
	}
	cf := packet.CipherFunction(b[0])
	if !cf.IsSupported() {
		return 0, nil, fmt.Errorf("unsupported cipher algorithm %d in the session key", b[0])
	}
	key := b[1 : len(b)-2]
	want := uint16(b[len(b)-2])<<8 | uint16(b[len(b)-1])
	var sum uint16
	for _, k := range key {
		sum += uint16(k)
	}
	if sum != want {
		return 0, nil, fmt.Errorf("session-key checksum mismatch (wrong key?)")
	}
	if len(key) != cf.KeySize() {
		return 0, nil, fmt.Errorf("the session key is %d bytes, want %d for %v", len(key), cf.KeySize(), cf)
	}
	return cf, key, nil
}

// gpgEcdhDecodeDEK turns the agent's ECDH shared point into the session
// key, replicating g10's pk_ecdh_decrypt(): extract the shared secret x,
// derive the KEK over the param string, RFC 3394-unwrap the ESK's wrapped
// key, strip the PKCS#5-style padding, validate [algo][key][sum16]. The
// KDF is tried three times (raw x, leading zeros stripped, trailing zeros
// stripped) exactly like go-crypto's ecdh.Decrypt, so messages encrypted
// by implementations with those historical bugs still decrypt.
func gpgEcdhDecodeDEK(cd *gpgAgentCandidate, esk gpgEskData, shared []byte) (packet.CipherFunction, []byte, error) {
	oid, kdf, fp, fieldLen, err := gpgEcdhKeyParams(cd.pub)
	if err != nil {
		return 0, nil, err
	}
	x, err := gpgEcdhSharedX(shared, fieldLen)
	if err != nil {
		return 0, nil, err
	}
	if len(esk.mpi2) < 1 || len(esk.mpi2) != 1+int(esk.mpi2[0]) {
		return 0, nil, fmt.Errorf("inconsistent ECDH wrapped-key field in the session-key packet")
	}
	wrapped := esk.mpi2[1:]
	var m []byte
	for _, variant := range [][]byte{x, stripLeadingZeros(x), stripTrailingZeros(x)} {
		kek, err := gpgEcdhKEK(variant, oid, kdf, fp)
		if err != nil {
			return 0, nil, err
		}
		m, err = aesKeyUnwrap(kek, wrapped)
		if err == nil {
			break
		}
	}
	if err != nil {
		return 0, nil, fmt.Errorf("unwrapping the ECDH session key (wrong key?): %w", err)
	}
	if len(m) == 0 || int(m[len(m)-1]) > len(m) {
		return 0, nil, fmt.Errorf("invalid ECDH padding (wrong key?)")
	}
	m = m[:len(m)-int(m[len(m)-1])]
	return gpgDecodeChecksumDEK(m)
}

// gpgEcdhKeyParams extracts the RFC 6637 KDF inputs from the recipient's
// public key: the curve OID field ([len || oid], g10's pkey[0]), the KDF
// parameters field ([3, 1, hash, kek], g10's pkey[2]), the fingerprint
// (its first 20 octets), and the curve's field size in bytes (the length
// of the shared secret x).
func gpgEcdhKeyParams(pub *packet.PublicKey) (oid, kdf, fp []byte, fieldLen int, err error) {
	if pub.Version != 4 {
		return nil, nil, nil, 0, fmt.Errorf("key %016x has unsupported version %d (only v4 keys can be taken from the gpg-agent)", pub.KeyId, pub.Version)
	}
	var h bytes.Buffer
	if err := pub.SerializeForHash(&h); err != nil {
		return nil, nil, nil, 0, fmt.Errorf("serializing public key %016x: %w", pub.KeyId, err)
	}
	body := h.Bytes()[3:] // 0x99, 2-byte length, then the v4 body
	if len(body) < 7 || body[5] != 18 {
		return nil, nil, nil, 0, fmt.Errorf("key %016x is not an ECDH key", pub.KeyId)
	}
	oidLen := int(body[6])
	if 7+oidLen > len(body) {
		return nil, nil, nil, 0, fmt.Errorf("malformed ECDH public key %016x", pub.KeyId)
	}
	oid = body[6 : 7+oidLen]
	pt, rest, ok := readMPI(body[7+oidLen:])
	if !ok || len(rest) < 4 || rest[0] != 3 || rest[1] != 1 {
		return nil, nil, nil, 0, fmt.Errorf("malformed ECDH public key %016x (KDF parameters)", pub.KeyId)
	}
	switch {
	case len(pt) >= 2 && pt[0] == 0x04 && (len(pt)-1)%2 == 0: // SEC1 uncompressed: 04 || X || Y
		fieldLen = (len(pt) - 1) / 2
	case len(pt) > 1 && (pt[0] == 0x40 || pt[0] == 0x41): // legacy Curve25519: 40 || X
		fieldLen = len(pt) - 1
	default:
		return nil, nil, nil, 0, fmt.Errorf("unsupported ECDH point encoding in key %016x", pub.KeyId)
	}
	kdf = rest[:4]
	fp = pub.Fingerprint
	if len(fp) > 20 {
		fp = fp[:20] // RFC 6637: the first 20 octets for v5 fingerprints
	}
	return oid, kdf, fp, fieldLen, nil
}

// gpgEcdhSharedX extracts the shared secret x from the agent's answer:
// the x coordinate at the curve's field size (a bare x), or its
// 04||X||Y / 40||X prefixed forms (what libgcrypt's ec2os and the legacy
// Curve25519 encodepoint produce, and what a smartcard returns).
func gpgEcdhSharedX(shared []byte, fieldLen int) ([]byte, error) {
	switch {
	case len(shared) == fieldLen:
		return shared, nil
	case len(shared) == 2*fieldLen+1 && shared[0] == 0x04:
		return shared[1 : 1+fieldLen], nil
	case len(shared) == fieldLen+1 && (shared[0] == 0x40 || shared[0] == 0x41):
		return shared[1:], nil
	}
	return nil, fmt.Errorf("the agent returned a %d-byte ECDH shared point, want %d (or its 04/40-prefixed form)", len(shared), fieldLen)
}

// gpgEcdhKEK derives the RFC 6637 KEK: Hash(00000001 || x || param), where
// param = curveOID || 0x12 (ECDH) || [3, 1, hash, kek] || "Anonymous
// Sender    " || fingerprint; the leftmost KEK-length bytes are the AES
// key-wrapping key. hash is the KDF hash id (8=SHA-256, 9=SHA-384,
// 10=SHA-512), kek the cipher id (7=AES-128, 8=AES-192, 9=AES-256).
func gpgEcdhKEK(x, oid, kdf, fp []byte) ([]byte, error) {
	if len(kdf) != 4 {
		return nil, fmt.Errorf("malformed KDF parameters")
	}
	var h hash.Hash
	switch kdf[2] {
	case 8:
		h = sha256.New()
	case 9:
		h = sha512.New384()
	case 10:
		h = sha512.New()
	default:
		return nil, fmt.Errorf("unsupported KDF hash id %d", kdf[2])
	}
	var kekLen int
	switch kdf[3] {
	case 7:
		kekLen = 16
	case 8:
		kekLen = 24
	case 9:
		kekLen = 32
	default:
		return nil, fmt.Errorf("unsupported KDF cipher id %d", kdf[3])
	}
	param := append(append(append(append(append([]byte{}, oid...), 0x12), kdf...),
		[]byte("Anonymous Sender    ")...), fp...)
	h.Write([]byte{0x00, 0x00, 0x00, 0x01})
	h.Write(x)
	h.Write(param)
	return h.Sum(nil)[:kekLen], nil
}

// stripLeadingZeros strips leading zero bytes (keeping at least one).
func stripLeadingZeros(b []byte) []byte {
	return minimalBytes(b)
}

// stripTrailingZeros strips trailing zero bytes (keeping at least one).
func stripTrailingZeros(b []byte) []byte {
	for len(b) > 1 && b[len(b)-1] == 0 {
		b = b[:len(b)-1]
	}
	return b
}

// gpgDecryptPayload decrypts the encrypted-data packet with the session
// key (go-crypto's own packet decryptors, so MDC and AEAD verification
// are the library's), walks the decrypted packet stream for the literal
// data, and collects the embedded signature packets.
func gpgDecryptPayload(edp packet.EncryptedDataPacket, cf packet.CipherFunction, key []byte) (*gpgDecryptResult, error) {
	body, err := edp.Decrypt(cf, key)
	if err != nil {
		return nil, fmt.Errorf("decrypting the message body: %w", err)
	}
	packets := packet.NewReader(body)
	res := &gpgDecryptResult{}
	var lit *packet.LiteralData
	for lit == nil {
		p, err := packets.Next()
		if err != nil {
			return nil, fmt.Errorf("parsing the decrypted payload: %w", err)
		}
		switch pk := p.(type) {
		case *packet.OnePassSignature:
			res.ops = append(res.ops, pk)
		case *packet.Compressed:
			packets.Push(pk.Body)
		case *packet.LiteralData:
			lit = pk
		case *packet.Marker, *packet.Padding:
			// markers and v6 padding: skip
		default:
			return nil, fmt.Errorf("unexpected %T packet in the decrypted payload", p)
		}
	}
	res.lit = lit
	res.plain, err = io.ReadAll(lit.Body)
	if err != nil {
		return nil, fmt.Errorf("reading the decrypted payload: %w", err)
	}
	for {
		p, err := packets.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("parsing the decrypted payload: %w", err)
		}
		if sig, ok := p.(*packet.Signature); ok {
			res.sigs = append(res.sigs, sig)
		}
	}
	if err := body.Close(); err != nil { // drains the rest: MDC / final AEAD tag verification
		return nil, fmt.Errorf("integrity check of the decrypted message: %w", err)
	}
	return res, nil
}

// gpgVerifyMessageSignatures verifies the message's embedded signatures
// (OnePassSignature + trailing Signature) against the signer's public key
// in the public keyring — the equivalent of what openpgp.ReadMessage does
// for the secring path. A signer whose key is not in the keyring only
// warns (the encryption already guarantees confidentiality); a failed
// verification is a hard error.
func gpgVerifyMessageSignatures(kr *gpgKeyring, res *gpgDecryptResult, file string) error {
	if len(res.sigs) == 0 {
		return nil
	}
	for _, sig := range res.sigs {
		pub := gpgSignerPubKey(kr, sig, res.ops)
		if pub == nil {
			fmt.Fprintf(os.Stderr, "warning: %s is signed by a key not in the GnuPG public keyring; signature not verified\n", file)
			continue
		}
		h, err := sig.PrepareVerify()
		if err != nil {
			return fmt.Errorf("preparing signature verification: %w", err)
		}
		var body io.Writer = h
		if sig.SigType == packet.SigTypeText {
			body = openpgp.NewCanonicalTextHash(h) // text signatures hash CRLF-canonicalized
		}
		if _, err := body.Write(res.plain); err != nil {
			return fmt.Errorf("hashing the decrypted payload: %w", err)
		}
		if sig.Version == 5 && (sig.SigType == packet.SigTypeBinary || sig.SigType == packet.SigTypeText) {
			sig.Metadata = res.lit // v5 signatures hash the literal-data metadata
		}
		if err := pub.VerifySignature(h, sig); err != nil {
			return fmt.Errorf("signature check failed for %s: %w", file, err)
		}
	}
	return nil
}

// gpgSignerPubKey finds the signature's issuer in the public keyring: by
// the signature's own issuer subpacket, else by the one-pass packets'
// key ids.
func gpgSignerPubKey(kr *gpgKeyring, sig *packet.Signature, opss []*packet.OnePassSignature) *packet.PublicKey {
	ids := make([]uint64, 0, 1+len(opss))
	if sig.IssuerKeyId != nil {
		ids = append(ids, *sig.IssuerKeyId)
	}
	for _, ops := range opss {
		ids = append(ids, ops.KeyId)
	}
	for _, b := range kr.blocks {
		for _, k := range b.allKeys() {
			for _, id := range ids {
				if k.pub.KeyId == id {
					return k.pub
				}
			}
		}
	}
	return nil
}

// gpgEskData is one public-key session-key (PKESK) packet of the message
// with its ciphertext fields — the parts go-crypto's EncryptedKey keeps
// unexported, so the walk below parses them from the raw packets.
type gpgEskData struct {
	keyId uint64
	algo  byte
	mpi1  []byte // RSA: the ciphertext; ECDH: the ephemeral point; ElGamal: g^r
	mpi2  []byte // ECDH: [length || RFC 3394-wrapped key]; ElGamal: m*y^r
}

// gpgAgentMessagePackets parses the message into its session-key packets
// and the encrypted-data packet: a raw packet walk for the ESK ciphertext
// fields, then go-crypto's packet reader for the payload packet (it
// handles partial body lengths).
func gpgAgentMessagePackets(msg []byte) (esks []gpgEskData, edp packet.EncryptedDataPacket, err error) {
	data, err := gpgMessageBytes(msg)
	if err != nil {
		return nil, nil, err
	}
	esks, off, err := gpgWalkPackets(data)
	if err != nil {
		return nil, nil, err
	}
	pr := packet.NewReader(bytes.NewReader(data[off:]))
	p, err := pr.Next()
	if err != nil {
		return nil, nil, fmt.Errorf("parsing the encrypted payload: %w", err)
	}
	switch pk := p.(type) {
	case *packet.SymmetricallyEncrypted:
		if !pk.IntegrityProtected {
			return nil, nil, fmt.Errorf("the encrypted VRF skey is not integrity-protected (an MDC-less OpenPGP message); refusing to decrypt it")
		}
		edp = pk
	case *packet.AEADEncrypted:
		edp = pk
	default:
		return nil, nil, fmt.Errorf("unexpected %T packet where the encrypted payload should be", p)
	}
	return esks, edp, nil
}

// gpgMessageBytes returns the raw OpenPGP message bytes, decoding ASCII
// armor when the message is armored (gpgMessageReader does the shape
// checks).
func gpgMessageBytes(data []byte) ([]byte, error) {
	r, err := gpgMessageReader(data)
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

// gpgEskKeyIds returns the key ids named by the message's session-key
// packets: the ids of the keys that can decrypt it.
func gpgEskKeyIds(msg []byte) ([]uint64, error) {
	data, err := gpgMessageBytes(msg)
	if err != nil {
		return nil, err
	}
	esks, _, err := gpgWalkPackets(data)
	ids := make([]uint64, len(esks))
	for i, esk := range esks {
		ids[i] = esk.keyId
	}
	if err != nil {
		return ids, fmt.Errorf("walking the OpenPGP packets: %w", err)
	}
	return ids, nil
}

// gpgWalkPackets walks the message's packets, parsing every public-key
// session-key packet (tag 1) into gpgEskData and stopping at the first
// encrypted-data packet (tag 9, 18 or 20), whose offset it returns: the
// ESKs precede the payload, everything else in between is skipped.
func gpgWalkPackets(data []byte) ([]gpgEskData, int, error) {
	var esks []gpgEskData
	off := 0
	for off < len(data) {
		ctb := data[off]
		if ctb&0x80 == 0 {
			return nil, 0, fmt.Errorf("byte %d does not start an OpenPGP packet", off)
		}
		tag, bodyOff, bodyLen, partial, err := readPacketHeader(data, off)
		if err != nil {
			return nil, 0, err
		}
		switch tag {
		case 1: // public-key session-key packet
			esk, err := parseEskBody(data[bodyOff : bodyOff+bodyLen])
			if err != nil {
				return nil, 0, err
			}
			esks = append(esks, esk)
		case 9, 18, 20: // encrypted-data packets: the payload starts here
			return esks, off, nil
		}
		if partial {
			return nil, 0, fmt.Errorf("unexpected partial-length packet at offset %d", off)
		}
		off = bodyOff + bodyLen
	}
	return esks, 0, fmt.Errorf("the message carries no encrypted payload")
}

// readPacketHeader parses one packet header at off: the tag, the body
// offset and length, and whether the length is partial. Old- and
// new-format headers with definite lengths are handled; indeterminate
// old-format lengths cover the rest of the stream.
func readPacketHeader(data []byte, off int) (tag byte, bodyOff int, bodyLen int, partial bool, err error) {
	ctb := data[off]
	if ctb&0x40 == 0 { // old format
		tag = (ctb >> 2) & 0x0F
		bodyOff = off + 1
		switch ctb & 0x03 {
		case 0:
			if bodyOff+1 > len(data) {
				return 0, 0, 0, false, fmt.Errorf("truncated packet header at offset %d", off)
			}
			bodyLen = int(data[bodyOff])
			bodyOff++
		case 1:
			if bodyOff+2 > len(data) {
				return 0, 0, 0, false, fmt.Errorf("truncated packet header at offset %d", off)
			}
			bodyLen = int(binary.BigEndian.Uint16(data[bodyOff:]))
			bodyOff += 2
		case 2:
			if bodyOff+4 > len(data) {
				return 0, 0, 0, false, fmt.Errorf("truncated packet header at offset %d", off)
			}
			bodyLen = int(binary.BigEndian.Uint32(data[bodyOff:]))
			bodyOff += 4
		default: // indeterminate: the rest of the stream
			bodyLen = len(data) - bodyOff
		}
	} else { // new format
		tag = ctb & 0x3F
		if off+2 > len(data) {
			return 0, 0, 0, false, fmt.Errorf("truncated packet header at offset %d", off)
		}
		b := data[off+1]
		switch {
		case b < 192:
			bodyLen = int(b)
			bodyOff = off + 2
		case b <= 223:
			if off+3 > len(data) {
				return 0, 0, 0, false, fmt.Errorf("truncated packet header at offset %d", off)
			}
			bodyLen = (int(b-192) << 8) + int(data[off+2]) + 192
			bodyOff = off + 3
		case b == 255:
			if off+6 > len(data) {
				return 0, 0, 0, false, fmt.Errorf("truncated packet header at offset %d", off)
			}
			bodyLen = int(binary.BigEndian.Uint32(data[off+2 : off+6]))
			bodyOff = off + 6
		default: // partial body length
			partial = true
			bodyLen = 1 << (b & 0x1F)
			bodyOff = off + 2
		}
	}
	if bodyOff+bodyLen > len(data) {
		return 0, 0, 0, false, fmt.Errorf("packet at offset %d is truncated", off)
	}
	return tag, bodyOff, bodyLen, partial, nil
}

// parseEskBody parses a public-key session-key packet body (v3 and v6)
// into its id, algorithm and ciphertext fields: the RSA ciphertext MPI;
// the ECDH ephemeral-point MPI plus the [length || wrapped key] field.
func parseEskBody(body []byte) (gpgEskData, error) {
	if len(body) < 11 {
		return gpgEskData{}, fmt.Errorf("truncated session-key packet")
	}
	e := gpgEskData{}
	off := 1
	switch body[0] {
	case 3:
		e.keyId = binary.BigEndian.Uint64(body[1:9])
		off = 9
	case 6:
		size := int(body[1])
		off = 2
		if size != 0 { // a non-anonymous recipient: key version + fingerprint
			if len(body) < off+size || size < 2 {
				return gpgEskData{}, fmt.Errorf("truncated session-key packet header")
			}
			fp := body[off+1 : off+size]
			if body[off] == 6 {
				e.keyId = binary.BigEndian.Uint64(fp[:8])
			} else {
				e.keyId = binary.BigEndian.Uint64(fp[len(fp)-8:])
			}
			off += size
		}
	default:
		return gpgEskData{}, fmt.Errorf("unknown session-key packet version %d", body[0])
	}
	e.algo = body[off]
	off++
	rest := body[off:]
	switch e.algo {
	case 1, 2: // RSA, RSA-encrypt-only
		v, _, ok := readMPI(rest)
		if !ok {
			return gpgEskData{}, fmt.Errorf("malformed RSA session-key packet")
		}
		e.mpi1 = v
	case 16: // ElGamal
		v1, r2, ok := readMPI(rest)
		if !ok {
			return gpgEskData{}, fmt.Errorf("malformed ElGamal session-key packet")
		}
		v2, _, ok := readMPI(r2)
		if !ok {
			return gpgEskData{}, fmt.Errorf("malformed ElGamal session-key packet")
		}
		e.mpi1, e.mpi2 = v1, v2
	case 18: // ECDH
		v, r2, ok := readMPI(rest)
		if !ok {
			return gpgEskData{}, fmt.Errorf("malformed ECDH session-key packet")
		}
		e.mpi1 = v
		if len(r2) < 1 || len(r2) != 1+int(r2[0]) {
			return gpgEskData{}, fmt.Errorf("inconsistent ECDH wrapped-key field in the session-key packet")
		}
		e.mpi2 = r2
	default:
		// X25519/X448/PQC session-key packets: kept unparsed; the
		// candidate match rejects them with a precise message.
	}
	return e, nil
}
