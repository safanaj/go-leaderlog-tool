package main

// Tests for kbx.go. Everything here is hermetic (in-process synthetic
// fixtures built with go-crypto packet serializers) except
// TestKbxInteropRealGpg, which shells out to gpg ONLY when KBX_INTEROP=1
// and always into a throwaway GNUPGHOME under the test's temp dir —
// never the host's real ~/.gnupg or any real keyring.

import (
	"bytes"
	"crypto/sha1"
	"encoding/binary"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/packet"
)

// --- synthetic key-block construction ---------------------------------

// buildKeyBlock hand-assembles a transferable public key packet sequence
// from a go-crypto Entity, using the packet serializers directly:
// public-key packet, user-id packet, its self-signature, then per subkey
// the public-subkey packet and its binding signature.  It returns the
// block plus the offset/length of the user-id packet within it (needed
// for the blob's uid-info entry).
func buildKeyBlock(t *testing.T, e *openpgp.Entity) (block []byte, uidOff, uidLen int) {
	t.Helper()
	var buf bytes.Buffer
	if err := e.PrimaryKey.Serialize(&buf); err != nil {
		t.Fatalf("serializing public-key packet: %v", err)
	}
	// openpgp.NewEntity creates exactly one identity.
	var ident *openpgp.Identity
	for _, id := range e.Identities {
		ident = id
	}
	if ident == nil {
		t.Fatalf("entity has no identity")
	}
	uidOff = buf.Len()
	if err := ident.UserId.Serialize(&buf); err != nil {
		t.Fatalf("serializing user-id packet: %v", err)
	}
	uidLen = buf.Len() - uidOff
	if err := ident.SelfSignature.Serialize(&buf); err != nil {
		t.Fatalf("serializing user-id self-signature: %v", err)
	}
	for _, sk := range e.Subkeys {
		if err := sk.PublicKey.Serialize(&buf); err != nil {
			t.Fatalf("serializing public-subkey packet: %v", err)
		}
		if err := sk.Sig.Serialize(&buf); err != nil {
			t.Fatalf("serializing subkey binding signature: %v", err)
		}
	}
	return buf.Bytes(), uidOff, uidLen
}

// --- synthetic keybox-blob construction --------------------------------

func put8(b *bytes.Buffer, v byte) { b.WriteByte(v) }
func put16(b *bytes.Buffer, v uint16) {
	b.Write([]byte{byte(v >> 8), byte(v)})
}
func put32(b *bytes.Buffer, v uint32) {
	b.Write([]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

// buildHeaderBlob mirrors _keybox_write_header_blob (kbx/keybox-file.c:160-190).
func buildHeaderBlob() []byte {
	image := make([]byte, blobHeaderSize)
	binary.BigEndian.PutUint32(image[0:4], blobHeaderSize)
	image[4] = blobTypeHeader
	image[5] = 1    // version
	image[7] = 0x02 // header flags: OpenPGP data may be available
	copy(image[8:12], "KBXf")
	binary.BigEndian.PutUint32(image[16:20], 0x5A5A5A5A) // file_created_at
	binary.BigEndian.PutUint32(image[20:24], 0x5A5A5A5A) // last_maintenance_run
	return image
}

// buildFakeBlob builds a minimal non-OpenPGP blob (X.509 or empty) that the
// parser must skip by its declared length, like the GnuPG search loop does
// (kbx/keybox-search.c:1085-1101).
func buildFakeBlob(typ byte) []byte {
	image := make([]byte, 40)
	binary.BigEndian.PutUint32(image[0:4], 40)
	image[4] = typ
	if typ == blobTypeX509 {
		image[5] = 1                                 // version
		binary.BigEndian.PutUint32(image[8:12], 20)  // raw data offset
		binary.BigEndian.PutUint32(image[12:16], 16) // raw data length
		copy(image[20:36], "FAKE-CERT-BYTES!")
	}
	return image
}

// buildPgpBlob wraps a serialized key block into an OpenPGP keybox blob with
// correct framing, offset fixups and the trailing SHA-1 checksum, mirroring
// create_blob_header + pgp_create_blob_keyblock + create_blob_finish
// (kbx/keybox-blob.c:557,475,688).  version selects the v1 (28-byte key
// info) or v2 (56-byte key info) framing.
func buildPgpBlob(t *testing.T, version byte, e *openpgp.Entity, block []byte, uidOff, uidLen int) []byte {
	t.Helper()
	fprs := [][]byte{e.PrimaryKey.Fingerprint}
	for _, sk := range e.Subkeys {
		fprs = append(fprs, sk.PublicKey.Fingerprint)
	}
	keyInfoSize := 28
	if version == 2 {
		keyInfoSize = 56
	}

	var b bytes.Buffer
	put32(&b, 0) // blob length: fixup below
	put8(&b, blobTypePGP)
	put8(&b, version)
	put16(&b, 0) // blob flags
	put32(&b, 0) // key block offset: fixup below
	put32(&b, 0) // key block length: fixup below
	put16(&b, uint16(len(fprs)))
	put16(&b, uint16(keyInfoSize))
	for _, fpr := range fprs {
		if version == 1 {
			if len(fpr) != 20 {
				t.Fatalf("v1 blob needs a 20-byte fingerprint, got %d", len(fpr))
			}
			b.Write(fpr)
			// keyid offset: for v4 keys GnuPG points 8 bytes back, into the
			// last 8 bytes of the fingerprint (kbx/keybox-blob.c:640-649).
			put32(&b, uint32(b.Len()-8))
			put16(&b, 0) // key flags
			put16(&b, 0) // RFU
		} else {
			if len(fpr) > 32 {
				t.Fatalf("v2 blob fingerprint too long: %d", len(fpr))
			}
			b.Write(fpr)
			b.Write(make([]byte, 32-len(fpr))) // right-pad to 32 bytes
			flags := uint16(0)
			if len(fpr) == 32 {
				flags |= 0x80
			}
			put16(&b, flags)
			put16(&b, 0)              // RFU
			b.Write(make([]byte, 20)) // keygrip (zeros, like GnuPG's FIXME filler)
		}
	}
	put16(&b, 0) // serial number length
	put16(&b, 1) // nuids
	put16(&b, 12)
	uidOffField := b.Len()
	put32(&b, 0) // uid offset: fixup below
	put32(&b, uint32(uidLen))
	put16(&b, 0) // uid flags
	put8(&b, 0)  // validity
	put8(&b, 0)  // RFU
	nsigs := 1 + len(e.Subkeys)
	put16(&b, uint16(nsigs))
	put16(&b, 4)
	for i := 0; i < nsigs; i++ {
		put32(&b, 0) // signature status: not checked
	}
	put8(&b, 0)           // ownertrust
	put8(&b, 0)           // all_validity
	put16(&b, 0)          // RFU
	put32(&b, 0)          // recheck_after
	put32(&b, 0)          // newest timestamp
	put32(&b, 0x5A5A5A5A) // blob created at
	put32(&b, 0)          // reserved space size
	kbStart := b.Len()
	b.Write(block)
	sum := sha1.Sum(b.Bytes()) // trailing SHA-1 over blob[0:len-20]
	b.Write(sum[:])

	image := b.Bytes()
	binary.BigEndian.PutUint32(image[0:4], uint32(len(image)))
	binary.BigEndian.PutUint32(image[8:12], uint32(kbStart))
	binary.BigEndian.PutUint32(image[12:16], uint32(len(block)))
	binary.BigEndian.PutUint32(image[uidOffField:uidOffField+4], uint32(kbStart+uidOff))
	return image
}

type synthKey struct {
	entity         *openpgp.Entity
	block          []byte
	uidOff, uidLen int
}

func buildSyntheticKey(t *testing.T, email string, cfg *packet.Config) synthKey {
	t.Helper()
	e, err := openpgp.NewEntity("Hermetic Test", "", email, cfg)
	if err != nil {
		t.Fatalf("openpgp.NewEntity(%q): %v", email, err)
	}
	block, uidOff, uidLen := buildKeyBlock(t, e)
	return synthKey{entity: e, block: block, uidOff: uidOff, uidLen: uidLen}
}

func buildSyntheticKeybox(t *testing.T, version byte, keys ...synthKey) []byte {
	t.Helper()
	var file bytes.Buffer
	file.Write(buildHeaderBlob())
	for i, k := range keys {
		file.Write(buildPgpBlob(t, version, k.entity, k.block, k.uidOff, k.uidLen))
		if i == 0 {
			file.Write(buildFakeBlob(blobTypeX509)) // non-OpenPGP blobs must be skipped
		}
	}
	file.Write(buildFakeBlob(blobTypeEmpty)) // trailing deleted (type 0) record
	return file.Bytes()
}

func ecdsaConfig() *packet.Config {
	return &packet.Config{Algorithm: packet.PubKeyAlgoECDSA, Curve: packet.CurveNistP256}
}

// assertEntityEmail checks that a key block parses as exactly one entity
// claiming the given email.
func assertEntityEmail(t *testing.T, block []byte, wantEmail string) {
	t.Helper()
	el, err := openpgp.ReadKeyRing(bytes.NewReader(block))
	if err != nil {
		t.Fatalf("openpgp.ReadKeyRing: %v", err)
	}
	if len(el) != 1 {
		t.Fatalf("got %d entities in key block, want 1", len(el))
	}
	found := false
	for _, id := range el[0].Identities {
		if id.UserId.Email == wantEmail {
			found = true
		}
	}
	if !found {
		t.Errorf("entity does not claim email %q (identities: %v)", wantEmail, el[0].Identities)
	}
}

// --- (a) hermetic tests --------------------------------------------------

func TestKbxKeyBlocksSynthetic(t *testing.T) {
	emailA := "alice@hermetic.example"
	emailB := "bob@hermetic.example"
	keyA := buildSyntheticKey(t, emailA, ecdsaConfig()) // ECDSA P-256 + ECDH subkey
	keyB := buildSyntheticKey(t, emailB, nil)           // default RSA + RSA subkey
	file := buildSyntheticKeybox(t, 1, keyA, keyB)

	got, err := kbxKeyBlocks(file)
	if err != nil {
		t.Fatalf("kbxKeyBlocks: %v", err)
	}
	if len(got) != 2 {
		t.Fatalf("got %d key blocks, want 2", len(got))
	}
	if !bytes.Equal(got[0], keyA.block) {
		t.Errorf("key block 0 is not byte-identical to the serialized block")
	}
	if !bytes.Equal(got[1], keyB.block) {
		t.Errorf("key block 1 is not byte-identical to the serialized block")
	}
	assertEntityEmail(t, got[0], emailA)
	assertEntityEmail(t, got[1], emailB)
}

func TestKbxKeyBlocksVersion2Blob(t *testing.T) {
	// Version-2 OpenPGP blobs (32-byte fingerprint slots, 56-byte key-info
	// entries, no keyid offsets) must parse the same way.
	email := "v2blob@hermetic.example"
	key := buildSyntheticKey(t, email, ecdsaConfig())
	file := buildSyntheticKeybox(t, 2, key)

	got, err := kbxKeyBlocks(file)
	if err != nil {
		t.Fatalf("kbxKeyBlocks: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], key.block) {
		t.Fatalf("got %d blocks, want 1 byte-identical block", len(got))
	}
	assertEntityEmail(t, got[0], email)
}

func TestKbxHeaderOnly(t *testing.T) {
	blocks, err := kbxKeyBlocks(buildHeaderBlob())
	if err != nil {
		t.Fatalf("kbxKeyBlocks on a header-only keybox: %v", err)
	}
	if len(blocks) != 0 {
		t.Fatalf("got %d blocks, want 0", len(blocks))
	}
}

func TestKbxKeyBlocksFile(t *testing.T) {
	email := "filetest@hermetic.example"
	key := buildSyntheticKey(t, email, ecdsaConfig())
	file := buildSyntheticKeybox(t, 1, key)

	path := filepath.Join(t.TempDir(), "pubring.kbx")
	if err := os.WriteFile(path, file, 0o600); err != nil {
		t.Fatalf("writing synthetic keybox: %v", err)
	}
	got, err := kbxKeyBlocksFile(path)
	if err != nil {
		t.Fatalf("kbxKeyBlocksFile: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], key.block) {
		t.Fatalf("got %d blocks, want 1 byte-identical block", len(got))
	}

	if _, err := kbxKeyBlocksFile(filepath.Join(t.TempDir(), "missing.kbx")); err == nil {
		t.Fatalf("kbxKeyBlocksFile on a missing file: want error, got nil")
	}
}

func TestKbxStaleChecksumTolerated(t *testing.T) {
	// GnuPG patches blob bytes in place without recomputing the trailing
	// SHA-1 (keybox_set_flags, kbx/keybox-update.c:501-577; keybox_delete,
	// kbx/keybox-update.c:582-624), so a stale checksum must not break
	// extraction.  Flip a framing byte (blob flags) after the checksum was
	// computed.
	email := "stale@hermetic.example"
	key := buildSyntheticKey(t, email, ecdsaConfig())
	file := buildSyntheticKeybox(t, 1, key)

	pgpBlobStart := blobHeaderSize + len(buildFakeBlob(blobTypeX509))
	file[pgpBlobStart+6] ^= 0x02 // blob flags byte inside the first OpenPGP blob

	got, err := kbxKeyBlocks(file)
	if err != nil {
		t.Fatalf("kbxKeyBlocks with stale checksum: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], key.block) {
		t.Fatalf("got %d blocks, want 1 byte-identical block", len(got))
	}
}

func TestKbxTrailingZeroPadding(t *testing.T) {
	// The format defines no EOF padding, but an all-zero tail shorter than
	// a blob header is tolerated defensively.
	email := "pad@hermetic.example"
	key := buildSyntheticKey(t, email, ecdsaConfig())
	file := buildSyntheticKeybox(t, 1, key)

	got, err := kbxKeyBlocks(append(append([]byte{}, file...), 0, 0, 0))
	if err != nil {
		t.Fatalf("kbxKeyBlocks with 3 trailing zero bytes: %v", err)
	}
	if len(got) != 1 || !bytes.Equal(got[0], key.block) {
		t.Fatalf("got %d blocks, want 1 byte-identical block", len(got))
	}
}

// --- (b) corruption tests --------------------------------------------------

func TestKbxCorruption(t *testing.T) {
	email := "corrupt@hermetic.example"
	key := buildSyntheticKey(t, email, ecdsaConfig())
	blob := buildPgpBlob(t, 1, key.entity, key.block, key.uidOff, key.uidLen)
	validFile := func() []byte {
		f := append([]byte{}, buildHeaderBlob()...)
		return append(f, blob...)
	}
	fresh := validFile()

	cases := []struct {
		name    string
		mutate  func([]byte) []byte
		wantErr string // non-empty: error must contain this substring
	}{
		{"empty input", func(f []byte) []byte { return nil }, "no header blob"},
		{"bad magic", func(f []byte) []byte { f[9] ^= 0xFF; return f }, "KBXf"},
		{"header blob truncated", func(f []byte) []byte { return f[:31] }, "truncated blob"},
		{"missing header blob", func(f []byte) []byte { return f[blobHeaderSize:] }, "header blob"},
		{"truncated blob", func(f []byte) []byte { return f[:len(f)-10] }, "truncated blob"},
		{"blob length below minimum", func(f []byte) []byte {
			binary.BigEndian.PutUint32(f[blobHeaderSize:blobHeaderSize+4], 4)
			return f
		}, "impossible declared length"},
		{"blob length overruns file", func(f []byte) []byte {
			binary.BigEndian.PutUint32(f[blobHeaderSize:blobHeaderSize+4], uint32(len(f)+1))
			return f
		}, "truncated blob"},
		{"blob length above limit", func(f []byte) []byte {
			binary.BigEndian.PutUint32(f[blobHeaderSize:blobHeaderSize+4], kbxImageLenLimit+1)
			return f
		}, "exceeds"},
		{"trailing garbage", func(f []byte) []byte { return append(f, 1, 2, 3) }, "truncated blob header"},
		{"long zero tail", func(f []byte) []byte { return append(f, 0, 0, 0, 0, 0, 0) }, "impossible declared length"},
		{"unsupported blob version", func(f []byte) []byte { f[blobHeaderSize+5] = 3; return f }, "unsupported blob version"},
		{"nkeys zero", func(f []byte) []byte {
			f[blobHeaderSize+16] = 0
			f[blobHeaderSize+17] = 0
			return f
		}, "nkeys"},
		{"key block offset out of bounds", func(f []byte) []byte {
			binary.BigEndian.PutUint32(f[blobHeaderSize+8:blobHeaderSize+12], 0x7FFF0000)
			return f
		}, "exceeds blob length"},
		{"key block overlaps checksum", func(f []byte) []byte {
			kbOff := binary.BigEndian.Uint32(f[blobHeaderSize+8 : blobHeaderSize+12])
			binary.BigEndian.PutUint32(f[blobHeaderSize+12:blobHeaderSize+16], uint32(len(blob))-kbOff-10)
			return f
		}, "overlaps the trailing"},
		{"uid offset out of bounds", func(f []byte) []byte {
			// uid table starts after the key-info table and the 2-byte
			// serial length: 20 + nkeys*28 + 2; the first uid entry's
			// offset field follows nuids(2) + uid-info-size(2).
			nkeys := int(binary.BigEndian.Uint16(f[blobHeaderSize+16 : blobHeaderSize+18]))
			uidEntry := blobHeaderSize + 20 + nkeys*28 + 2 + 2 + 2
			binary.BigEndian.PutUint32(f[uidEntry:uidEntry+4], 0x7FFF0000)
			return f
		}, "out of bounds"},
		{"keyid offset out of bounds", func(f []byte) []byte {
			// first key entry's keyid offset field at 20 + 20 = 40
			binary.BigEndian.PutUint32(f[blobHeaderSize+40:blobHeaderSize+44], 0x7FFF0000)
			return f
		}, "keyid offset"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.mutate(append([]byte{}, fresh...))
			blocks, err := kbxKeyBlocks(f)
			if err == nil {
				t.Fatalf("kbxKeyBlocks succeeded on corrupt input (got %d blocks); want error containing %q", len(blocks), tc.wantErr)
			}
			if !bytes.Contains([]byte(err.Error()), []byte(tc.wantErr)) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// --- (c) opt-in real-gpg interop test -------------------------------------

func TestKbxInteropRealGpg(t *testing.T) {
	if os.Getenv("KBX_INTEROP") != "1" {
		t.Skip("opt-in test: set KBX_INTEROP=1 to run (shells out to gpg with a throwaway GNUPGHOME)")
	}
	gpgPath, err := exec.LookPath("gpg")
	if err != nil {
		t.Fatalf("gpg not found in PATH: %v", err)
	}

	tmp := t.TempDir()
	home := filepath.Join(tmp, "gnupg")
	if err := os.MkdirAll(home, 0o700); err != nil {
		t.Fatalf("creating throwaway GNUPGHOME: %v", err)
	}

	keyParams := []struct{ email, params string }{
		{"interop-one@example.org", `%no-protection
Key-Type: ECDSA
Key-Curve: NIST P-256
Key-Usage: sign
Subkey-Type: ECDH
Subkey-Curve: NIST P-256
Subkey-Usage: encrypt
Name-Real: Interop One
Name-Email: interop-one@example.org
Expire-Date: 0
%commit
`},
		{"interop-two@example.org", `%no-protection
Key-Type: RSA
Key-Length: 2048
Key-Usage: sign
Subkey-Type: RSA
Subkey-Length: 2048
Subkey-Usage: encrypt
Name-Real: Interop Two
Name-Email: interop-two@example.org
Expire-Date: 0
%commit
`},
	}
	for i, kp := range keyParams {
		paramsPath := filepath.Join(tmp, "keyparams-"+string(rune('1'+i))+".txt")
		if err := os.WriteFile(paramsPath, []byte(kp.params), 0o600); err != nil {
			t.Fatalf("writing keyparams file: %v", err)
		}
		cmd := exec.Command(gpgPath, "--homedir", home, "--batch", "--gen-key", paramsPath)
		cmd.Env = append(os.Environ(), "GNUPGHOME="+home)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("gpg --gen-key for %q: %v\n%s", kp.email, err, out)
		}
	}

	kbxPath := filepath.Join(home, "pubring.kbx")
	if _, err := os.Stat(kbxPath); err != nil {
		t.Fatalf("gpg did not create %s: %v", kbxPath, err)
	}
	blocks, err := kbxKeyBlocksFile(kbxPath)
	if err != nil {
		t.Fatalf("kbxKeyBlocksFile(%s): %v", kbxPath, err)
	}
	if len(blocks) != 2 {
		t.Fatalf("got %d key blocks, want 2 (one per generated key)", len(blocks))
	}
	emails := map[string]bool{}
	for i, block := range blocks {
		el, err := openpgp.ReadKeyRing(bytes.NewReader(block))
		if err != nil {
			t.Fatalf("key block %d: openpgp.ReadKeyRing: %v", i, err)
		}
		for _, ent := range el {
			for _, id := range ent.Identities {
				emails[id.UserId.Email] = true
			}
		}
	}
	for _, want := range []string{"interop-one@example.org", "interop-two@example.org"} {
		if !emails[want] {
			t.Errorf("email %q not found among parsed identities; got %v", want, emails)
		}
	}
}
