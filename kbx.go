// kbx.go — pure parsing of GnuPG keybox (pubring.kbx) files.
//
// This file contains no code execution: it only decodes bytes (stdlib only).
//
// FORMAT NOTES — pinned from the GnuPG 2.4.7 sources (gnupg-2.4.7.tar.bz2,
// kbx/ directory; all citations below are file:line within that tree).
//
// A keybox file is a back-to-back sequence of blobs; every blob begins with
// a 4-byte big-endian u32 total length (counting those 4 bytes) followed by
// a 1-byte blob type.  Blob types (kbx/keybox.h:57-63):
//
//	0 = empty   1 = header (first blob)   2 = OpenPGP   3 = X.509
//
// Walking rules (_keybox_read_blob, kbx/keybox-file.c:51-128):
//   - a declared blob length < 5 is an error; blobs are consumed exactly
//     (the next blob starts at current offset + declared length);
//   - type 0 (empty) blobs are skipped by length: they are deleted records,
//     produced by keybox_delete (kbx/keybox-update.c:582-624) which zeroes
//     the type byte in place, leaving length and payload stale;
//   - clean EOF between blobs ends the file; a partial trailing blob header
//     is an error (kbx/keybox-file.c:56-69).  The format defines NO zero
//     padding at EOF; this parser additionally tolerates an all-zero tail
//     shorter than a blob header (5 bytes) as defensive padding;
//   - blobs larger than IMAGELEN_LIMIT = 5 MiB are rejected (kbx/keybox-file.c:30,95);
//   - the GnuPG search loop skips header blobs wherever they appear and
//     ignores blobs of unwanted types (kbx/keybox-search.c:1085-1101); this
//     parser likewise extracts only type-2 blobs and skips everything else.
//
// First blob — the header blob (written by _keybox_write_header_blob,
// kbx/keybox-file.c:160-190; format comment kbx/keybox-blob.c:40-53):
//
//	off  size  field
//	 0    4    u32 blob length (= 32)
//	 4    1    blob type = 1
//	 5    1    version = 1
//	 6    1    RFU
//	 7    1    header flags: bit 0 RFU; bit 1 = OpenPGP data may be available
//	 8    4    magic "KBXf"
//	12    4    u32 RFU
//	16    4    u32 file_created_at
//	20    4    u32 last_maintenance_run
//	24    4    u32 RFU
//	28    4    u32 RFU
//
// It carries no checksum trailer.
//
// OpenPGP blob, type 2 (writer: create_blob_header kbx/keybox-blob.c:557-674
// plus pgp_create_blob_keyblock kbx/keybox-blob.c:475-491 and
// create_blob_finish kbx/keybox-blob.c:688-745; format comment
// kbx/keybox-blob.c:55-139; reader: keybox_get_keyblock
// kbx/keybox-search.c:1318-1354 and _keybox_get_flag_location
// kbx/keybox-search.c:103-181).  All integers big-endian, all offsets from
// the start of the blob:
//
//	off   size  field
//	 0     4    u32 total blob length (incl. these 4 bytes)      [fixup]
//	 4     1    blob type = 2
//	 5     1    blob version: 1 = 20-byte fingerprints + keyid offsets;
//	                2 = 32-byte fingerprints, no keyid offsets
//	 6     2    u16 blob flags (bit 0 secret, bit 1 ephemeral)
//	 8     4    u32 offset of the key block                      [fixup:
//	                add_fixup(blob, 8, kbstart), kbx/keybox-blob.c:478]
//	12     4    u32 length of the key block                      [fixup:
//	                add_fixup(blob, 12, ...), kbx/keybox-blob.c:488]
//	16     2    u16 nkeys (at least 1!)
//	18     2    u16 key-info entry size (v1: 28 = 20+4+2+2, v2: 56 = 32+2+2+20);
//	                reader requires >= 28 (kbx/keybox-search.c:115)
//	20   N*S    nkeys key-info entries:
//	              v1: b20 fingerprint; u32 offset to the 8-byte keyid within
//	                  the blob (0 = unknown; for v4 keys GnuPG stores the
//	                  offset of the last 8 bytes of the fingerprint,
//	                  kbx/keybox-blob.c:640-649); u16 flags; u16 RFU
//	              v2: b32 fingerprint (20-byte v4 fpr right-padded with
//	                  zeroes); u16 flags (bit 7 = 32-byte fpr in use);
//	                  u16 RFU; b20 keygrip
//	 p     2    u16 serial-number length N, then N serial bytes
//	 q     2    u16 nuids
//	q+2    2    u16 uid-info entry size (12 = 4+4+2+1+1); reader requires >= 12
//	     N*12   per user ID: u32 offset of the user-id packet (points into
//	                the key block, kbx/keybox-blob.c:481); u32 length;
//	                u16 flags; u8 validity; u8 RFU
//	 r     2    u16 nsigs
//	r+2    2    u16 sig-info entry size (4); reader requires >= 4
//	     N*4    per signature: u32 signature status/expiry
//	 s     1    u8 assigned ownertrust
//	s+1    1    u8 all_validity
//	s+2    2    u16 RFU
//	s+4    4    u32 recheck_after
//	s+8    4    u32 newest timestamp
//	s+12   4    u32 blob created at
//	s+16   4    u32 size of reserved space
//	s+20   N    reserved space
//	kbOff  kbLen the raw OpenPGP key block: a transferable public-key
//	                packet sequence (public-key packet, user-id packet +
//	                self-signature, per subkey the public-subkey packet +
//	                binding signature)
//	len-20 20   b20 SHA-1 checksum over blob[0:len-20] (create_blob_finish,
//	                kbx/keybox-blob.c:688-745)
//
// Extraction semantics, mirroring keybox_get_keyblock (kbx/keybox-search.c:1318-1354):
// blob length >= 40; keyOff = u32@8 and keyLen = u32@12 checked with 64-bit
// arithmetic against the blob length; the key block is blob[keyOff:keyOff+keyLen].
// This parser additionally requires the key block to end before the 20-byte
// checksum trailer, which always follows it in blobs emitted by GnuPG.
//
// The trailing SHA-1 is pinned but deliberately NOT verified: GnuPG's own
// read path never checks it, and it is routinely stale in real files because
// keybox_set_flags (kbx/keybox-update.c:501-577) and keybox_delete
// (kbx/keybox-update.c:582-624) patch blob bytes in place without
// recomputing the checksum.
package main

import (
	"encoding/binary"
	"fmt"
	"os"
)

// Blob types, from the keybox_blobtype_t enum (kbx/keybox.h:57-63).
const (
	blobTypeEmpty  byte = 0
	blobTypeHeader byte = 1
	blobTypePGP    byte = 2
	blobTypeX509   byte = 3
)

const (
	// kbxImageLenLimit mirrors IMAGELEN_LIMIT (kbx/keybox-file.c:30), the
	// sanity cap _keybox_read_blob applies to every blob (kbx/keybox-file.c:95).
	kbxImageLenLimit = 5 << 20

	// blobHeaderSize is the fixed size of the header blob written by
	// _keybox_write_header_blob (kbx/keybox-file.c:160-190).
	blobHeaderSize = 32

	// pgpBlobMinLen mirrors the "length < 40" check of keybox_get_keyblock
	// (kbx/keybox-search.c:1331-1333).
	pgpBlobMinLen = 40

	// sha1Size is the size of the checksum trailer that create_blob_finish
	// appends to every OpenPGP/X.509 blob (kbx/keybox-blob.c:688-745).
	sha1Size = 20
)

// kbxKeyBlocks returns the raw OpenPGP key block of every OpenPGP blob in
// a GnuPG keybox (pubring.kbx) file image: each element is a complete
// transferable public key packet sequence.  The returned slices alias data.
// Non-OpenPGP blobs (header, empty/deleted, X.509, unknown types) are
// skipped; a file that is not a well-formed sequence of keybox blobs yields
// a descriptive error, never a panic.
func kbxKeyBlocks(data []byte) ([][]byte, error) {
	var blocks [][]byte
	off := 0
	sawHeader := false
	for off < len(data) {
		remaining := len(data) - off
		if remaining < 5 {
			// The format has no EOF padding (kbx/keybox-file.c:56-69), but
			// tolerate a tail of fewer than 5 zero bytes defensively.
			if allZero(data[off:]) {
				break
			}
			return nil, fmt.Errorf("kbx: blob at offset %d: truncated blob header (%d trailing byte(s))", off, remaining)
		}
		blobLen := int(be32(data[off:]))
		if blobLen < 5 {
			return nil, fmt.Errorf("kbx: blob at offset %d: impossible declared length %d (< 5)", off, blobLen)
		}
		if blobLen > kbxImageLenLimit {
			return nil, fmt.Errorf("kbx: blob at offset %d: declared length %d exceeds the %d-byte blob limit", off, blobLen, kbxImageLenLimit)
		}
		if blobLen > remaining {
			return nil, fmt.Errorf("kbx: blob at offset %d: declared length %d but only %d byte(s) remain (truncated blob)", off, blobLen, remaining)
		}
		blob := data[off : off+blobLen]
		if !sawHeader {
			// The first blob of the file must be the header blob.
			if err := validateHeaderBlob(blob, off); err != nil {
				return nil, err
			}
			sawHeader = true
		} else if blob[4] == blobTypePGP {
			block, err := pgpKeyBlock(blob, off)
			if err != nil {
				return nil, err
			}
			blocks = append(blocks, block)
		}
		// Empty (deleted), header, X.509 and unknown blob types are skipped
		// by their declared length, as the GnuPG search loop does.
		off += blobLen
	}
	if !sawHeader {
		return nil, fmt.Errorf("kbx: no header blob: not a keybox file (or empty)")
	}
	return blocks, nil
}

// kbxKeyBlocksFile is kbxKeyBlocks over a file.
func kbxKeyBlocksFile(path string) ([][]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("kbx: reading %s: %w", path, err)
	}
	return kbxKeyBlocks(data)
}

// validateHeaderBlob checks the first blob of the file against the layout
// written by _keybox_write_header_blob (kbx/keybox-file.c:160-190).
func validateHeaderBlob(blob []byte, off int) error {
	if len(blob) < blobHeaderSize {
		return fmt.Errorf("kbx: blob at offset %d: header blob length %d is shorter than %d", off, len(blob), blobHeaderSize)
	}
	if blob[4] != blobTypeHeader {
		return fmt.Errorf("kbx: first blob at offset %d has type %d; want header blob (type 1)", off, blob[4])
	}
	if blob[5] != 1 {
		return fmt.Errorf("kbx: blob at offset %d: unsupported header blob version %d", off, blob[5])
	}
	if string(blob[8:12]) != "KBXf" {
		return fmt.Errorf("kbx: blob at offset %d: bad magic %q; want \"KBXf\"", off, blob[8:12])
	}
	// Header flag bit 1 ("OpenPGP data may be available") is informational
	// and not required here.
	return nil
}

// pgpKeyBlock extracts the raw key block of one OpenPGP blob, validating
// the full framing walk of _keybox_get_flag_location (kbx/keybox-search.c:103-181)
// and the key-block bounds of keybox_get_keyblock (kbx/keybox-search.c:1318-1354).
func pgpKeyBlock(blob []byte, off int) ([]byte, error) {
	if len(blob) < pgpBlobMinLen {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: length %d is below the minimum %d", off, len(blob), pgpBlobMinLen)
	}
	version := blob[5]
	if version != 1 && version != 2 {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: unsupported blob version %d", off, version)
	}

	keyOff := int64(be32(blob[8:]))
	keyLen := int64(be32(blob[12:]))
	if keyLen == 0 {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: zero-length key block", off)
	}
	if keyOff+keyLen > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: key block offset %d + length %d exceeds blob length %d", off, keyOff, keyLen, len(blob))
	}
	// The 20-byte SHA-1 trailer (kbx/keybox-blob.c:688-745) always follows
	// the key block in blobs emitted by GnuPG; a key block reaching into it
	// indicates a corrupt length field.
	if keyOff+keyLen+sha1Size > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: key block (offset %d + length %d) overlaps the trailing %d-byte checksum", off, keyOff, keyLen, sha1Size)
	}

	// --- framing walk (mirrors _keybox_get_flag_location, kbx/keybox-search.c:103-181) ---
	nkeys := int64(be16(blob[16:]))
	keyInfoLen := int64(be16(blob[18:]))
	if nkeys < 1 {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: nkeys = 0, but at least 1 key is required", off)
	}
	minKeyInfoLen := int64(28) // v1 entry size: 20 fingerprint + 4 keyid offset + 2 flags + 2 RFU
	if version == 2 {
		minKeyInfoLen = 56 // v2 entry size: 32 fingerprint + 2 flags + 2 RFU + 20 keygrip
	}
	if keyInfoLen < minKeyInfoLen {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: key-info size %d is below the minimum %d for a version-%d blob", off, keyInfoLen, minKeyInfoLen, version)
	}
	if 20+nkeys*keyInfoLen > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: key-info table (%d keys x %d bytes) overruns the blob", off, nkeys, keyInfoLen)
	}
	if version == 1 {
		for i := int64(0); i < nkeys; i++ {
			kidOff := int64(be32(blob[20+i*keyInfoLen+20:]))
			if kidOff != 0 && kidOff+8 > int64(len(blob)) {
				return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: key %d keyid offset %d is out of bounds", off, i, kidOff)
			}
		}
	}
	pos := 20 + nkeys*keyInfoLen

	// Serial number.
	if pos+2 > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: serial-number field overruns the blob", off)
	}
	pos += 2 + int64(be16(blob[pos:]))

	// User IDs.
	if pos+4 > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: user-ID table overruns the blob", off)
	}
	nuids := int64(be16(blob[pos:]))
	uidInfoLen := int64(be16(blob[pos+2:]))
	if uidInfoLen < 12 {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: user-ID info size %d is below the minimum 12", off, uidInfoLen)
	}
	pos += 4
	if pos+nuids*uidInfoLen > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: user-ID table (%d entries x %d bytes) overruns the blob", off, nuids, uidInfoLen)
	}
	for i := int64(0); i < nuids; i++ {
		uidOff := int64(be32(blob[pos+i*uidInfoLen:]))
		uidLen := int64(be32(blob[pos+i*uidInfoLen+4:]))
		if uidOff+uidLen > int64(len(blob)) {
			return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: user ID %d (offset %d + length %d) is out of bounds", off, i, uidOff, uidLen)
		}
	}
	pos += nuids * uidInfoLen

	// Signatures.
	if pos+4 > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: signature table overruns the blob", off)
	}
	nsigs := int64(be16(blob[pos:]))
	sigInfoLen := int64(be16(blob[pos+2:]))
	if sigInfoLen < 4 {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: signature info size %d is below the minimum 4", off, sigInfoLen)
	}
	pos += 4
	// Fixed tail: ownertrust(1) + all_validity(1) + RFU(2) + recheck_after(4)
	// + newest timestamp(4) + created at(4) + reserved size(4) = 16 bytes
	// (create_blob_header, kbx/keybox-blob.c:631-643).
	if pos+nsigs*sigInfoLen+16 > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: signature table (%d entries x %d bytes) or fixed tail overruns the blob", off, nsigs, sigInfoLen)
	}
	pos += nsigs * sigInfoLen

	// Reserved space size sits at the very end of the fixed tail.
	reserved := int64(be32(blob[pos+16:]))
	if pos+16+reserved > int64(len(blob)) {
		return nil, fmt.Errorf("kbx: OpenPGP blob at offset %d: reserved space (%d bytes) overruns the blob", off, reserved)
	}

	// The trailing SHA-1 checksum is pinned in the layout above but not
	// verified: GnuPG's read path never checks it (kbx/keybox-search.c:1318-1354)
	// and it is routinely stale after in-place flag updates
	// (kbx/keybox-update.c:501-577, kbx/keybox-update.c:582-624).
	return blob[keyOff : keyOff+keyLen], nil
}

func be16(b []byte) uint16 { return binary.BigEndian.Uint16(b) }
func be32(b []byte) uint32 { return binary.BigEndian.Uint32(b) }

func allZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
