// RFC 3394 AES Key Wrap ("AESKW") with the default initial value
// 0xA6A6A6A6A6A6A6A6 — the scheme gpg-agent uses to wrap the session key of
// its EXPORT_KEY output. Standard library only.

package main

import (
	"crypto/aes"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	// keyWrapIV is the RFC 3394 default initial value of the integrity
	// register A (RFC 3394, section 2.2.1).
	keyWrapIV uint64 = 0xA6A6A6A6A6A6A6A6

	// keyWrapBlock is the 64-bit block size RFC 3394 operates on.
	keyWrapBlock = 8
)

// Errors reported by aesKeyWrap/aesKeyUnwrap. The functions wrap them with
// added context, so callers can match on these with errors.Is.
var (
	errKekLength      = errors.New("KEK must be 16, 24 or 32 bytes")
	errCiphertextSize = errors.New("ciphertext must be a multiple of 8 bytes and at least 24 bytes")
	errPlaintextSize  = errors.New("plaintext must be a multiple of 8 bytes and at least 16 bytes")
	errIntegrity      = errors.New("integrity check failed (wrong KEK or corrupted ciphertext)")
)

// aesKeyUnwrap recovers the plaintext from an RFC 3394 AES Key Wrap
// ciphertext (gpg-agent wraps its EXPORT_KEY results this way; kek must be
// 16, 24 or 32 bytes, the ciphertext a multiple of 8 and at least 24 bytes).
func aesKeyUnwrap(kek, ciphertext []byte) ([]byte, error) {
	if len(kek) != 16 && len(kek) != 24 && len(kek) != 32 {
		return nil, fmt.Errorf("aesKeyUnwrap: %w: got %d bytes", errKekLength, len(kek))
	}
	if len(ciphertext) < 3*keyWrapBlock || len(ciphertext)%keyWrapBlock != 0 {
		return nil, fmt.Errorf("aesKeyUnwrap: %w: got %d bytes", errCiphertextSize, len(ciphertext))
	}

	block, err := aes.NewCipher(kek) // cannot fail: key size checked above
	if err != nil {
		return nil, fmt.Errorf("aesKeyUnwrap: %w", err)
	}

	n := len(ciphertext)/keyWrapBlock - 1 // number of key-data blocks

	// A is the running integrity value, starting as C[0]; r holds the
	// (still wrapped) key-data blocks C[1..n].
	a := binary.BigEndian.Uint64(ciphertext[:keyWrapBlock])
	r := make([]byte, n*keyWrapBlock)
	copy(r, ciphertext[keyWrapBlock:])

	// Exact inverse of the wrap loop below: A is XORed with t BEFORE the
	// AES decryption, because the wrap applies the XOR after the encryption.
	var b [aes.BlockSize]byte
	for j := 5; j >= 0; j-- {
		for i := n; i >= 1; i-- {
			t := uint64(n)*uint64(j) + uint64(i)
			binary.BigEndian.PutUint64(b[:keyWrapBlock], a^t)
			copy(b[keyWrapBlock:], r[(i-1)*keyWrapBlock:i*keyWrapBlock])
			block.Decrypt(b[:], b[:])
			a = binary.BigEndian.Uint64(b[:keyWrapBlock])
			copy(r[(i-1)*keyWrapBlock:i*keyWrapBlock], b[keyWrapBlock:])
		}
	}

	if a != keyWrapIV {
		return nil, fmt.Errorf("aesKeyUnwrap: %w", errIntegrity)
	}
	return r, nil
}

// aesKeyWrap wraps plaintext (multiple of 8, at least 16 bytes) per RFC 3394.
func aesKeyWrap(kek, plaintext []byte) ([]byte, error) {
	if len(kek) != 16 && len(kek) != 24 && len(kek) != 32 {
		return nil, fmt.Errorf("aesKeyWrap: %w: got %d bytes", errKekLength, len(kek))
	}
	if len(plaintext) < 2*keyWrapBlock || len(plaintext)%keyWrapBlock != 0 {
		return nil, fmt.Errorf("aesKeyWrap: %w: got %d bytes", errPlaintextSize, len(plaintext))
	}

	block, err := aes.NewCipher(kek) // cannot fail: key size checked above
	if err != nil {
		return nil, fmt.Errorf("aesKeyWrap: %w", err)
	}

	n := len(plaintext) / keyWrapBlock // number of key-data blocks

	// A is the running integrity value; r holds the key-data blocks.
	a := keyWrapIV
	r := make([]byte, n*keyWrapBlock)
	copy(r, plaintext)

	var b [aes.BlockSize]byte
	for j := 0; j < 6; j++ {
		for i := 1; i <= n; i++ {
			t := uint64(n)*uint64(j) + uint64(i)
			binary.BigEndian.PutUint64(b[:keyWrapBlock], a)
			copy(b[keyWrapBlock:], r[(i-1)*keyWrapBlock:i*keyWrapBlock])
			block.Encrypt(b[:], b[:])
			a = binary.BigEndian.Uint64(b[:keyWrapBlock]) ^ t
			copy(r[(i-1)*keyWrapBlock:i*keyWrapBlock], b[keyWrapBlock:])
		}
	}

	out := make([]byte, (n+1)*keyWrapBlock)
	binary.BigEndian.PutUint64(out[:keyWrapBlock], a)
	copy(out[keyWrapBlock:], r)
	return out, nil
}
