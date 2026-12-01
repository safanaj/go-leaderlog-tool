package main

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
)

// mustHex decodes a hex string or fails the test.
func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

// TestRFC3394Vector checks both aesKeyWrap and aesKeyUnwrap against the
// RFC 3394 section 4.1 test vector (128-bit KEK, 128-bit key data).
func TestRFC3394Vector(t *testing.T) {
	kek := mustHex(t, "000102030405060708090A0B0C0D0E0F")
	plaintext := mustHex(t, "00112233445566778899AABBCCDDEEFF")
	wrapped := mustHex(t, "1FA68B0A8112B447AEF34BD8FB5A7B829D3E862371D2CFE5")

	got, err := aesKeyWrap(kek, plaintext)
	if err != nil {
		t.Fatalf("aesKeyWrap: unexpected error: %v", err)
	}
	if !bytes.Equal(got, wrapped) {
		t.Fatalf("aesKeyWrap = %X, want %X", got, wrapped)
	}

	got, err = aesKeyUnwrap(kek, wrapped)
	if err != nil {
		t.Fatalf("aesKeyUnwrap: unexpected error: %v", err)
	}
	if !bytes.Equal(got, plaintext) {
		t.Fatalf("aesKeyUnwrap = %X, want %X", got, plaintext)
	}
}

// TestRFC3394OtherVectors adds the RFC 3394 test vectors with 192- and
// 256-bit KEKs (sections 4.2 and 4.4) for deterministic coverage of the
// other KEK sizes.
func TestRFC3394OtherVectors(t *testing.T) {
	vectors := []struct {
		name      string
		kek       string
		plaintext string
		wrapped   string
	}{
		{
			name:      "192-bit KEK, 128-bit key data",
			kek:       "000102030405060708090A0B0C0D0E0F1011121314151617",
			plaintext: "00112233445566778899AABBCCDDEEFF",
			wrapped:   "96778B25AE6CA435F92B5B97C050AED2468AB8A17AD84E5D",
		},
		{
			name:      "256-bit KEK, 128-bit key data",
			kek:       "000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F",
			plaintext: "00112233445566778899AABBCCDDEEFF",
			wrapped:   "64E8C3F9CE0F5BA263E9777905818A2A93C8191E7D6E8AE7",
		},
	}

	for _, v := range vectors {
		t.Run(v.name, func(t *testing.T) {
			kek := mustHex(t, v.kek)
			plaintext := mustHex(t, v.plaintext)
			wrapped := mustHex(t, v.wrapped)

			got, err := aesKeyWrap(kek, plaintext)
			if err != nil {
				t.Fatalf("aesKeyWrap: unexpected error: %v", err)
			}
			if !bytes.Equal(got, wrapped) {
				t.Fatalf("aesKeyWrap = %X, want %X", got, wrapped)
			}

			got, err = aesKeyUnwrap(kek, wrapped)
			if err != nil {
				t.Fatalf("aesKeyUnwrap: unexpected error: %v", err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("aesKeyUnwrap = %X, want %X", got, plaintext)
			}
		})
	}
}

// TestRoundtrip wraps and unwraps random data with random KEKs of every
// supported AES key size over a range of plaintext sizes.
func TestRoundtrip(t *testing.T) {
	for _, kekLen := range []int{16, 24, 32} {
		for _, ptLen := range []int{16, 24, 32, 40, 56, 64, 120} {
			kek := make([]byte, kekLen)
			plaintext := make([]byte, ptLen)
			if _, err := rand.Read(kek); err != nil {
				t.Fatalf("reading random KEK: %v", err)
			}
			if _, err := rand.Read(plaintext); err != nil {
				t.Fatalf("reading random plaintext: %v", err)
			}

			wrapped, err := aesKeyWrap(kek, plaintext)
			if err != nil {
				t.Fatalf("KEK %d bytes, plaintext %d bytes: aesKeyWrap: %v", kekLen, ptLen, err)
			}
			if len(wrapped) != ptLen+8 {
				t.Fatalf("KEK %d bytes, plaintext %d bytes: wrapped length = %d, want %d", kekLen, ptLen, len(wrapped), ptLen+8)
			}

			got, err := aesKeyUnwrap(kek, wrapped)
			if err != nil {
				t.Fatalf("KEK %d bytes, plaintext %d bytes: aesKeyUnwrap: %v", kekLen, ptLen, err)
			}
			if !bytes.Equal(got, plaintext) {
				t.Fatalf("KEK %d bytes, plaintext %d bytes: roundtrip mismatch", kekLen, ptLen)
			}
		}
	}
}

// TestUnwrapTampering flips single bits in the wrapped data and tries a
// wrong KEK; every such unwrap must fail the integrity check.
func TestUnwrapTampering(t *testing.T) {
	kek := mustHex(t, "000102030405060708090A0B0C0D0E0F")
	plaintext := make([]byte, 64)
	for i := range plaintext {
		plaintext[i] = byte(3 * i)
	}
	wrapped, err := aesKeyWrap(kek, plaintext)
	if err != nil {
		t.Fatalf("aesKeyWrap: unexpected error: %v", err)
	}

	// Flip single bits in the integrity block, in data blocks and at the end.
	for _, pos := range []int{0, 7, 8, 40, len(wrapped) / 2, len(wrapped) - 1} {
		for _, bit := range []byte{0x01, 0x02, 0x80} {
			tampered := append([]byte(nil), wrapped...)
			tampered[pos] ^= bit
			if _, err := aesKeyUnwrap(kek, tampered); !errors.Is(err, errIntegrity) {
				t.Fatalf("byte %d flipped with %#x: got error %v, want an integrity error", pos, bit, err)
			}
		}
	}

	// A valid-length but wrong KEK must also fail the integrity check.
	wrongKek := mustHex(t, "0123456789ABCDEF0123456789ABCDEF")
	if _, err := aesKeyUnwrap(wrongKek, wrapped); !errors.Is(err, errIntegrity) {
		t.Fatalf("wrong KEK: got error %v, want an integrity error", err)
	}
}

// TestUnwrapBadCiphertextLength feeds ciphertexts that are too short or not
// a multiple of 8 bytes.
func TestUnwrapBadCiphertextLength(t *testing.T) {
	kek := mustHex(t, "000102030405060708090A0B0C0D0E0F")
	wrapped, err := aesKeyWrap(kek, make([]byte, 64)) // 72 bytes
	if err != nil {
		t.Fatalf("aesKeyWrap: unexpected error: %v", err)
	}

	for _, n := range []int{0, 8, 16, 20, 28, 71} {
		var ct []byte
		if n > 0 {
			ct = wrapped[:n]
		}
		if _, err := aesKeyUnwrap(kek, ct); !errors.Is(err, errCiphertextSize) {
			t.Fatalf("ciphertext of %d bytes: got error %v, want a length error", n, err)
		}
	}
}

// TestWrapBadPlaintextLength feeds plaintexts that are too short or not a
// multiple of 8 bytes.
func TestWrapBadPlaintextLength(t *testing.T) {
	kek := mustHex(t, "000102030405060708090A0B0C0D0E0F")
	for _, n := range []int{0, 8, 12, 20, 23} {
		if _, err := aesKeyWrap(kek, make([]byte, n)); !errors.Is(err, errPlaintextSize) {
			t.Fatalf("plaintext of %d bytes: got error %v, want a length error", n, err)
		}
	}
}

// TestBadKekLength feeds KEKs of unsupported sizes to both functions.
func TestBadKekLength(t *testing.T) {
	for _, n := range []int{0, 1, 15, 17, 33, 64} {
		kek := make([]byte, n)
		if _, err := aesKeyWrap(kek, make([]byte, 32)); !errors.Is(err, errKekLength) {
			t.Fatalf("aesKeyWrap with %d-byte KEK: got error %v, want a KEK length error", n, err)
		}
		if _, err := aesKeyUnwrap(kek, make([]byte, 32)); !errors.Is(err, errKekLength) {
			t.Fatalf("aesKeyUnwrap with %d-byte KEK: got error %v, want a KEK length error", n, err)
		}
	}
}
