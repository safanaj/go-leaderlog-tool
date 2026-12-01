package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

// vrfSeedFromCborHex extracts the 32-byte VRF secret seed from the CBOR
// hex-encoded VRF signing key that the CLI accepts via -vrf-skey-cborhex.
//
// Cardano VRF skeys are represented in a few CBOR shapes:
//
//   - a bare 32-byte seed (64 hex chars), or
//   - a CBOR byte string "0x5820 <32 bytes>", or
//   - a CBOR 3-tuple "0x83 0x98 0x20 <32-byte seed> ..." (type, seed, public key), or
//   - a CBOR 64-byte byte string "0x5840 <32-byte seed> <32-byte public key>"
//     (the modern cardano-cli "VrfSigningKey_PraosVRF" shape; cncli takes the
//     first 32 bytes of the same payload).
//
// In every case the VRF signing key is the 32-byte seed, which is exactly what
// gouroboros' consensus.NewSimpleVRFSigner consumes.
func vrfSeedFromCborHex(cborHex string) ([]byte, error) {
	raw, err := hex.DecodeString(cborHex)
	if err != nil {
		return nil, fmt.Errorf("invalid vrf skey cbor hex: %w", err)
	}

	switch {
	// Bare 32-byte seed.
	case len(raw) == 32:
		return raw, nil

	// CBOR byte string: 0x58 0x20 = "32-byte bytestring".
	case len(raw) >= 34 && raw[0] == 0x58 && raw[1] == 0x20:
		return raw[2:34], nil

	// CBOR byte string: 0x58 0x40 = "64-byte bytestring" (seed || public key).
	// The extended-key form written by modern cardano-cli as
	// VrfSigningKey_PraosVRF; the VRF secret is the leading 32-byte seed.
	case len(raw) >= 66 && raw[0] == 0x58 && raw[1] == 0x40:
		return raw[2:34], nil

	// CBOR 3-element array: 0x83 0x98 0x20 = array [uint 0, <32-byte seed>, ...].
	case len(raw) >= 35 && raw[0] == 0x83 && raw[1] == 0x98 && raw[2] == 0x20:
		return raw[3:35], nil
	}

	return nil, fmt.Errorf(
		"unrecognized vrf skey cbor shape (len %d, want bare 32-byte seed, 0x5820 bytestring, 0x5840 extended-key bytestring, or 0x839820 tuple)",
		len(raw))
}

// cborHexFromSkeyBytes extracts the VRF skey CBOR hex from the contents of
// an skey file: the standard cardano-cli JSON ("{"type":...,\"cborHex\":\"…\"}"),
// or — as a convenience — the raw CBOR hex itself. Downstream
// vrfSeedFromCborHex validates the shape.
func cborHexFromSkeyBytes(data []byte) (string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return "", fmt.Errorf("the skey file is empty")
	}
	var skey struct {
		CborHex string `json:"cborHex"`
	}
	if err := json.Unmarshal(trimmed, &skey); err == nil {
		if skey.CborHex == "" {
			return "", fmt.Errorf("the skey JSON has no cborHex field")
		}
		return skey.CborHex, nil
	}
	// Not JSON: accept a raw hex payload.
	return strings.TrimSpace(string(trimmed)), nil
}

// vrfSkeyFromFile reads a VRF signing key from a plaintext file on disk
// (--vrf-skey-file / config vrf-skey.file): a cardano-cli skey JSON (its
// cborHex field) or a raw CBOR-hex file — the same shapes the GPG path
// accepts once decrypted. The secret itself is a file-permissions matter
// (keep it 0600, like GnuPG does for secring material).
func vrfSkeyFromFile(path string) (string, error) {
	data, err := os.ReadFile(expandHomePath(path))
	if err != nil {
		return "", fmt.Errorf("reading the VRF skey file %s: %w", path, err)
	}
	cborHex, err := cborHexFromSkeyBytes(data)
	if err != nil {
		return "", fmt.Errorf("%s: %w", path, err)
	}
	return cborHex, nil
}
