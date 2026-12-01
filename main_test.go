package main

import (
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	consensus "github.com/blinklabs-io/gouroboros/consensus"
	"github.com/blinklabs-io/gouroboros/vrf"
)

func TestParseRat(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
	}{
		{"1/20", "1/20"},
		{"1/4", "1/4"},
		{"0.05", "1/20"}, // 0.05 == 1/20
		{"1/10000000000000000000", "1/10000000000000000000"},
	} {
		r, err := parseRat(tc.in)
		if err != nil {
			t.Fatalf("parseRat(%q): %v", tc.in, err)
		}
		if r.RatString() != tc.want {
			t.Errorf("parseRat(%q) = %s, want %s", tc.in, r.RatString(), tc.want)
		}
	}
	if _, err := parseRat("abc"); err == nil {
		t.Error("parseRat(abc) should fail")
	}
	if _, err := parseRat("1/0"); err == nil {
		t.Error("parseRat(1/0) should fail")
	}
}

func TestParseMode(t *testing.T) {
	for _, m := range []string{"cpraos", "praos", "cpbraos", ""} {
		if mode, err := parseMode(m); err != nil || mode != consensus.ConsensusModeCPraos {
			t.Errorf("parseMode(%q) = %v, %v; want CPraos", m, mode, err)
		}
	}
	if mode, err := parseMode("tpraos"); err != nil || mode != consensus.ConsensusModeTPraos {
		t.Errorf("parseMode(tpraos) = %v, %v; want TPraos", mode, err)
	}
	if _, err := parseMode("bogus"); err == nil {
		t.Error("parseMode(bogus) should fail")
	}
}

// TestResolveVersion pins the version resolution chain: the ldflags value
// (make build) wins, then the module version of a `go install mod@vX.Y.Z`
// build, then the vcs stamp (short hash, -dirty), else "unknown".
func TestResolveVersion(t *testing.T) {
	for _, tc := range []struct {
		name, injected, mainVersion, rev, modified, want string
	}{
		{"ldflags wins", "v0.1.0", "v0.0.0-x", "deadbeef", "false", "v0.1.0"},
		{"go install version", "", "v0.1.0", "", "false", "v0.1.0"},
		{"devel is not a version", "", "(devel)", "", "false", "unknown"},
		{"vcs hash, short already", "", "(devel)", "c27a1d7", "false", "c27a1d7"},
		{"vcs hash, long is truncated", "", "(devel)", "c27a1d77a8b01234", "false", "c27a1d77"},
		{"vcs hash, dirty", "", "(devel)", "c27a1d77a8b0", "true", "c27a1d77-dirty"},
		{"vcs hash, no modified info", "", "(devel)", "c27a1d77a8b0", "", "c27a1d77"},
		{"nothing", "", "", "", "", "unknown"},
	} {
		if got := resolveVersion(tc.injected, tc.mainVersion, tc.rev, tc.modified); got != tc.want {
			t.Errorf("%s: resolveVersion(%q, %q, %q, %q) = %q, want %q",
				tc.name, tc.injected, tc.mainVersion, tc.rev, tc.modified, got, tc.want)
		}
	}
	// versionString in a test binary: no ldflags, so it falls back to the
	// embedded build info - it must still resolve to something non-empty.
	if v := versionString(); v == "" {
		t.Error("versionString() is empty")
	}
}

// TestVrfSkeyFromFile pins the plaintext skey-file source: cardano-cli JSON
// and raw CBOR hex, plus the failure modes.
func TestVrfSkeyFromFile(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	want := wantCborHexFor(seed)

	jsonPath := filepath.Join(t.TempDir(), "vrf.skey")
	if err := os.WriteFile(jsonPath, []byte(skeyJSON(seed)), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := vrfSkeyFromFile(jsonPath)
	if err != nil {
		t.Fatalf("JSON skey file: %v", err)
	}
	if got != want {
		t.Errorf("JSON skey file = %q, want %q", got, want)
	}

	hexPath := filepath.Join(t.TempDir(), "vrf.hex")
	if err := os.WriteFile(hexPath, []byte("  "+want+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got, err := vrfSkeyFromFile(hexPath); err != nil || got != want {
		t.Errorf("raw hex file = (%q, %v), want (%q, nil)", got, err, want)
	}

	// "~" paths resolve like a shell would (config files cannot rely on one).
	t.Setenv("HOME", filepath.Dir(jsonPath))
	if got, err := vrfSkeyFromFile("~/" + filepath.Base(jsonPath)); err != nil || got != want {
		t.Errorf("tilde path = (%q, %v), want (%q, nil)", got, err, want)
	}

	if _, err := vrfSkeyFromFile(filepath.Join(t.TempDir(), "missing.skey")); err == nil {
		t.Error("missing file: want an error")
	}
	emptyPath := filepath.Join(t.TempDir(), "empty.skey")
	if err := os.WriteFile(emptyPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := vrfSkeyFromFile(emptyPath); err == nil {
		t.Error("empty file: want an error")
	}
}

// TestVrfSkeyHexSourceSelection pins the exactly-one-source rule of
// vrfSkeyHex across the three sources.
func TestVrfSkeyHexSourceSelection(t *testing.T) {
	saved := [4]string{vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile, vrfSkeyGpgKeySpec}
	t.Cleanup(func() {
		vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile, vrfSkeyGpgKeySpec = saved[0], saved[1], saved[2], saved[3]
	})

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(2*i + 1)
	}
	hexSeed := "5840" + strings.Repeat("00", 32)
	_ = seed
	vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile, vrfSkeyGpgKeySpec = "", "", "", ""
	_, err := vrfSkeyHex()
	if err == nil || !strings.Contains(err.Error(), "no VRF skey given") {
		t.Errorf("no source: err = %v, want the no-skey error", err)
	}

	vrfSKeyCborHex, vrfSkeyFile = hexSeed, "/some/vrf.skey"
	_, err = vrfSkeyHex()
	if err == nil || !strings.Contains(err.Error(), "conflicting VRF skey sources") {
		t.Errorf("cborhex+file: err = %v, want a conflict error", err)
	}

	vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile = "", "/some/vrf.skey", "/some/vrf.skey.gpg"
	_, err = vrfSkeyHex()
	if err == nil || !strings.Contains(err.Error(), "conflicting VRF skey sources") {
		t.Errorf("file+gpg: err = %v, want a conflict error", err)
	}

	vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile = hexSeed, "/some/vrf.skey", "/some/vrf.skey.gpg"
	_, err = vrfSkeyHex()
	if err == nil || !strings.Contains(err.Error(), "--vrf-skey-cborhex, --vrf-skey-file, --vrf-skey-gpg-file") {
		t.Errorf("all three: err = %v, want a conflict naming all three", err)
	}

	vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile = "", "", "/some/vrf.skey.gpg"
	_, err = vrfSkeyHex()
	if err == nil || !strings.Contains(err.Error(), "reading the encrypted VRF skey") {
		t.Errorf("gpg only: err = %v, want it to reach the GPG path (not a conflict)", err)
	}

	vrfSKeyCborHex, vrfSkeyFile, vrfSkeyGpgFile = "", "", ""
	got, err := vrfSkeyHex()
	_ = got
	if err == nil || !strings.Contains(err.Error(), "no VRF skey given") {
		t.Errorf("reset: err = %v, want the no-skey error again", err)
	}
}

func TestVrfSeedFromCborHex(t *testing.T) {
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	// bare 32-byte seed
	if got, err := vrfSeedFromCborHex(encodeHex(seed)); err != nil {
		t.Fatal(err)
	} else if len(got) != 32 {
		t.Fatalf("bare: got %d bytes", len(got))
	}
	// CBOR byte string: 0x58 0x20 <32 bytes>
	byt := append([]byte{0x58, 0x20}, seed...)
	if got, err := vrfSeedFromCborHex(encodeHex(byt)); err != nil {
		t.Fatal(err)
	} else if string(got) != string(seed) {
		t.Errorf("bytstring seed mismatch")
	}
	// CBOR extended-key byte string: 0x58 0x40 <seed 32> <public key 32>,
	// the modern cardano-cli "VrfSigningKey_PraosVRF" shape.
	pk, _, err := vrf.KeyGen(seed)
	if err != nil {
		t.Fatal(err)
	}
	ext := append(append([]byte{0x58, 0x40}, seed...), pk...)
	if got, err := vrfSeedFromCborHex(encodeHex(ext)); err != nil {
		t.Fatal(err)
	} else if string(got) != string(seed) {
		t.Errorf("extended-key seed mismatch")
	}
	// CBOR 3-tuple: 0x83 0x98 0x20 <32-byte seed> ...
	tuple := append([]byte{0x83, 0x98, 0x20}, seed...)
	if got, err := vrfSeedFromCborHex(encodeHex(tuple)); err != nil {
		t.Fatal(err)
	} else if string(got) != string(seed) {
		t.Errorf("tuple seed mismatch")
	}
}

func TestVrfInputForMode(t *testing.T) {
	nonce := make([]byte, 32)
	slot := int64(12345678)
	if got, err := vrfInputForMode(int(slot), nonce, consensus.ConsensusModeCPraos); err != nil {
		t.Fatal(err)
	} else {
		want, _ := vrf.MkInputVrf(slot, nonce)
		if string(got) != string(want) {
			t.Error("CPraos vrf input mismatch")
		}
	}
	if got, err := vrfInputForMode(int(slot), nonce, consensus.ConsensusModeTPraos); err != nil {
		t.Fatal(err)
	} else {
		want, _ := vrf.MkSeedTPraos(slot, nonce, vrf.SeedL())
		if string(got) != string(want) {
			t.Error("TPraos vrf input mismatch")
		}
	}
}

// TestLeaderEligibilityPipeline exercises the exact path the tool uses
// (signer.Prove + CheckVRFOutput) and asserts it agrees with gouroboros's
// one-shot IsSlotLeaderFromComponentsWithMode, which is the E34 predicate
// cardano-node uses.
func TestLeaderEligibilityPipeline(t *testing.T) {
	const poolStake = 1_000_000_000
	const totalStake = 25_000_000_000_000_000

	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i*7 + 3)
	}
	signer, err := consensus.NewSimpleVRFSigner(seed)
	if err != nil {
		t.Fatal(err)
	}

	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i + 0x11)
	}
	f := big.NewRat(1, 20)

	// Full sweep over a small slot window.
	for slot := int64(1000); slot < 1064; slot++ {
		input, err := vrfInputForMode(int(slot), nonce, consensus.ConsensusModeCPraos)
		if err != nil {
			t.Fatal(err)
		}
		_, output, err := signer.Prove(input)
		if err != nil {
			t.Fatal(err)
		}
		elig, err := consensus.NewLeaderEligibility(poolStake, totalStake, f, consensus.ConsensusModeCPraos)
		if err != nil {
			t.Fatal(err)
		}
		got, err := elig.CheckVRFOutput(output)
		if err != nil {
			t.Fatal(err)
		}
		want, err := consensus.IsSlotLeaderFromComponentsWithMode(
			output, poolStake, totalStake, f, consensus.ConsensusModeCPraos,
		)
		if err != nil {
			t.Fatal(err)
		}
		if got != want {
			t.Errorf("slot %d: pipeline=%v, IsSlotLeader=%v", slot, got, want)
		}
	}
}

// TestFullStakeF1Unconditional: with f=1 and a positive pool stake, every slot
// must be eligible regardless of the VRF output.
func TestFullStakeF1Unconditional(t *testing.T) {
	seed := make([]byte, 32)
	signer, err := consensus.NewSimpleVRFSigner(seed)
	if err != nil {
		t.Fatal(err)
	}
	nonce := make([]byte, 32)
	f := big.NewRat(1, 1)
	elig, err := consensus.NewLeaderEligibility(100, 100, f, consensus.ConsensusModeCPraos)
	if err != nil {
		t.Fatal(err)
	}
	for slot := int64(0); slot < 10; slot++ {
		input, _ := vrf.MkInputVrf(slot, nonce)
		_, output, err := signer.Prove(input)
		if err != nil {
			t.Fatal(err)
		}
		ok, err := elig.CheckVRFOutput(output)
		if err != nil {
			t.Fatal(err)
		}
		if !ok {
			t.Errorf("f=1 full stake: slot %d not eligible, want true", slot)
		}
	}
}

// failingVRFSigner implements consensus.VRFSigner and fails every Prove, to
// exercise the fail-fast path of the slot sweep.
type failingVRFSigner struct{}

func (failingVRFSigner) Prove(input []byte) ([]byte, []byte, error) {
	return nil, nil, errors.New("injected prove failure")
}

func (failingVRFSigner) PublicKey() []byte { return nil }

// TestCheckSlotsInEpochAbortsOnSlotError: a slot evaluation failure must
// surface as an error (identifying the slot and stage), never as a silently
// truncated leader log.
func TestCheckSlotsInEpochAbortsOnSlotError(t *testing.T) {
	origTZ, origPF := tzLoc, parallelFactor
	tzLoc, parallelFactor = time.UTC, 4
	defer func() { tzLoc, parallelFactor = origTZ, origPF }()

	err := checkSlotsInEpoch(
		300, int(GetFirstSlotOfEpoch(Epoch(300))),
		1_000_000, 1_000_000_000,
		strings.Repeat("ab", 32), big.NewRat(1, 20), consensus.ConsensusModeCPraos,
		failingVRFSigner{},
	)
	if err == nil {
		t.Fatal("want error when every slot's VRF prove fails")
	}
	if !strings.Contains(err.Error(), "VRF prove") || !strings.Contains(err.Error(), "slot ") {
		t.Errorf("error should identify the failing slot and stage, got: %v", err)
	}

	// A non-positive parallel-factor must be clamped, not panic.
	parallelFactor = -2
	if err := checkSlotsInEpoch(
		300, int(GetFirstSlotOfEpoch(Epoch(300))),
		1_000_000, 1_000_000_000,
		strings.Repeat("ab", 32), big.NewRat(1, 20), consensus.ConsensusModeCPraos,
		failingVRFSigner{},
	); err == nil {
		t.Error("want error with clamped negative parallel-factor too")
	}
}

// TestCheckSlotsInEpochRejectsPreShelley: pre-Shelley (Byron) epochs have no
// VRF leader log; asking for one must be an error, not wrong output.
func TestCheckSlotsInEpochRejectsPreShelley(t *testing.T) {
	err := checkSlotsInEpoch(
		100, 0, // Byron epoch: first slot would be 0
		1_000_000, 1_000_000_000,
		strings.Repeat("ab", 32), big.NewRat(1, 20), consensus.ConsensusModeCPraos,
		failingVRFSigner{},
	)
	if err == nil || !strings.Contains(err.Error(), "pre-Shelley") {
		t.Fatalf("want pre-Shelley error, got: %v", err)
	}
}

func encodeHex(b []byte) string {
	const hextable = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, v := range b {
		out[i*2] = hextable[v>>4]
		out[i*2+1] = hextable[v&0x0f]
	}
	return string(out)
}
