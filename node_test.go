package main

import (
	"context"
	"encoding/hex"
	"os"
	"strings"
	"testing"
	"time"

	ouroboros "github.com/blinklabs-io/gouroboros"
	"github.com/blinklabs-io/gouroboros/ledger/common"
	"github.com/blinklabs-io/gouroboros/protocol/localstatequery"
)

// Chain-dep-state golden values recorded live at mainnet epoch 670
// (2026-11-30, a local N2C socket) and cross-validated: the
// candidateNonce and lastEpochBlockNonce matched `cardano-cli
// query protocol-state` byte-for-byte, the epochNonce matched the Koios
// epoch 670 nonce, and the blended value below matched the (fixed) f2lb
// nonce.next endpoint and `llt --only-nonce --next` (koios source) on the
// same day.
const (
	goldenCandidateNonce      = "67facbc693b029f8327c6d7fefcd0a3411092a7f77d3b3e6e5638a35f71f8473"
	goldenLastEpochBlockNonce = "a991fb28ca6531109f4d34c9b38c6740fa28c35d3aca67ee301fa425db88ebd3"
	// blake2b_256(candidateNonce || lastEpochBlockNonce), computed
	// independently (python hashlib) before being served by the endpoint.
	goldenNextEpochNonce = "2834cc215744c705202c6cd6626d14f9cdb2c9f2c565c2c1d39b3a4be59f50f0"
)

func mustNonce(t *testing.T, hexValue string) common.Nonce {
	t.Helper()
	b, err := hex.DecodeString(hexValue)
	if err != nil {
		t.Fatalf("bad hex constant %q: %v", hexValue, err)
	}
	if len(b) != len(common.Nonce{}.Value) {
		t.Fatalf("nonce constant %q: got %d bytes, want %d", hexValue, len(b), len(common.Nonce{}.Value))
	}
	n := common.Nonce{Type: common.NonceTypeNonce}
	copy(n.Value[:], b)
	return n
}

func TestNextEpochNonceHex(t *testing.T) {
	cds := &localstatequery.DebugChainDepStateResult{
		CandidateNonce:      mustNonce(t, goldenCandidateNonce),
		LastEpochBlockNonce: new(common.Nonce),
	}
	*cds.LastEpochBlockNonce = mustNonce(t, goldenLastEpochBlockNonce)

	if got := nextEpochNonceHex(cds); got != goldenNextEpochNonce {
		t.Errorf("nextEpochNonceHex = %s, want %s", got, goldenNextEpochNonce)
	}
}

func TestNextEpochNonceHexNoBlend(t *testing.T) {
	// A neutral last-epoch-block nonce is the identity of the Nonce
	// semigroup (Nonce(a) ⭒ NeutralNonce = Nonce(a)), and a TPraos state
	// carries none at all: either way the candidate stands alone.
	neutral := common.Nonce{Type: common.NonceTypeNeutral}
	for name, cds := range map[string]*localstatequery.DebugChainDepStateResult{
		"neutral lastEpochBlockNonce": {
			CandidateNonce:      mustNonce(t, goldenCandidateNonce),
			LastEpochBlockNonce: &neutral,
		},
		"tpraos (nil lastEpochBlockNonce)": {
			CandidateNonce: mustNonce(t, goldenCandidateNonce),
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := nextEpochNonceHex(cds); got != goldenCandidateNonce {
				t.Errorf("nextEpochNonceHex = %s, want the candidate nonce %s", got, goldenCandidateNonce)
			}
		})
	}
}

func TestNextEpochNonceHexNotComputable(t *testing.T) {
	for name, cds := range map[string]*localstatequery.DebugChainDepStateResult{
		"nil result":        nil,
		"neutral candidate": {CandidateNonce: common.Nonce{Type: common.NonceTypeNeutral}},
	} {
		t.Run(name, func(t *testing.T) {
			if got := nextEpochNonceHex(cds); got != "" {
				t.Errorf("nextEpochNonceHex = %s, want the empty not-yet-computable value", got)
			}
		})
	}
}

// --- hermetic DataSource tests over a pre-fired snapshot -------------------
//
// nodeSource resolves its tip snapshot exactly once (sync.Once), so a test
// can pre-fire the once with a fabricated snapshot: every DataSource method
// then answers from it with no socket at all. The N2C protocol itself stays
// pinned by the opt-in live probe below.

// nodeTestPool derives the fixture pool from the golden nonce bytes: any
// 28 bytes are a valid key hash, and bech32-encoding them (the same
// Blake2b224.Bech32 conversion PoolId.String uses) yields a pool id the
// node source's NewPoolIdFromBech32 decodes back to those bytes. It returns
// the bech32 id and the hex key the Pools map is keyed by.
func nodeTestPool(t *testing.T) (bech32ID, keyHash string) {
	t.Helper()
	nonce := mustNonce(t, goldenCandidateNonce)
	var pid common.PoolId
	copy(pid[:], nonce.Value[:28])
	return common.Blake2b224(pid).Bech32("pool"), hex.EncodeToString(pid[:])
}

// nodeTestUnknownPoolID derives a second, equally valid bech32 pool id whose
// key hash is deliberately absent from the fixture distribution.
func nodeTestUnknownPoolID(t *testing.T) string {
	t.Helper()
	nonce := mustNonce(t, goldenLastEpochBlockNonce)
	var pid common.PoolId
	copy(pid[:], nonce.Value[:28])
	return common.Blake2b224(pid).Bech32("pool")
}

// newNodeTestSource returns a nodeSource whose snapshot is already resolved
// (the once pre-fired), so no connection is ever dialed.
func newNodeTestSource(snap *nodeSnapshot) *nodeSource {
	n := &nodeSource{}
	n.once.Do(func() { n.snap = snap })
	return n
}

// nodeTestSnapshot builds a coherent tip snapshot for epoch 670 (the epoch
// the golden nonces were recorded at). Set/Go are opaque fixture strings; the
// Mark nonce reuses the real recorded blend.
func nodeTestSnapshot(t *testing.T) *nodeSnapshot {
	t.Helper()
	_, key := nodeTestPool(t)
	return &nodeSnapshot{
		CurrentEpoch:     670,
		NonceSet:         strings.Repeat("11", 32),
		NonceGo:          strings.Repeat("22", 32),
		NonceMark:        goldenNextEpochNonce,
		TotalActiveStake: 21_000_000_000_000_000,
		Pools: map[string]uint64{
			key: 3_000_000_000_000,
		},
	}
}

func TestNodeSourceGetEpochInfo(t *testing.T) {
	snap := nodeTestSnapshot(t)
	n := newNodeTestSource(snap)
	ctx := context.Background()

	// The tip epoch is served in full: the Set nonce and the tip's total
	// active stake.
	info, err := n.GetEpochInfo(ctx, snap.CurrentEpoch)
	if err != nil {
		t.Fatalf("GetEpochInfo(current): %v", err)
	}
	if info.Nonce != snap.NonceSet || info.ActiveStake != snap.TotalActiveStake {
		t.Errorf("GetEpochInfo(current) = nonce %s active %d, want nonce %s active %d",
			info.Nonce, info.ActiveStake, snap.NonceSet, snap.TotalActiveStake)
	}

	// E-1 serves only the Go nonce: the E-1 stake distribution is not at the
	// tip, so ActiveStake stays zero (and main.go refuses to compute on a
	// zero total stake rather than emit a necessarily-empty log).
	info, err = n.GetEpochInfo(ctx, snap.CurrentEpoch-1)
	if err != nil {
		t.Fatalf("GetEpochInfo(prev): %v", err)
	}
	if info.Nonce != snap.NonceGo || info.ActiveStake != 0 {
		t.Errorf("GetEpochInfo(prev) = nonce %s active %d, want nonce %s and zero active stake",
			info.Nonce, info.ActiveStake, snap.NonceGo)
	}

	// Any other epoch fails loudly as tip-derived.
	for _, epoch := range []int{snap.CurrentEpoch + 1, snap.CurrentEpoch - 2, 1} {
		_, err := n.GetEpochInfo(ctx, epoch)
		if err == nil || !strings.Contains(err.Error(), "tip-derived") {
			t.Errorf("GetEpochInfo(%d): want a tip-derived error, got %v", epoch, err)
		}
	}
}

func TestNodeSourceGetPoolStakeForEpoch(t *testing.T) {
	snap := nodeTestSnapshot(t)
	n := newNodeTestSource(snap)
	ctx := context.Background()
	known, key := nodeTestPool(t)

	stake, err := n.GetPoolStakeForEpoch(ctx, snap.CurrentEpoch, known)
	if err != nil {
		t.Fatalf("GetPoolStakeForEpoch(current, known pool): %v", err)
	}
	if stake != snap.Pools[key] {
		t.Errorf("GetPoolStakeForEpoch = %d, want %d", stake, snap.Pools[key])
	}

	// A valid pool absent from the distribution self-diagnoses (retired, or
	// no active stake) instead of returning a silent zero.
	if _, err := n.GetPoolStakeForEpoch(ctx, snap.CurrentEpoch, nodeTestUnknownPoolID(t)); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Errorf("GetPoolStakeForEpoch(unknown pool): want a not-found error, got %v", err)
	}

	if _, err := n.GetPoolStakeForEpoch(ctx, snap.CurrentEpoch, "definitely-not-bech32"); err == nil ||
		!strings.Contains(err.Error(), "invalid pool id") {
		t.Errorf("GetPoolStakeForEpoch(bad bech32): want an invalid-pool-id error, got %v", err)
	}

	if _, err := n.GetPoolStakeForEpoch(ctx, snap.CurrentEpoch-1, known); err == nil ||
		!strings.Contains(err.Error(), "tip-derived") {
		t.Errorf("GetPoolStakeForEpoch(prev): want a tip-derived error, got %v", err)
	}
}

func TestNodeSourceGetStakeSnapshots(t *testing.T) {
	snap := nodeTestSnapshot(t)
	n := newNodeTestSource(snap)
	ctx := context.Background()
	known, key := nodeTestPool(t)

	snaps, err := n.GetStakeSnapshots(ctx, known)
	if err != nil {
		t.Fatalf("GetStakeSnapshots: %v", err)
	}
	// Only the Set snapshot exists at the tip: Go/Mark are absent (not
	// zero-valued) so main.go's snapFor fails loudly on -prev/-next instead
	// of substituting zeros.
	if len(snaps) != 1 {
		t.Errorf("GetStakeSnapshots returned %d entries, want exactly the Set one", len(snaps))
	}
	for _, absent := range []string{"Go", "Mark"} {
		if _, ok := snaps[absent]; ok {
			t.Errorf("GetStakeSnapshots must not contain a %s snapshot (only the tip's Set snapshot exists)", absent)
		}
	}
	set, ok := snaps["Set"]
	if !ok {
		t.Fatalf("GetStakeSnapshots has no Set entry")
	}
	if set.EpochNo != snap.CurrentEpoch || set.ActiveStake != snap.TotalActiveStake ||
		set.PoolStake != snap.Pools[key] || set.Nonce != snap.NonceSet {
		t.Errorf("Set snapshot = epoch %d active %d pool %d nonce %s, want epoch %d active %d pool %d nonce %s",
			set.EpochNo, set.ActiveStake, set.PoolStake, set.Nonce,
			snap.CurrentEpoch, snap.TotalActiveStake, snap.Pools[key], snap.NonceSet)
	}

	// An unknown pool errors instead of building a zero-valued snapshot.
	if _, err := n.GetStakeSnapshots(ctx, nodeTestUnknownPoolID(t)); err == nil ||
		!strings.Contains(err.Error(), "not found") {
		t.Errorf("GetStakeSnapshots(unknown pool): want a not-found error, got %v", err)
	}
}

func TestNodeSourceGetCandidateNonce(t *testing.T) {
	snap := nodeTestSnapshot(t)
	n := newNodeTestSource(snap)
	got, err := n.GetCandidateNonce(context.Background())
	if err != nil {
		t.Fatalf("GetCandidateNonce: %v", err)
	}
	if got != snap.NonceMark {
		t.Errorf("GetCandidateNonce = %s, want the Mark blend %s", got, snap.NonceMark)
	}
}

func TestNonceHexOrNil(t *testing.T) {
	value := mustNonce(t, goldenCandidateNonce)
	neutral := common.Nonce{Type: common.NonceTypeNeutral}
	for name, tc := range map[string]struct {
		nonce *common.Nonce
		want  string
	}{
		"nil":         {nil, ""},
		"neutral":     {&neutral, ""},
		"nonce value": {&value, goldenCandidateNonce},
	} {
		t.Run(name, func(t *testing.T) {
			if got := nonceHexOrNil(tc.nonce); got != tc.want {
				t.Errorf("nonceHexOrNil = %q, want %q", got, tc.want)
			}
		})
	}
}

// TestNodeProbe is an opt-in live probe of a cardano-node N2C socket via
// gouroboros local-state-query. It is skipped unless NODE_PROBE=1, so the
// default `go test ./...` stays hermetic (no network, no node).
//
// Env:
//
//	NODE_PROBE=1                              enable
//	NODE_SOCKET_PATH=/run/cardano/node.socket   socket (required)
//	NODE_NETWORK=mainnet|preprod|testnet      (default mainnet)
func TestNodeProbe(t *testing.T) {
	if os.Getenv("NODE_PROBE") == "" {
		t.Skip("set NODE_PROBE=1 to run the live node probe")
	}
	socket := os.Getenv("NODE_SOCKET_PATH")
	if socket == "" {
		t.Skip("NODE_SOCKET_PATH not set")
	}
	network := ouroboros.NetworkCardanoMainnet
	switch os.Getenv("NODE_NETWORK") {
	case "preprod", "preproduction", "testnet":
		network = ouroboros.NetworkCardanoPreprod
	}

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	if err := probeNodeSnapshot(ctx, socket, network, 5); err != nil {
		t.Fatalf("node probe: %v", err)
	}
}
