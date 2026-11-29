package main

import (
	"context"
	"encoding/hex"
	"os"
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
