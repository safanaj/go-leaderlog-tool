package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// f2lbTestPool is a well-formed mainnet pool id (f2lb main queue).
const f2lbTestPool = "pool1jv43mcr7lv3eplmuuyyklxxrcj7rt275xkjtdzm70s2s2g6m3vq"

// f2lbFixture is an httptest implementation of the f2lb website's /api/v0
// leaderlog endpoints. The knobs exercise the website's error contract:
// 404 = absent data (unknown pool / no nonce row), 503 = db unavailable or
// behind, and nonce.next is a plain-text endpoint where 404 means "not yet
// computable".
type f2lbFixture struct {
	*httptest.Server

	epochNotFound     int    // epoch_info 404 for this epoch
	unknownPool       string // pool_stake / stake_snapshot 404 for this pool
	snapshotDBBehind  bool   // stake_snapshot 503 (missing Go/Set nonce)
	serverErr         bool   // every endpoint 503
	badJSON           bool   // epoch_info serves a non-JSON body
	badActiveStake    bool   // epoch_info serves a non-numeric active_stake
	nonceNextNotFound bool   // nonce.next 404 (not yet computable)
	nonceNextErr      bool   // nonce.next 503
}

func writeJSON(t *testing.T, w http.ResponseWriter, status int, v any) {
	t.Helper()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(v); err != nil {
		t.Errorf("encoding fixture response: %v", err)
	}
}

// newF2lbFixture starts the fixture server; it is closed on test cleanup.
func newF2lbFixture(t *testing.T) *f2lbFixture {
	t.Helper()
	fx := &f2lbFixture{}
	mux := http.NewServeMux()

	snapshotEntry := func(epoch int, nonce, active, pool string) map[string]any {
		return map[string]any{
			"epoch":        epoch,
			"nonce":        nonce,
			"active_stake": active,
			"pool_stake":   pool,
		}
	}

	mux.HandleFunc("/api/v0/epoch_info", func(w http.ResponseWriter, r *http.Request) {
		if fx.serverErr {
			writeJSON(t, w, http.StatusServiceUnavailable, map[string]string{"error": "db connection not available"})
			return
		}
		if fx.badJSON {
			w.Write([]byte("not-json"))
			return
		}
		epoch, _ := strconv.Atoi(r.URL.Query().Get("epoch"))
		if epoch == fx.epochNotFound {
			writeJSON(t, w, http.StatusNotFound, map[string]string{"error": "no nonce for that epoch"})
			return
		}
		active := strconv.Itoa(20000000000000000 + epoch)
		nonce := fmt.Sprintf("nonce-epoch-%d", epoch)
		if epoch == 670 {
			nonce = "9e4332603ffb241e312cc70cbaaa07a89dc64d1e9a5fe460c86213940338fb2b"
			active = "21521508322956582"
		}
		if fx.badActiveStake {
			active = "not-a-number"
		}
		writeJSON(t, w, http.StatusOK, map[string]any{
			"epoch":        epoch,
			"nonce":        nonce,
			"active_stake": active,
			"block_hash":   fmt.Sprintf("hash-epoch-%d", epoch),
		})
	})

	mux.HandleFunc("/api/v0/pool_stake", func(w http.ResponseWriter, r *http.Request) {
		if fx.serverErr {
			writeJSON(t, w, http.StatusServiceUnavailable, map[string]string{"error": "db connection not available"})
			return
		}
		pool := r.URL.Query().Get("pool")
		epoch, _ := strconv.Atoi(r.URL.Query().Get("epoch"))
		if pool == fx.unknownPool {
			writeJSON(t, w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("unknown pool %s", pool)})
			return
		}
		writeJSON(t, w, http.StatusOK, map[string]any{
			"pool":       pool,
			"epoch":      epoch,
			"pool_stake": "1697400883",
		})
	})

	mux.HandleFunc("/api/v0/stake_snapshot", func(w http.ResponseWriter, r *http.Request) {
		if fx.serverErr {
			writeJSON(t, w, http.StatusServiceUnavailable, map[string]string{"error": "db connection not available"})
			return
		}
		pool := r.URL.Query().Get("pool")
		if pool == fx.unknownPool {
			writeJSON(t, w, http.StatusNotFound, map[string]string{"error": fmt.Sprintf("unknown pool %s", pool)})
			return
		}
		if fx.snapshotDBBehind {
			writeJSON(t, w, http.StatusServiceUnavailable, map[string]string{
				"error": "no nonce for epoch 669 (the go snapshot) in the database — is the db-sync behind?",
			})
			return
		}
		writeJSON(t, w, http.StatusOK, map[string]any{
			"pool": pool,
			"go":   snapshotEntry(669, "431140b8d54886974b4dc74eae783091b2c2a1ce2b10bce36b15b39a0e8d0abf", "21495937909689689", "1697400883"),
			"set":  snapshotEntry(670, "9e4332603ffb241e312cc70cbaaa07a89dc64d1e9a5fe460c86213940338fb2b", "21521508322956582", "1697400883"),
			"mark": snapshotEntry(671, "", "21541719607401033", "1697400883"),
		})
	})

	mux.HandleFunc("/api/v0/nonce.next", func(w http.ResponseWriter, r *http.Request) {
		switch {
		case fx.nonceNextErr:
			http.Error(w, "Error getting info from cardano-node: boom\n", http.StatusServiceUnavailable)
		case fx.nonceNextNotFound:
			http.Error(w, "New epoch nonce not yet computable\n", http.StatusNotFound)
		default:
			fmt.Fprintf(w, "2834cc215744c705202c6cd6626d14f9cdb2c9f2c565c2c1d39b3a4be59f50f0\n")
		}
	})

	fx.Server = httptest.NewServer(mux)
	t.Cleanup(fx.Server.Close)
	return fx
}

// dataSource builds the f2lb data source against the fixture (the
// constructor ping is served by the default epoch_info handler).
func (fx *f2lbFixture) dataSource(t *testing.T) DataSource {
	t.Helper()
	ds, err := NewF2lbDataSource(context.Background(), fx.URL+"/api/v0")
	if err != nil {
		t.Fatalf("NewF2lbDataSource: %v", err)
	}
	t.Cleanup(func() { ds.Close() })
	return ds
}

func TestF2lbEpochInfo(t *testing.T) {
	ds := newF2lbFixture(t).dataSource(t)
	info, err := ds.GetEpochInfo(context.Background(), 670)
	if err != nil {
		t.Fatalf("GetEpochInfo: %v", err)
	}
	if info.Nonce != "9e4332603ffb241e312cc70cbaaa07a89dc64d1e9a5fe460c86213940338fb2b" {
		t.Errorf("nonce = %q", info.Nonce)
	}
	if info.ActiveStake != 21521508322956582 {
		t.Errorf("active stake = %d, want 21521508322956582", info.ActiveStake)
	}
	if info.BlockHash != "hash-epoch-670" {
		t.Errorf("block hash = %q", info.BlockHash)
	}
}

func TestF2lbEpochInfoNotFound(t *testing.T) {
	fx := newF2lbFixture(t)
	fx.epochNotFound = 999
	ds := fx.dataSource(t)
	_, err := ds.GetEpochInfo(context.Background(), 999)
	if err == nil {
		t.Fatal("expected an error")
	}
	assertContains(t, err.Error(), "no nonce for epoch 999")
}

func TestF2lbEpochInfoServerErr(t *testing.T) {
	fx := newF2lbFixture(t)
	ds := fx.dataSource(t)
	fx.serverErr = true
	_, err := ds.GetEpochInfo(context.Background(), 670)
	if err == nil {
		t.Fatal("expected an error")
	}
	assertContains(t, err.Error(), "HTTP 503")
}

func TestF2lbEpochInfoBadResponses(t *testing.T) {
	for name, set := range map[string]func(*f2lbFixture){
		"bad json":         func(fx *f2lbFixture) { fx.badJSON = true },
		"bad active stake": func(fx *f2lbFixture) { fx.badActiveStake = true },
	} {
		t.Run(name, func(t *testing.T) {
			fx := newF2lbFixture(t)
			ds := fx.dataSource(t)
			set(fx)
			_, err := ds.GetEpochInfo(context.Background(), 670)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestF2lbPoolStake(t *testing.T) {
	fx := newF2lbFixture(t)
	fx.unknownPool = f2lbUnknownPool
	ds := fx.dataSource(t)

	stake, err := ds.GetPoolStakeForEpoch(context.Background(), 670, f2lbTestPool)
	if err != nil {
		t.Fatalf("GetPoolStakeForEpoch: %v", err)
	}
	if stake != 1697400883 {
		t.Errorf("pool stake = %d, want 1697400883", stake)
	}

	_, err = ds.GetPoolStakeForEpoch(context.Background(), 670, fx.unknownPool)
	if err == nil {
		t.Fatal("expected an unknown-pool error")
	}
	assertContains(t, err.Error(), "unknown pool")
}

func TestF2lbStakeSnapshots(t *testing.T) {
	ds := newF2lbFixture(t).dataSource(t)
	snaps, err := ds.GetStakeSnapshots(context.Background(), f2lbTestPool)
	if err != nil {
		t.Fatalf("GetStakeSnapshots: %v", err)
	}
	for _, kind := range []string{"Go", "Set", "Mark"} {
		if _, ok := snaps[kind]; !ok {
			t.Errorf("snapshot %q missing", kind)
		}
	}
	set := snaps["Set"]
	if set.EpochNo != 670 || set.PoolStake != 1697400883 || set.ActiveStake != 21521508322956582 {
		t.Errorf("Set snapshot = %+v", set)
	}
	if set.Nonce != "9e4332603ffb241e312cc70cbaaa07a89dc64d1e9a5fe460c86213940338fb2b" {
		t.Errorf("Set nonce = %q", set.Nonce)
	}
	mark := snaps["Mark"]
	if mark.Nonce != "" || mark.EpochNo != 671 || mark.PoolStake != 1697400883 {
		t.Errorf("Mark snapshot = %+v (nonce must be empty before the epoch starts)", mark)
	}
	go_ := snaps["Go"]
	if go_.EpochNo != 669 || go_.ActiveStake != 21495937909689689 {
		t.Errorf("Go snapshot = %+v", go_)
	}
}

func TestF2lbStakeSnapshotsErrors(t *testing.T) {
	for name, set := range map[string]func(*f2lbFixture){
		"unknown pool": func(fx *f2lbFixture) { fx.unknownPool = f2lbUnknownPool },
		"db behind":    func(fx *f2lbFixture) { fx.snapshotDBBehind = true },
		"server error": func(fx *f2lbFixture) { fx.serverErr = true },
	} {
		t.Run(name, func(t *testing.T) {
			fx := newF2lbFixture(t)
			ds := fx.dataSource(t)
			set(fx)
			pool := f2lbTestPool
			if name == "unknown pool" {
				pool = f2lbUnknownPool
			}
			_, err := ds.GetStakeSnapshots(context.Background(), pool)
			if err == nil {
				t.Fatal("expected an error")
			}
		})
	}
}

func TestF2lbCandidateNonce(t *testing.T) {
	fx := newF2lbFixture(t)
	ds := fx.dataSource(t)

	nonce, err := ds.GetCandidateNonce(context.Background())
	if err != nil || nonce != "2834cc215744c705202c6cd6626d14f9cdb2c9f2c565c2c1d39b3a4be59f50f0" {
		t.Errorf("GetCandidateNonce = %q, %v", nonce, err)
	}

	fx.nonceNextNotFound = true
	nonce, err = ds.GetCandidateNonce(context.Background())
	if err != nil || nonce != "" {
		t.Errorf("not-yet: GetCandidateNonce = %q, %v; want \"\", nil", nonce, err)
	}

	fx.nonceNextNotFound = false
	fx.nonceNextErr = true
	if _, err := ds.GetCandidateNonce(context.Background()); err == nil {
		t.Error("expected an error on nonce.next 503")
	}
}

func TestNewF2lbDataSourceURLValidation(t *testing.T) {
	// the fixture's own URL is not running yet: an unreachable host must
	// fail the constructor ping, so only the URL parse is exercised here
	for _, bad := range []string{"", "   ", "f2lb.bardels.me/api/v0", "://nope"} {
		if _, err := NewF2lbDataSource(context.Background(), bad); err == nil {
			t.Errorf("NewF2lbDataSource(%q) succeeded, want an error", bad)
		} else if !strings.Contains(err.Error(), "invalid -f2lb-url") {
			t.Errorf("error %q does not mention the flag", err)
		}
	}
}

func TestNewF2lbDataSourcePingFailure(t *testing.T) {
	fx := newF2lbFixture(t)
	fx.serverErr = true
	if _, err := NewF2lbDataSource(context.Background(), fx.URL+"/api/v0"); err == nil {
		t.Fatal("expected the constructor ping to fail")
	} else {
		assertContains(t, err.Error(), "checking the f2lb website")
	}
}

// f2lbUnknownPool is a syntactically valid pool id that no fixture serves
// ("pool1" + 51 'q' characters).
var f2lbUnknownPool = "pool1" + strings.Repeat("q", 51)

func assertContains(t *testing.T, s, sub string) {
	t.Helper()
	if !strings.Contains(s, sub) {
		t.Errorf("%q does not contain %q", s, sub)
	}
}
