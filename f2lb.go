package main

// f2lbDataSource reads the leader-check inputs from the f2lb website
// (go-f2lb-website, https://f2lb.bardels.me): its db-backed /api/v0 leaderlog
// endpoints — the epoch nonce, total active stake, pool stake and the
// Go/Set/Mark stake snapshots, all served from the website's cexplorer
// database with the same verified SQL as -data-source db — plus its
// node-socket-backed /nonce.next for the candidate nonce, which is available
// early (unlike the db source, whose candidate nonce only exists once the
// upcoming epoch actually starts; see db.go).
//
// Everything except the pool's VRF skey comes from the website; the consensus
// core is untouched, as with every data source. Stake amounts arrive as JSON
// strings (lovelace overflows JSON numbers at 2^53) and are parsed back into
// uint64.
//
// The website's error contract: 404 = well-formed but absent data (unknown
// pool, no nonce row yet), 503 = database unavailable or behind; nonce.next
// is plain text and 404 means "not yet computable" (yielding "").

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// f2lbDataSource speaks the f2lb website's /api/v0 leaderlog API.
type f2lbDataSource struct {
	base   string // API base URL, e.g. https://f2lb.bardels.me/api/v0
	client *http.Client
}

var _ DataSource = (*f2lbDataSource)(nil)

// f2lbHTTPTimeout bounds each request to the website. The stake-snapshot
// endpoint runs several database aggregations server-side, so this is
// deliberately generous.
const f2lbHTTPTimeout = 60 * time.Second

// f2lbMaxBody bounds the response size we are willing to read (1 MiB).
const f2lbMaxBody = 1 << 20

// NewF2lbDataSource validates the API base URL and checks that the website
// actually serves epoch data — so a typo'd URL, or a website whose database
// connection is down, fails fast with a clear error instead of failing in
// the middle of a run.
func NewF2lbDataSource(ctx context.Context, apiURL string) (DataSource, error) {
	u, err := url.Parse(strings.TrimSpace(apiURL))
	if err != nil || u.Scheme == "" || u.Host == "" {
		return nil, fmt.Errorf("invalid -f2lb-url %q (want scheme://host[/path])", apiURL)
	}
	f := &f2lbDataSource{
		base:   strings.TrimRight(u.String(), "/"),
		client: &http.Client{Timeout: f2lbHTTPTimeout},
	}
	// Ping with the previous epoch's info: it must be servable.
	pingCtx, cancel := context.WithTimeout(ctx, f2lbHTTPTimeout)
	defer cancel()
	var res f2lbEpochInfoJSON
	q := url.Values{"epoch": []string{strconv.Itoa(int(CurrentEpoch()) - 1)}}
	if err := f.getJSON(pingCtx, "/epoch_info", q, &res); err != nil {
		return nil, fmt.Errorf("checking the f2lb website at %s: %w", f.base, err)
	}
	return f, nil
}

func (f *f2lbDataSource) Name() string { return "f2lb" }

func (f *f2lbDataSource) Close() error { return nil }

// f2lbEpochInfoJSON is the /epoch_info response.
type f2lbEpochInfoJSON struct {
	Epoch       int    `json:"epoch"`
	Nonce       string `json:"nonce"`
	ActiveStake string `json:"active_stake"`
	BlockHash   string `json:"block_hash"`
}

// f2lbPoolStakeJSON is the /pool_stake response.
type f2lbPoolStakeJSON struct {
	Pool      string `json:"pool"`
	Epoch     int    `json:"epoch"`
	PoolStake string `json:"pool_stake"`
}

// f2lbSnapshotJSON is one go/set/mark entry of the /stake_snapshot response.
type f2lbSnapshotJSON struct {
	Epoch       int    `json:"epoch"`
	Nonce       string `json:"nonce"`
	ActiveStake string `json:"active_stake"`
	PoolStake   string `json:"pool_stake"`
}

// f2lbStakeSnapshotJSON is the /stake_snapshot response.
type f2lbStakeSnapshotJSON struct {
	Pool string           `json:"pool"`
	Go   f2lbSnapshotJSON `json:"go"`
	Set  f2lbSnapshotJSON `json:"set"`
	Mark f2lbSnapshotJSON `json:"mark"`
}

// f2lbHTTPError carries a non-200 response from the website, so callers can
// map statuses (404 in particular) to data-source-specific errors.
type f2lbHTTPError struct {
	status int
	path   string
	body   string
}

func (e *f2lbHTTPError) Error() string {
	if e.body == "" {
		return fmt.Sprintf("f2lb %s: HTTP %d", e.path, e.status)
	}
	return fmt.Sprintf("f2lb %s: HTTP %d: %s", e.path, e.status, e.body)
}

// getJSON performs a GET against <base><path> with the given query and
// decodes the JSON body into out. Non-200 statuses are returned as
// *f2lbHTTPError.
func (f *f2lbDataSource) getJSON(ctx context.Context, path string, query url.Values, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	req.URL.RawQuery = query.Encode()

	res, err := f.client.Do(req)
	if err != nil {
		return fmt.Errorf("f2lb %s: %w", path, err)
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, f2lbMaxBody))
	if err != nil {
		return fmt.Errorf("f2lb %s: reading response: %w", path, err)
	}
	if res.StatusCode != http.StatusOK {
		return &f2lbHTTPError{
			status: res.StatusCode,
			path:   path,
			body:   strings.TrimSpace(string(body)),
		}
	}
	if err := json.Unmarshal(body, out); err != nil {
		return fmt.Errorf("f2lb %s: decoding response: %w", path, err)
	}
	return nil
}

// f2lbParseUint64 parses a decimal-string stake value from the website.
func f2lbParseUint64(field, s string) (uint64, error) {
	v, err := strconv.ParseUint(strings.TrimSpace(s), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("f2lb: %s: %q is not a valid stake value", field, s)
	}
	return v, nil
}

func (f *f2lbDataSource) GetEpochInfo(ctx context.Context, epoch int) (EpochInfo, error) {
	var res f2lbEpochInfoJSON
	q := url.Values{"epoch": []string{strconv.Itoa(epoch)}}
	if err := f.getJSON(ctx, "/epoch_info", q, &res); err != nil {
		var httpErr *f2lbHTTPError
		if errors.As(err, &httpErr) && httpErr.status == http.StatusNotFound {
			return EpochInfo{}, fmt.Errorf("no nonce for epoch %d at the f2lb website", epoch)
		}
		return EpochInfo{}, err
	}
	active, err := f2lbParseUint64("active_stake", res.ActiveStake)
	if err != nil {
		return EpochInfo{}, err
	}
	return EpochInfo{ActiveStake: active, BlockHash: res.BlockHash, Nonce: res.Nonce}, nil
}

func (f *f2lbDataSource) GetPoolStakeForEpoch(ctx context.Context, epoch int, poolIDBech32 string) (uint64, error) {
	var res f2lbPoolStakeJSON
	q := url.Values{
		"pool":  []string{poolIDBech32},
		"epoch": []string{strconv.Itoa(epoch)},
	}
	if err := f.getJSON(ctx, "/pool_stake", q, &res); err != nil {
		var httpErr *f2lbHTTPError
		if errors.As(err, &httpErr) && httpErr.status == http.StatusNotFound {
			return 0, fmt.Errorf("no pool stake for pool %s in epoch %d at the f2lb website (unknown pool?)", poolIDBech32, epoch)
		}
		return 0, err
	}
	return f2lbParseUint64("pool_stake", res.PoolStake)
}

func (f *f2lbDataSource) GetStakeSnapshots(ctx context.Context, poolIDBech32 string) (map[string]PoolStakeSnapshot, error) {
	var res f2lbStakeSnapshotJSON
	q := url.Values{"pool": []string{poolIDBech32}}
	if err := f.getJSON(ctx, "/stake_snapshot", q, &res); err != nil {
		return nil, fmt.Errorf("stake snapshots for pool %s: %w", poolIDBech32, err)
	}
	conv := func(e f2lbSnapshotJSON) (PoolStakeSnapshot, error) {
		active, err := f2lbParseUint64("active_stake", e.ActiveStake)
		if err != nil {
			return PoolStakeSnapshot{}, err
		}
		pool, err := f2lbParseUint64("pool_stake", e.PoolStake)
		if err != nil {
			return PoolStakeSnapshot{}, err
		}
		return PoolStakeSnapshot{
			EpochNo:     e.Epoch,
			ActiveStake: active,
			PoolStake:   pool,
			Nonce:       e.Nonce,
		}, nil
	}
	goSnap, err := conv(res.Go)
	if err != nil {
		return nil, err
	}
	setSnap, err := conv(res.Set)
	if err != nil {
		return nil, err
	}
	markSnap, err := conv(res.Mark)
	if err != nil {
		return nil, err
	}
	return map[string]PoolStakeSnapshot{
		"Go":   goSnap,
		"Set":  setSnap,
		"Mark": markSnap,
	}, nil
}

// GetCandidateNonce returns the candidate nonce (eta0) for the upcoming epoch
// from the website's node-socket-backed endpoint, which computes it from the
// chain-dependent state — available before the epoch boundary, unlike the
// database row. HTTP 404 means "not yet computable" and yields "".
func (f *f2lbDataSource) GetCandidateNonce(ctx context.Context) (string, error) {
	return eta0FromURL(ctx, f.base+"/nonce.next")
}
