# AGENTS.md

> A guide for AI agents (and humans) continuing work on **go-leaderlog-tool**.
> Read this first. It captures the *why* behind the current design, which is the
> part that is easy to get wrong.

## What this project is

A Go re-implementation of Cardano's PRAOS leader-log scheduler — the same thing
`cncli leaderlog` (Rust) and the Haskell `cardano-node` do. Given a pool's VRF
signing key, an epoch nonce, and the pool's/active stake, it enumerates every
slot of an epoch and reports which slots the pool would win as slot leader.

The correctness bar is: **its output must match `cncli` / `cardano-node` exactly**,
because that determines which blocks a pool actually produces on-chain.

## The core algorithm (and the part that bites)

For each slot `s` of an epoch with nonce `η0` (32 bytes):

1. Build the VRF message:
   - **CPraos** (Babbage+, the default): `vrf.MkInputVrf(s, η0)`
   - **TPraos** (Shelley–Alonzo): `vrf.MkSeedTPraos(s, η0, vrf.SeedL())`
2. `output = VRF.Prove(message)` using the pool's VRF key.
3. Decide leadership with the **finite E34 predicate** (a fixed-point `big.Int`
   scaled by `10^34`, floor division everywhere), i.e. `x = -(σ·c)` and "is a
   leader iff `q < x`" where `q` is derived from the VRF output.

The whole reason this repo was rewritten (see **History** below) is that a naive
floating-point / decimal implementation rounds **differently** from the
reference and produces wrong leader slots. The fix was to stop computing E34
ourselves and **delegate it to `gouroboros/consensus`**, which is the same E34
primitive Dingo's node uses.

### Do NOT reimplement the E34 math yourself.

E34 constants live in `gouroboros@v0.220.4/consensus/e34.go`:
- `e34Scale = 10^34`, `e34Epsilon = 10^10`
- all division is **floor toward −∞** (`e34FloorQuotient`), `ln`/`exp` are
  computed at this precision.

The leader test is `gouroboros/consensus`:
- `NewLeaderEligibility(poolStake, totalStake uint64, f *big.Rat, mode ConsensusMode)`
- `(*LeaderEligibility).CheckVRFOutput(output []byte) (bool, error)`
- one-shot equivalent: `IsSlotLeaderFromComponentsWithMode(...)`
- `ConsensusModeCPraos = 0`, `ConsensusModeTPraos = 1`

`f` (active slot coefficient) **must be an exact `*big.Rat`** (default `1/20`),
never a float. This matters for exact reproduction.

## Source files (the build is these + module files)

| File | Responsibility |
|------|----------------|
| `datasource.go` | The `DataSource` interface (`GetEpochInfo`/`GetPoolStakeForEpoch`/`GetStakeSnapshots`/`GetCandidateNonce`/`Name`/`Close`) + the `EpochInfo`/`PoolStakeSnapshot` types. All data access goes through it. |
| `main.go` | CLI flags, orchestration. `registerFlags` declares the flags, `parseFlags` parses them and resolves the config layer via `loadConfig` (`config.go`); `run()` (called by `main`, which maps errors to exit status 1 + stderr) drives everything through a `DataSource` built by `newDataSource` (`--data-source f2lb\|koios\|db\|node`, default `f2lb`). `checkSlotsInEpoch` builds one `LeaderEligibility` and, per slot, does `vrfInputForMode → signer.Prove → CheckVRFOutput` with a bounded worker pool; any slot-level error fails the whole run (first error wins) so a transient failure can never silently drop an assigned slot. Emits a JSON `leaderSummary` with `assignedSlots`, `Ideal`, `Performance`. |
| `config.go` | The YAML config layer (viper): `configBindings` maps each configurable flag onto a config key + env var (precedence flag > env > config file > built-in default), `loadConfig` resolves them into the globals, `configFilePath` does discovery (`--config`, `./llt.yaml\|.yml`, `<user config dir>/llt/config.yaml\|.yml`). The pool id is configurable (operators always query their own); the VRF skey and the epoch-selection flags are deliberately **not** — secrets and per-run choices stay on the CLI. |
| `cardano.go` | `koiosDataSource`: the Koios (v4) data access + nonce/VRF-hex helpers. **See the koios gotchas below.** |
| `db.go` | `dbDataSource`: reads the inputs directly from a cexplorer (db-sync) Postgres DB over client-cert TLS (the verified SQL from PLAN.md §1). |
| `node.go` | `nodeSource`: a running cardano-node's N2C socket via gouroboros `localstatequery` (tip-derived: serves the current epoch + the three chain-dep-state nonces only; the Mark nonce is the Praos blend `blake2b_256(candidate ‖ lastEpochBlockNonce)`, not the raw `CandidateNonce`). |
| `f2lb.go` | `f2lbDataSource`: the f2lb website's db-backed `/api/v0` leaderlog endpoints + its node-backed `nonce.next` (see the data-source table). |
| `timing.go` | Pure slot↔epoch↔time math. Constants: `systemStartUnixEpoch=1506203091`, `EpochLength=432000`, `FirstShelleyEpoch=208`, `SlotInEpochForNextNonce=302400`. |
| `vrf.go` | `vrfSeedFromCborHex` — extracts the 32-byte VRF seed from the `-vrf-skey-cborhex` input (bare 32-byte, `0x5820` bytestring, `0x5840` 64-byte extended-key bytestring i.e. modern `VrfSigningKey_PraosVRF`, or `0x839820` 3-tuple). Pure-Go VRF (no cgo). |
| `main_test.go` | Unit tests: `parseRat`, `parseMode`, `vrfSeedFromCborHex`, the mode-aware VRF input, a parity test asserting the `Prove`+`CheckVRFOutput` pipeline agrees with `IsSlotLeaderFromComponentsWithMode`, and fail-fast tests for the slot sweep (injected `Prove` failure, pre-Shelley epoch rejection, clamped negative `-parallel-factor`). |
| `config_test.go` | Unit tests for the config layer: every key resolved from a YAML file, the flag > env > config > default precedence, per-run flags not configurable, `--config`/discovery errors and search order. |
| `cardano_test.go` | Unit tests for `eta0FromHTTP` (httptest server: 200 trim, 404 → "not yet", 5xx/transport/timeout → error, never a panic). |
| `f2lb_test.go` | Unit tests for the f2lb data source against an httptest fixture of the website's `/api/v0` leaderlog endpoints (happy paths, 404/503 mappings — see the website's error contract in `f2lb.go` — nonce.next 404 → `""`, malformed JSON / bad stake strings, URL validation, constructor ping failure). |
| `koios_test.go` | End-to-end tests of `koiosDataSource` against an httptest Koios fixture (raw epoch reads, typed pool reads, the `koiosURL` override → client-option mapping, `parseNetwork`). |
| `db_test.go` | `checkDBCerts` TLS-material validation + `newDataSource` selection errors incl. the missing-DSN startup error (no live DB needed). |

`go build ./...` ignores `unused/` (its nested `test_rs` has its own `go.mod`).

## Build / test / run

Toolchain: **Go ≥ 1.26.11** is required (gouroboros v0.220.4). The repo sets
`GOTOOLCHAIN=auto` so the correct toolchain is fetched automatically. A system
`go1.26.11` is already present.

```bash
make            # build ./llt        (equivalent: go build -o llt .)
make test       # go test -count=1 ./...
make ci         # fmt-check + vet + test + build  (use this to prove "all ok")
make run ARGS="--help"
make clean
```

`run_tests.sh` is a CI-style wrapper (same checks + opt-in live smoke tests:
Koios, db parity, and node). Env knobs: `SMOKE_EPOCH`, `SMOKE_POOL`,
`SMOKE_VRF_SEED`, `KOIOS_API_URL`, `SMOKE_DB=1` + `SMOKE_DB_{CERT,KEY,CA}`
(+ optional `SMOKE_DB_DSN`, `SMOKE_DB_EPOCH`), `SMOKE_NODE_SOCKET`.

CLI flags (see `llt -h`): `-vrf-skey-cborhex`, `-pool-id-bech32`, `-f`
(rational, default `1/20`), `-consensus` (`cpraos|tpraos|praos`, default
`cpraos`), `-epoch-no`, `-all|-prev|-current|-next`, `-only-nonce`,
`-parallel-factor`, `-tz`, `-data-source` (default `f2lb`), `-config`, and
the data-source flags above (`-db-*`, `-node-*`, `-f2lb-url`). The
configurable ones resolve flag > env > config file > default (`config.go`):
YAML keys `pool-id-bech32`, `data-source`, `tz`, `consensus`, `f`, `parallel-factor`,
`db.{dsn,cert-file,key-file,ca-cert-file}`, `node.{socket,network}`,
`f2lb.url`, `koios.url`; config discovery `--config`, `./llt.yaml|.yml`,
`<user config dir>/llt/config.yaml|.yml`. The VRF skey and epoch
selection are CLI-only by design (the pool id is configurable: an operator
usually always queries their own pool).

Quirky flag interaction (intentional, pre-existing): if `-prev` or `-next` is
set without `-all`, `-current` is disabled.

## Data sources (`--data-source`)

All external inputs flow through the `DataSource` interface (`datasource.go`).
The consensus core never changes — only the inputs vary. The data-source
access flags resolve through the config layer (flag > env > config file >
default; see `config.go`).

| Source | Flag | What it is / limitations |
|--------|------|---------------------------|
| `f2lb` (default) | `--f2lb-url` (default: `https://f2lb.bardels.me/api/v0`; env `F2LB_API_URL`; config `f2lb.url`) | The f2lb website's `/api/v0` leaderlog endpoints (go-f2lb-website `pkg/api/v0/leaderlog.go`), db-backed with the same verified SQL as the `db` source — full history, any `--epoch-no` — plus the website's node-socket-backed `nonce.next`, so `--next` gets an **early** candidate nonce. Everything except the VRF skey comes from the website. The constructor pings `/epoch_info` so a wrong URL or a website without its DB connection fails fast. |
| `koios` | `KOIOS_API_URL` / config `koios.url` (no flag) | Koios REST API (v4 client). The candidate nonce for `--next` comes from the `f2lb.bardels.me` HTTP endpoint (Koios does not expose it). |
| `db` | `--db-dsn` (**no default**: flag, env `DB_DSN`, or config `db.dsn` — missing is a startup error), `--db-cert-file`/`--db-key-file`/`--db-ca-cert-file` (all three **required**; env `DB_CERT_FILE`, `DB_KEY_FILE`, `DB_CA_CERT_FILE`; config `db.*`) | cexplorer (cardano-db-sync) Postgres, client-certificate TLS. Uses the SQL verified in PLAN.md §1/§11. **Its candidate nonce only exists once the upcoming epoch actually starts** (epoch_param's E+1 row) — `--next` before the boundary errors "not yet available"; use `koios`/`f2lb`/`node` for an early candidate nonce. |
| `node` | `--node-socket` (**required**; env `NODE_SOCKET`; config `node.socket`), `--node-network` (`mainnet`\|`preprod`\|`preview`, env `NODE_NETWORK`, config `node.network`) | A running cardano-node's N2C Unix socket via gouroboros `localstatequery` (no TLS — N2C is local-only). **Tip-derived**: serves the current epoch end-to-end (Set nonce + tip pool distribution) and the chain-dep-state nonces (Go/Set/Mark for `-only-nonce`), but **not** `--epoch-no`, and `--prev`/`--next` full runs fail loudly on the missing Go/Mark stake snapshots. The tip snapshot is fetched once per process (all methods read one consistent view). |

Parity (verified 2026-11, `run_tests.sh` + PLAN.md §5 step 7): koios == db for
a past epoch (full JSON diff), and node == db == koios for the current epoch.
f2lb == koios == db for the current epoch and `--all` (PLAN.md §13.5, full
JSON diffs, 2026-11-29 — against the deployed website the same day).

## Dependencies (and why each exists)

- `github.com/blinklabs-io/gouroboros v0.220.4` — **the correctness core**:
  `consensus` (E34 + leader eligibility + pure-Go VRF signer), `vrf`
  (`MkInputVrf`/`MkSeedTPraos`/`SeedL`), and `localstatequery` + `ledger/common`
  (`NewPoolIdFromBech32`) for the node source. Pin to this version.
- `github.com/cardano-community/koios-go-client/v4` — fetch nonce, active stake,
  pool stake from the Koios REST API.
- `github.com/jackc/pgx/v5` (pgxpool + stdlib) — the cexplorer Postgres source.
  Note: closing the `sql.DB` from `stdlib.OpenDBFromPool` does **not** close the
  pool — `dbDataSource.Close` closes both.
- `github.com/shopspring/decimal` — parse Koios stake fields into `uint64`.
- `github.com/spf13/pflag` — flag parsing.
- `github.com/spf13/viper` — the YAML config layer (`config.go`): binds the
  pflags to config keys + env vars with the flag > env > config > default
  precedence. No cobra: the tool is single-command, so pflag + viper suffice.

## ⚠️ Known gotchas (read before touching data access)

1. **Koios v4 force-injects `order=epoch_no.desc`**, which the Koios v1 REST API
   rejects when combined with an epoch filter
   (`"column record.epoch_no does not exist"` → HTTP 400). This breaks
   `GetEpochInfo`/`GetEpochParams` and cannot be suppressed through the public
   client API. **Workaround in `cardano.go`:** `koiosDataSource.GetEpochInfo`
   fetches `epoch_info`/`epoch_params` via raw HTTP (`koiosGetJSON`) that omits
   `order`, reusing the client's own base URL. The pool-stake calls
   (`GetPoolStakeSnapshot`, `GetPoolHistory`) do **not** inject `order`, so they
   keep using the typed client. Don't "fix" this by routing the epoch reads back
   through `GetEpochInfo`/`GetEpochParams` — it will 400 again.

2. **Host selection / network.** The Koios host override (env `KOIOS_API_URL`
   or config `koios.url`, resolved into the `koiosURL` global by `loadConfig`)
   applies to **both** the raw HTTP reads and the typed client (a single host
   per run; don't reintroduce a split where some reads ignore the override).
   The URL must have the shape `scheme://host[:port]/api/<version>`; empty
   means the client default host (`api.koios.rest`). Confirm epoch numbers
   before trusting output.

3. **`--epoch-no` / `--only-nonce` need network** (koios/db) or a live node
   socket (node). With no reachable host they fail with transport errors (not
   a bug in the consensus path).

4. **`f` is exact.** Keep `parseRat` returning `*big.Rat`; never substitute a
   float — that reintroduces the rounding divergence this project fixed.

5. **VRF key parsing** handles four CBOR shapes (see `vrf.go`); if a new shape
   appears, add a case there, not in the consensus call.

## History (the design rationale — don't regress this)

- **Original problem:** a from-scratch Go port used `shopspring/decimal` with
  `RoundDown`, while the Rust `cncli` reference used `pallas-math::FixedDecimal`
  (floor toward −∞, `10^34` scale) and `cardano-node` used Haskell `Data.Fixed`
  `E34`. Three different rounding modes → divergent `c`/`x` → wrong leader slots.
- **Fix:** delete the home-grown E34 (`math.go`) and the cgo libsodium VRF
  (`libsodium.go`); delegate to `gouroboros/consensus` (finite E34 + pure-Go
  VRF). Dingo (`BlinkLabs/dingo/ledger/leader/schedule.go`) is the in-production
  precedent: it calls `consensus.NewLeaderEligibility(...).CheckVRFOutput(...)`.
- **Now deleted (do not resurrect):** `math.go`, `libsodium.go`,
  `build_libsodium_helper.go`, the `echovl/cardano-go` fork dependency, and the
  node-CLI `getEta0` path (replaced by `eta0FromHTTP`, `f2lb.bardels.me`).
- **Koios upgraded v3 → v4** (this added the `order` workaround above).
- **Default data source switched koios → f2lb + YAML config layer**
  (2026-11): publication prep. Persistent settings (data source, db/node/f2lb
  access params, tz/consensus/f/parallel-factor) now resolve
  flag > env > config file > default via viper (`config.go`); discovery is
  `--config`, `./llt.yaml|.yml`, `<user config dir>/llt/config.yaml|.yml`.
  The hard-coded `internal-db.example.invalid` default DSN was removed (it also made the
  `DB_DSN` env dead: the non-empty flag default always won) — the DSN now
  comes from flag/env/config and is a startup error if absent. The pool id
  became configurable too (`pool-id-bech32`) — operators always query their
  own pool; the VRF skey and epoch selection remain CLI-only. `pflag` was kept
  (no cobra); viper binds the existing flags. Parity re-verified after the
  switch (koios == f2lb, full JSON diff, epoch 560).
- **Data sources abstracted** (PLAN.md): all external reads now go through the
  `DataSource` interface — koios (default, unchanged output), a cexplorer
  Postgres source (`db`, pgx/v5 + client-cert TLS, the verified SQL), and a
  node N2C source (`node`, gouroboros `localstatequery`, tip-derived). The
  E34/VRF/`f`-rational code did not change; koios↔db↔node parity was verified
  by full-JSON diffs (see "Data sources" above).
- **Fourth data source: f2lb** (PLAN.md §13): the website itself serves the
  leaderlog inputs — `pkg/db` got the verified queries (parameterized, not
  `fmt.Sprintf`), `pkg/api/v0` got `/epoch_info`, `/pool_stake` and
  `/stake_snapshot` (stakes as JSON strings; 404 = not-yet/unknown-pool,
  503 = db down/behind), and `f2lb.go` speaks that API plus the website's
  `nonce.next` for the early candidate nonce. `eta0FromHTTP` was generalized
  to `eta0FromURL` for this. Parity: f2lb == koios == db (full-JSON diffs,
  current epoch + `--all`). The consensus core did not change.

## `unused/` (gitignored; ~1.5 GB, not part of the build)

Old trace logs (`*.trace.log`), the old cgo `go-leaderlog-tool` binary, the old
`test_rs/` experiments (a Rust `bigdecimal` harness `ll_test_rs` and an old Go
`shopspring/decimal` harness `ll_test_go`, plus a `pallas-math` stub
`ll_test_rs_new`), and stray `*.json` artifacts. Kept for reference; safe to
delete if you want a leaner clone.

## Reference repos (clone/checkout locations, if available)

- `gouroboros` (E34 + VRF, the authority we follow):
  `~/.local/gocode/pkg/mod/github.com/blinklabs-io/gouroboros@v0.220.4/`
  — key files: `consensus/e34.go`, `consensus/eligibility.go`,
  `consensus/leader.go`, `vrf/vrf.go`.
- `cncli` (Rust reference, `leaderlog`): `~/src/Others/cncli`
  (`src/nodeclient/leaderlog/{election,rational}.rs`).
- `pallas` (Rust `pallas-math`, `FixedDecimal`): `~/src/Others/pallas`
  (`pallas-math/src/math.rs`, `math_dashu.rs`; `DEFAULT_PRECISION=34`,
  `EPS=10^10`, `MAX_N=1000`, `BOUND_X=3`).
- `dingo` (in-production Go precedent for the eligibility call):
  `~/src/Others/BlinkLabs/dingo` (`ledger/leader/schedule.go`,
  `ScheduleFormatVersion=7`).
- `cardano-node` (Haskell consensus authority): `~/src/Others/cardano-node`.

## Suggested next steps / open items

- **Golden-vector parity test:** add a test comparing `llt` output for a fixed
  `(pool, nonce, f, epoch)` against a recorded `cncli` result (currently we only
  assert internal consistency with `IsSlotLeaderFromComponentsWithMode` and
  cross-source parity).
- **Node-source `-next` nonce fixed** (2026-11): `nodeSource` used to return the
  raw chain-dep-state `CandidateNonce` as eta0 for E+1 — that is only the
  pre-blend input. The correct value is the Praos epoch-nonce blend
  `blake2b_256(candidateNonce ‖ lastEpochBlockNonce)` (the formula f2lb's
  `nonce.next` endpoint, cncli's `generate_epoch_nonce` and dingo's ledger
  all use; `lastEpochBlockNonce` is the prevHash carried at the last boundary,
  with a deliberate one-block lag — see dingo `epoch_lab_nonce.go`). Found
  when the fixed f2lb endpoint (`2834cc21…`) disagreed with
  `-data-source node` (`67facbc…`) in the same epoch; the golden values from
  that day live in `node_test.go`. Neutral `lastEpochBlockNonce` (and TPraos,
  which carries none) is the blend's identity: the candidate stands alone.
- Decide whether the koios host should also get a CLI flag (`--koios-url`);
   env `KOIOS_API_URL` and the `koios.url` config key already work.
- The db source's `-next` needs the epoch boundary (no early candidate nonce);
  consider computing it from the DB's evolving-nonce data or falling back to the
  node/koios source when `-data-source db -next` is asked for early.
