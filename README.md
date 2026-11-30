# go-leaderlog-tool (`llt`)

A Cardano **leader-log calculator** in pure Go: given your pool's **VRF signing
key** and the epoch's nonce and stake distribution, it evaluates the PRAOS
leadership predicate over **every slot of the epoch** (432,000 of them) and
prints the exact slots your pool wins — the same schedule `cncli leaderlog`
and `cardano-node` compute.

It runs **on any client machine** — a laptop is fine. No cardano-node, no
db-sync, no relay/BP involvement: the only secret it needs is the VRF skey
(the `cborHex` from `vrf.skey`), and all the public ledger inputs (epoch nonce,
active stake, pool stake, stake snapshots) are fetched from a **data source of
your choice** — the F2LB community website by default, Koios, a local node
socket, or your own db-sync. The VRF sweep itself is local CPU work that never
touches any node.

```
$ ./llt --vrf-skey-cborhex <cborHex of vrf.skey> \
        --pool-id-bech32 pool1... \
        --tz Europe/Rome
```

## Why this exists

The math deciding slot leadership must match `cardano-node` bit for bit, or
you miss blocks. The check is evaluated in **E34 fixed-point arithmetic**
(a `10^34`-scaled big-integer domain, floor division everywhere — `Data.Fixed
E34` in Haskell, `FixedDecimal` in Rust). A naive float/decimal implementation
rounds differently and yields wrong slots. `llt` does **not** reimplement that
math: it delegates to [`gouroboros/consensus`](https://github.com/blinklabs-io/gouroboros)
— the same E34 + leader-eligibility + pure-Go VRF primitives that
[Dingo](https://github.com/blinklabs-io/dingo) runs in production. The active
slot coefficient `f` is kept as an exact rational end-to-end.

Output parity with the reference implementations has been verified by full
JSON diffs: `koios` == `db` == `node` for the current epoch, and
`f2lb` == `koios` == `db` for the current epoch, `--all`, and past epochs
(see *Correctness* below).

## What you need

| | |
|---|---|
| **Secret (local only)** | your pool's VRF signing key — the `cborHex` string inside `vrf.skey` |
| **Pool id** | the bech32 `pool1...` id — on the CLI or in the config file (`pool-id-bech32`), since you usually always query your own pool |
| **A data source** | internet (the f2lb website — the default — or Koios), or a local node socket / db-sync if you have one |

Generate or locate the VRF key with `cardano-cli`:

```
cardano-cli node key-gen-VRF \
  --verification-key-file vrf.vkey \
  --signing-key-file vrf.skey
```

`vrf.skey` is JSON; pass the value of its `cborHex` field to
`--vrf-skey-cborhex`. All known CBOR shapes are accepted: the bare 32-byte
seed, the `0x5820` bytestring, the modern 64-byte extended key
(`0x5840…`, `VrfSigningKey_PraosVRF` as written by current `cardano-cli`), and
the `0x839820…` 3-tuple form.

**Privacy:** the VRF skey is a local command-line value — it is never
transmitted anywhere, and it cannot be set from the config file. Only the
pool id (a public value — CLI flag or config file) and epoch numbers go over
the wire, and only with the koios/f2lb/db sources. Nobody can compute your
schedule *without* your VRF skey — that is the point of VRF.

## Configuration file

Persistent settings — the data source and its access parameters, plus the
stable output knobs — can live in a **YAML config file** instead of flags or
environment variables:

```yaml
# ~/.config/llt/config.yaml (or ./llt.yaml, or --config <path>)
# Your own pool — you query it every time:
pool-id-bech32: pool1yourpool...
data-source: db
tz: Europe/Rome
parallel-factor: 20
db:
  dsn: "host=exampleserver port=5432 dbname=cexplorer user=cardano sslmode=verify-ca"
  cert-file: /etc/llt/client.crt
  key-file: /etc/llt/client.key
  ca-cert-file: /etc/llt/ca.crt
node:
  socket: /run/cardano/node.socket
  network: mainnet
f2lb:
  url: https://f2lb.bardels.me/api/v0
koios:
  url: https://api.koios.rest/api/v1
```

- **File selection** (first hit wins; having none is fine): `--config <path>`,
  `./llt.yaml` / `./llt.yml` in the working directory, then
  `<user config dir>/llt/config.yaml` (e.g. `~/.config/llt/config.yaml`). The
  chosen file is announced on stderr (`using config file: …`).
- **Precedence** for every configurable setting: command-line flag >
  environment variable (`DB_DSN`, `DB_CERT_FILE`, `DB_KEY_FILE`,
  `DB_CA_CERT_FILE`, `NODE_SOCKET`, `NODE_NETWORK`, `F2LB_API_URL`,
  `KOIOS_API_URL`) > config file > built-in default.
- **Configurable keys** mirror the flags: `pool-id-bech32`, `data-source`,
  `tz`, `consensus`, `f`, `parallel-factor`,
  `db.{dsn,cert-file,key-file,ca-cert-file}`, `node.{socket,network}`,
  `f2lb.url`, `koios.url`. Unknown keys are ignored.
- **Not configurable** — by design: the VRF skey and the epoch-selection
  flags (`--epoch-no`, `--all`, `--prev`, `--current`, `--next`,
  `--only-nonce`). Secrets and one-shot choices belong on the command line,
  not in a dotfile.

## Data sources (`--data-source`)

All external inputs flow through a single `DataSource` interface; the
consensus core is identical in every mode. Pick the source that matches what
you have access to:

| Source | Needs on your side | Epoch coverage | Early next-epoch nonce | Typical use |
|--------|--------------------|----------------|------------------------|-------------|
| `f2lb` *(default)* | internet | any epoch (full history) | yes — the website's node-backed `nonce.next` | **F2LB community**: zero setup, the website serves everything |
| `koios` | internet | any epoch | yes — via `f2lb.bardels.me/api/v0/nonce.next` | the public Koios REST API instead of the website |
| `node` | local cardano-node N2C socket | current epoch (tip-derived) | yes — chain-dep-state blend | you already run a node |
| `db` | cexplorer (db-sync) Postgres + client certs | any epoch | no — only after the epoch boundary | you run your own db-sync |

The full epoch sweep (432,000 VRF proofs + E34 eligibility checks) runs in
`llt`'s own process in every mode — typically under a minute on a modern
laptop (parallelized across all cores; tune with `--parallel-factor`). A data
source only ever hands over a handful of small values. **Even in `node` mode
your node does no leadership math**: `llt` asks it a few read-only queries
(nonce + stake snapshot) over the local N2C socket and then computes
everything by itself.

### `koios` — public REST API

Nothing to install or configure; works from any machine with internet.

- Uses the [Koios](https://koios.rest) v1 API (host `api.koios.rest`).
- Override the host with env `KOIOS_API_URL` or the `koios.url` config key
  (e.g. a mirror) — it applies to all Koios reads.
- Koios does not expose the candidate nonce, so for `--next` the nonce is
  fetched from the public f2lb endpoint (above).

### `f2lb` — the F2LB community website (default)

All inputs except the VRF skey come from the go-f2lb-website
(`f2lb.bardels.me`), which serves them from its cexplorer database — the same
verified SQL the `db` source uses — plus a node-socket-backed `nonce.next`
endpoint. This combines the `db` source's full history with an **early
next-epoch nonce**, and means the community's nodes and database do the
serving work **once, server-side, for everyone** — your machines stay out of
it entirely.

- Flag: `--f2lb-url` (default `https://f2lb.bardels.me/api/v0`,
  env `F2LB_API_URL`).
- Endpoints used: `/epoch_info`, `/pool_stake`, `/stake_snapshot`
  (go/set/mark), `/nonce.next`. Error contract: 404 = data not (yet) present
  (unknown pool, nonce row not written), 503 = the website's database is
  down/behind.
- The constructor pings `/epoch_info`, so a typo'd URL or a website without
  its DB connection fails immediately with a clear error.

### `node` — a running cardano-node

Reads the inputs directly from a node's node-to-client (N2C) socket via
gouroboros `localstatequery`. Local-only, no TLS, no topology changes — the
node does not accept anything from the network on your behalf.

- Flags: `--node-socket` (env `NODE_SOCKET`, required),
  `--node-network` `mainnet|preprod|preview` (env `NODE_NETWORK`).
- **Tip-derived**: serves the *current* epoch end-to-end. `--epoch-no` is not
  supported, and `--prev`/`--next` full runs fail loudly on the missing Go/Mark
  stake snapshots (only the tip snapshot exists). All three chain-dep-state
  nonces are available for `--only-nonce`.
- The next-epoch nonce is the proper Praos blend
  `blake2b_256(candidateNonce ‖ lastEpochBlockNonce)` — the same value
  `cncli` and dingo compute, not the raw candidate nonce.
- Cost to the node: a handful of read-only local-state queries. The 432k-slot
  sweep never runs in the node.

### `db` — cexplorer (cardano-db-sync) Postgres

For operators running their own db-sync (or with access to one) over
client-certificate TLS.

- Flags: `--db-dsn` (keyword-value format), `--db-cert-file`, `--db-key-file`,
  `--db-ca-cert-file` — all three cert files are **required**.
  Env: `DB_DSN`, `DB_CERT_FILE`, `DB_KEY_FILE`, `DB_CA_CERT_FILE`;
  config: `db.dsn`, `db.cert-file`, `db.key-file`, `db.ca-cert-file`.
- There is **no built-in default DSN**: running the `db` source without a
  configured one (flag, env or config file) is a startup error. Copy the
  example config block above into `~/.config/llt/config.yaml` and fill in
  your host and TLS material.
- Precedence: flag > env > config file > default.
- `--next` only works once the upcoming epoch has actually started (the
  epoch_param row for E+1 must exist); use `koios`, `f2lb` or `node` for the
  early candidate nonce.

## Usage

```
Usage of llt:
      --all                       compute for all epochs
      --config string             YAML config file (default: ./llt.yaml or <user config dir>/llt/config.yaml, if present)
      --consensus string          Consensus mode: cpraos, tpraos, praos (config: consensus) (default "cpraos")
      --current                   compute for current epoch (default true)
      --data-source string        data source: f2lb, koios, db, or node (config: data-source) (default "f2lb")
      --db-ca-cert-file string    CA certificate for --data-source db (sslrootcert); env DB_CA_CERT_FILE; config db.ca-cert-file
      --db-cert-file string       client TLS certificate for --data-source db (sslcert); env DB_CERT_FILE; config db.cert-file
      --db-dsn string             Postgres DSN (keyword format) for --data-source db; env DB_DSN; config db.dsn
      --db-key-file string        client TLS key for --data-source db (sslkey); env DB_KEY_FILE; config db.key-file
      --epoch-no int              compute for a past epoch
      --f string                  Active slot coefficient f as a rational (e.g. 1/20 or 0.05; config: f) (default "1/20")
      --f2lb-url string           f2lb website API base URL for --data-source f2lb; env F2LB_API_URL; config f2lb.url (default "https://f2lb.bardels.me/api/v0")
      --next                      compute for next epoch
      --node-network string       network for --data-source node: mainnet, preprod, preview; env NODE_NETWORK; config node.network (default "mainnet")
      --node-socket string        cardano-node node-to-client socket for --data-source node; env NODE_SOCKET; config node.socket
      --only-nonce                just get nonce
      --parallel-factor int       concurrency = NumCPU * this (config: parallel-factor) (default 30)
      --pool-id-bech32 string     Pool id as bech32 (config: pool-id-bech32)
      --prev                      compute for previous epoch
      --tz string                 Time zone for the output (config: tz) (default "Local")
      --vrf-skey-cborhex string   VRF skey as CBOR hex
```

Epoch selection: `--current` (default), `--prev`, `--next`, `--all`
(prev+current+next), or `--epoch-no N` for any past epoch (Shelley onward —
epoch ≥ 208; Byron has no leader logs). `--next` needs the epoch to be far
enough along (slot 302,400+) for the candidate nonce to be computable.
Quirk (intentional): passing `--prev` or `--next` **without** `--all`
disables `--current`. `--only-nonce` prints just the nonce(s) and needs no
VRF key at all — handy for monitoring.

Examples:

```sh
# Current-epoch leader log for an F2LB pool — f2lb is the default source,
# no node involved, nothing to configure:
./llt --pool-id-bech32 pool1... --vrf-skey-cborhex 5840... --tz Europe/Rome

# Same via Koios instead of the website:
./llt --data-source koios --pool-id-bech32 pool1... --vrf-skey-cborhex 5840...

# The upcoming epoch, as soon as its candidate nonce exists:
./llt --next --pool-id-bech32 pool1... --vrf-skey-cborhex 5840...

# A past epoch, full history via the f2lb website (or koios):
./llt --epoch-no 560 --pool-id-bech32 pool1... --vrf-skey-cborhex 5840...

# Using a config file (your pool id + the db source with your TLS material
# in ~/.config/llt/config.yaml) — only the secret stays on the CLI:
./llt --config ~/.config/llt/config.yaml --vrf-skey-cborhex 5840...

# Just watch the nonces — no key, any source:
./llt --only-nonce --all
```

### Output

A few progress lines (`epoch:`, `eta0:`, `slots range:`), then a JSON summary:

```json
{
  "Epoch": 560,
  "PoolStake": "65599936811497",
  "TotalStake": "22086101194918576",
  "PoolStakeInADA": "65599936.811497",
  "Nonce": "e7e54690e4d7bd0e32f41f60dee4c6a0f5ded5d1513b1e36309fa7a19c1c00fb",
  "Consensus": "cpraos",
  "F": "1/20",
  "Ideal": 64.15612346530132,
  "Performance": 0.9819795305131457,
  "AssignedSlots": [
    {
      "Epoch": 560,
      "Slot": 156563134,
      "SlotInEpoch": 6334,
      "Time": "2025-05-24T23:30:25Z"
    }
  ]
}
```

- `PoolStake`/`TotalStake` are lovelace (`uint64` as JSON numbers); slots are
  absolute (`Slot`) and per-epoch (`SlotInEpoch`); `Time` is the wall-clock
  slot time in your `--tz`.
- `Ideal` = expected number of slots (`σ · f · 432000`);
  `Performance` = assigned / ideal. Both are informational only — the
  per-slot decisions are exact.

### Consensus modes (`--consensus`)

- `cpraos` *(default)* — Babbage and later: VRF input is
  `MkInputVrf(slot, η0)`.
- `tpraos` — Shelley…Alonzo: VRF input is `MkSeedTPraos(slot, η0, SeedL)`.
- `praos` — alias for `cpraos`.

Only use `tpraos` for pre-Babbage epochs; the VRF input shape differs.

## Build

Pure Go — no cgo, no libsodium, no `go generate` (that's all gone). Requires
Go ≥ 1.26 (the repo sets `GOTOOLCHAIN=auto`, so the right toolchain is
fetched automatically):

```
make            # build ./llt     (equivalent: go build -o llt .)
make test       # unit tests
make ci         # fmt-check + vet + test + build
make run ARGS="--help"
make clean
```

## Correctness & testing

- **E34 delegation:** the leader predicate (finite E34, floor division,
  `10^34` scale) and the VRF `Prove` come from `gouroboros/consensus` v0.220.4
  — the same primitive Dingo uses in production. `f` is an exact `*big.Rat`.
  No floating-point participates in any slot decision.
- **Cross-source parity, verified by full-JSON diffs:** `koios` == `db` for a
  past epoch and the current epoch; `node` == `db` == `koios` for the current
  epoch; `f2lb` == `koios` == `db` for the current epoch and `--all`.
- **Unit tests:** the `Prove` + `CheckVRFOutput` pipeline is asserted equal to
  gouroboros's one-shot `IsSlotLeaderFromComponentsWithMode`; every data
  source is tested against httptest fixtures (Koios, f2lb, the nonce HTTP
  endpoint), including 404/5xx error mappings; the slot sweep is fail-fast
  (a transient error aborts the run rather than silently dropping a slot).
- `run_tests.sh` is the CI-style wrapper, with opt-in live smoke tests driven
  by `SMOKE_EPOCH`, `SMOKE_POOL`, `SMOKE_VRF_SEED`, `SMOKE_DB=1`,
  `SMOKE_NODE_SOCKET`, etc.

## Development notes

Source layout: `main.go` (CLI + slot sweep), `datasource.go` (the
`DataSource` interface), `cardano.go` (koios), `f2lb.go` (f2lb website),
`node.go` (N2C local-state-query), `db.go` (cexplorer Postgres),
`timing.go` (slot↔epoch↔time math), `vrf.go` (VRF skey CBOR parsing), plus
`*_test.go`. See **AGENTS.md** for the full design rationale — including the
Koios v4 `order`-injection workaround and the history of why the E34 math
must never be reimplemented locally — before contributing.

Reference implementations this tool is validated against: `cncli` (Rust),
`cardano-node` (Haskell), and Dingo (Go, in production).

## License

GPLv3 — see [LICENSE](LICENSE).
