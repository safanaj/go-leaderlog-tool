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
| `main.go` | CLI flags, orchestration. `registerFlags` declares the flags, `parseFlags` parses them and resolves the config layer via `loadConfig` (`config.go`); `run()` (called by `main`, which maps errors to exit status 1 + stderr) drives everything through a `DataSource` built by `newDataSource` (`--data-source f2lb\|koios\|db\|node`, default `f2lb`). `checkSlotsInEpoch` builds one `LeaderEligibility` and, per slot, does `vrfInputForMode → signer.Prove → CheckVRFOutput` with a bounded worker pool; any slot-level error fails the whole run (first error wins) so a transient failure can never silently drop an assigned slot. Emits a JSON `leaderSummary` with `assignedSlots`, `Ideal`, `Performance`. The VRF signer is built lazily via `vrfSkeyHex`: exactly one of `--vrf-skey-cborhex`, the plaintext `--vrf-skey-file`, or the GPG-encrypted file (see `gpg.go`); conflicting sources fail fast before any network work. |
| `config.go` | The YAML config layer (viper): `configBindings` maps each configurable flag onto a config key + env var (precedence flag > env > config file > built-in default), `loadConfig` resolves them into the globals, `configFilePath` does discovery (`--config`, `./llt.yaml\|.yml`, `<user config dir>/llt/config.yaml\|.yml`). Path values (skey files, keyring, db TLS material, `--config`) go through `expandHomePath` **at the use site** (file opens, the db DSN, the command-mode argv — deliberately not in the bindings), so `~/…` resolves the same from flag, env or config: Go's os functions never expand `~`, and pgx/gpg open those paths themselves; `~user` stays literal. The pool id, the `vrf-skey.file` *reference* to a plaintext skey on disk, and the `vrf-skey.gpg.{file,key,keyring,command}` references to the *encrypted* skey are configurable (operators always query their own pool; file paths are references, not secrets); the skey *value* (`vrf-skey-cborhex`), the GPG passphrase and the epoch-selection flags are deliberately **not** — secret values and per-run choices stay on the CLI/env/terminal. |
| `gpg.go` | GPG-encrypted VRF skey: `vrfSkeyFromGpgFile` decrypts the file **in-process** with `ProtonMail/go-crypto` — no `gpg` binary, no os/exec (deliberate). Secret keyring binary or armored (default `~/.gnupg/secring.gpg`; GnuPG ≥ 2.1 users need a one-time `gpg --export-secret-keys` — or use the `agent` sentinel, which decrypts via the agent's PKDECRYPT without touching `ReadMessage`: see `gpgagentkeyring.go`/`gpgagentpkd.go`), key selection by id/fingerprint-prefix/identity substring (`gpgFilterEntities`), passphrase resolution env `LLT_GPG_PASSPHRASE` → gpg-agent (see `gpgagent.go`) → `/dev/tty` no-echo prompt. Mind the fork's `PromptFunction` contract: the prompt itself unlocks the candidate keys and MUST error when nothing unlocks, else `ReadMessage` loops. |
| `gpgagent.go` | Minimal **gpg-agent (Assuan) client, pure Go over the Unix socket** — no gpg binary, no os/exec, no agent spawning. `gpgAgentSocketCandidates`: `$GPG_AGENT_INFO` ("socket:pid:version") → `$GNUPGHOME`/`~/.gnupg` `S.gpg-agent` → `$XDG_RUNTIME_DIR/gnupg[/d.*/]S.gpg-agent` (GnuPG ≥ 2.1 relocates the socket and leaves NO copy in the homedir). When an agent answers it is THE passphrase source: `GET_PASSPHRASE --data --no-ask` probes its cache, a miss is asked via the agent's pinentry (`OPTION ttyname/ttytype/display` are passed so pinentry can reach the user), the agent caches the answer under `llt-vrf-skey:<keyid>`; a stale entry is `CLEAR_PASSPHRASE`d and re-asked once; cancel aborts (no tty double-prompt). For the agent-as-keyring path it also speaks `KEYINFO --list` (keygrips, type D only), `READKEY` (public sexp, no passphrase), `SETKEY` and the `PKDECRYPT` round (`cmdLoop` handles INQUIRE — the client answers `INQUIRE CIPHERTEXT` with `writeInquireData`, percent-escaped D lines chunked at 512 bytes, `cmdWithStatus` collects S lines, `assuanEscape` encodes command arguments, `pkdecrypt` collects the `S PADDING` status). Assuan specifics, all verified against a live throwaway gpg-agent 2.4.7 + scripted pinentry: GET_PASSPHRASE needs **four args** (the 1-arg form 400s with "IPC parameter error"), `--data` returns percent-escaped `D` lines (space and '+' literal, '%' as %25) while the default mode hex-encodes on the OK line, cache ids are **limited to 50 chars**, there is no PUT_PASSPHRASE (the ask populates the cache itself), and display args pass through undecoded (keep them single words). |
| `gpgagentkeyring.go` | **The gpg-agent as the secret keyring** (`--vrf-skey-gpg-keyring agent`, config `vrf-skey.gpg.keyring: agent`): the public-keyring half of the flow. The agent's sexps carry no creation time/key ids (a v4 fingerprint depends on ctime — gpg itself merges the agent's secrets into its *public* keyring), so llt reads `pubring.kbx`/`pubring.gpg` for the public keys — **with its own packet walk, NOT `openpgp.ReadKeyRing`**: that parser silently skips every key it cannot fully parse (unsupported primary version, unreadable signature, …) and a mixed keyring therefore parses to a subset with no diagnostic (that was the "no key matching" failure class); the walk (`gpgParseKeyBlocks`, `NextWithUnsupported` so skipped packets are surfaced) splits blocks at primary packets, records per block why a strict parser would reject it, and **salvages subkeys of unreadable-primary blocks** (a v3 primary still decrypts through its v4 subkey). **GnuPG ≥ 2.5 keyboxd homes** (keys in `public-keys-v1.db`, stub `pubring.kbx`): a one-time `gpg --export > ~/.gnupg/pubring.gpg` (public material only) is the supported bridge — the loader falls back to it when the keybox holds no OpenPGP blocks and the error tells the user exactly that. `gpgAgentResolveCandidates` matches the message's ESK key ids (`gpgEskKeyIds`, the raw walk in `gpgagentpkd.go`) plus `--vrf-skey-gpg-key` against the keyring and returns the candidates; the grip is found by `READKEY` public-point match in the caller. Failures self-diagnose: a keySpec that filters out the message's actual recipient, an ESK id no keyring key carries (both name the ids and the keyring contents), and a hidden recipient (`--throw-keyids`, ESK key id 0) is refused cleanly — the decrypt picks the key by ESK id, so trial decryption is impossible (same on the secring path). |
| `gpgcmd.go` | **The command keyring** (`--vrf-skey-gpg-keyring command`, config `vrf-skey.gpg.keyring: command`) — the ONE deliberate, opt-in os/exec in llt: `gpgCommandDecrypt` runs the configured command (`vrf-skey.gpg.command` / `--vrf-skey-gpg-command`, default `gpg --batch --quiet --decrypt`) with the encrypted file as its LAST argument, stdout must be the plaintext, stderr is surfaced in errors (gpg self-diagnoses there; a "cancel" in stderr maps to the same "the pinentry was canceled" shape as the agent path). No shell: the command is split with `strings.Fields` (document: no quoting; wrappers belong in a script). `resolveGpgKeyring` implements the four keyring modes: `agent`, `command`, a secring path, and unset = **auto agent → command → secring** (agent probed via `gpgAgentConnect`+Close, command via `exec.LookPath`; auto prints a one-line "gpg keyring: ..." note on stderr, mirroring "using config file"). keySpec is ignored (with a warning) in command mode — gpg picks its own key. |
| `gpgagentpkd.go` | **The PKDECRYPT message half of the agent-as-keyring path** — the agent performs the private-key operation itself (the `gpg -d` flow), the key never leaves the agent, and the unprotect lands in the agent's RAM cache (the pinentry fires at most once per agent lifetime). `gpgAgentDecryptMessage` resolves the candidates (`gpgagentkeyring.go`), walks the grips, and for each ESK↔candidate match runs one `PKDECRYPT` round: `gpgEncValSexp` builds g10's enc-val sexps (`(enc-val (rsa (a <m>)))`, `(enc-val (ecdh (s <m>)(e <point>)))`), then the g10 post-processing: `gpgRsaDecodeDEK` strips PKCS#1 v1.5 type-2 padding (the agent returns the RAW operation, leading zero MPI-stripped, left-padded back; `S PADDING 0` = a card already stripped it) and validates `[algo][key][sum16]`; `gpgEcdhDecodeDEK` extracts the shared x from the agent's point (`04‖X‖Y` NIST / `40‖X` legacy cv25519), derives the RFC 6637 KEK (`gpgEcdhKEK`, param = oid‖0x12‖kdf‖"Anonymous Sender    "‖fpr) and `aesKeyUnwrap`s the wrapped key (the three retry variants for the historical zero-stripping bugs, like go-crypto's ecdh.Decrypt). `gpgDecryptPayload` decrypts with go-crypto's own packet API (`SymmetricallyEncrypted`/`AEADEncrypted.Decrypt`, read to EOF + Close for the MDC/final tag), walks the decrypted packets for the literal data, and `gpgVerifyMessageSignatures` verifies embedded signatures against the public keyring (`PrepareVerify` + `NewCanonicalTextHash`, issuer by subpacket or one-pass key ids; an unknown signer warns, a failed check errors). `gpgAgentMessagePackets`/`gpgWalkPackets`/`readPacketHeader`/`parseEskBody` parse the raw message: the ESK ciphertext MPIs are unexported in go-crypto, and the encrypted-data packet offset feeds the payload reader. |
| `gpgkw.go` | RFC 3394 AES Key Wrap (`aesKeyWrap`/`aesKeyUnwrap`, stdlib only) — the unwrap an ECDH session key uses (`gpgagentpkd.go`, matching what g10 does after the agent returns the shared point; `aesKeyWrap` is tests-only). Pinned against the RFC §4.1 test vector; the unwrap applies the t-XOR to A **before** each AES decrypt (the inverse of the wrap order). |
| `gpgsexp.go` | Parser for GnuPG canonical S-expressions (`parseCanonicalSexp`) — the format `READKEY` returns and the `(enc-val ...)`/`(value ...)` sexps `PKDECRYPT` exchanges: length-governed atoms (`11:private-key` = atom "private-key"), `#hex#` and quoted forms accepted, trailing zero padding (make_canon_sexp_pad to a 64-bit multiple) ignored. `sexpNode` with `list`/`atom`/`findList`/`value` accessors. |
| `kbx.go` | Pure parser for the GnuPG keybox (`pubring.kbx`) — the *public* keyring of GnuPG ≥ 2.1, a blob format: `kbxKeyBlocks` extracts the embedded OpenPGP transferable public keys (the framing pinned from GnuPG 2.4.7 `kbx/` sources: blob lengths big-endian, type 2 = OpenPGP blob, key-block offset/length at blob+8/+12, trailing SHA-1 tolerated but not verified — GnuPG's own read path never checks it). Feeds `gpgagentkeyring.go`'s public-entity load. |
| `cardano.go` | `koiosDataSource`: the Koios (v4) data access + nonce/VRF-hex helpers. **See the koios gotchas below.** |
| `db.go` | `dbDataSource`: reads the inputs directly from a cexplorer (db-sync) Postgres DB over client-cert TLS (the verified SQL from PLAN.md §1). |
| `node.go` | `nodeSource`: a running cardano-node's N2C socket via gouroboros `localstatequery` (tip-derived: serves the current epoch + the three chain-dep-state nonces only; the Mark nonce is the Praos blend `blake2b_256(candidate ‖ lastEpochBlockNonce)`, not the raw `CandidateNonce`). |
| `f2lb.go` | `f2lbDataSource`: the f2lb website's db-backed `/api/v0` leaderlog endpoints + its node-backed `nonce.next` (see the data-source table). |
| `timing.go` | Pure slot↔epoch↔time math. Constants: `systemStartUnixEpoch=1506203091`, `EpochLength=432000`, `FirstShelleyEpoch=208`, `SlotInEpochForNextNonce=302400`. |
| `version.go` | `--version`: `versionString`/`resolveVersion` pick the version from the ldflags value the Makefile injects (`git describe --tags --always --dirty`, so the tag is the source of truth), else the embedded module version (a `go install mod@v0.1.0` build), else Go's vcs stamp (short hash, `-dirty`), else "unknown". The flag exits in `parseFlags` right after `flag.Parse` — deliberately *before* config resolution, so it answers even with a broken config. |
| `vrf.go` | `vrfSeedFromCborHex` — extracts the 32-byte VRF seed from the `-vrf-skey-cborhex` input (bare 32-byte, `0x5820` bytestring, `0x5840` 64-byte extended-key bytestring i.e. modern `VrfSigningKey_PraosVRF`, or `0x839820` 3-tuple). Pure-Go VRF (no cgo). Plus `cborHexFromSkeyBytes`: the decrypted-skey payload parser (cardano-cli JSON `cborHex` field or a raw CBOR-hex file) — also the parser behind the plaintext `--vrf-skey-file` source via `vrfSkeyFromFile`. |
| `main_test.go` | Unit tests: `parseRat`, `parseMode`, `vrfSeedFromCborHex`, the mode-aware VRF input, a parity test asserting the `Prove`+`CheckVRFOutput` pipeline agrees with `IsSlotLeaderFromComponentsWithMode`, and fail-fast tests for the slot sweep (injected `Prove` failure, pre-Shelley epoch rejection, clamped negative `-parallel-factor`). |
| `config_test.go` | Unit tests for the config layer: every key resolved from a YAML file, the flag > env > config > default precedence, per-run flags not configurable, `--config`/discovery errors and search order. |
| `gpgcmd_test.go` | Hermetic command-keyring tests: a fake decrypt command (a /bin/sh script — `cat "$1"`, a fixed-payload emitter, failure/cancel/silent scripts) covers the exec contract (argv = command + file as last argument, stdout = plaintext, stderr in errors, cancel mapping, the keySpec warning); `TestResolveGpgKeyring`/`TestVrfSkeyFromGpgFileAuto` pin the four modes and the auto chain end-to-end (agent observable via the fake agent's command log, command via a fixed payload, secring via GNUPGHOME) — the default command is pointed at a nonexistent path for the fallback cases since the test machine usually has gpg in PATH. |
| `gpg_test.go` | Hermetic GPG tests: all fixtures (keyrings, encrypted+signed messages) are generated in-process with the library itself — no `gpg` binary, no `GNUPGHOME`, no host keyring. Happy paths (binary/armored message & keyring, signed, JSON & raw-hex payload, unprotected key), key-spec selection (email, 0x+id, subkey id, fingerprint & prefix, case), failure modes (wrong passphrase, missing/unparseable keyring, plaintext-file refusal, missing cborHex). `TestGpgPassphraseResolution` pins the env→agent→tty order against the fake agent. `TestGpgFixtureGenerator` (opt-in via `LLT_GPG_FIXTURE_DIR`, passphrase via `LLT_GPG_FIXTURE_PASSPHRASE`) writes a fixture for manual end-to-end runs; interop with the real `gpg` binary was verified manually with throwaway keys in an isolated `GNUPGHOME` (output byte-identical to the `--vrf-skey-cborhex` path). |
| `gpgagent_test.go` | Hermetic gpg-agent tests: `startFakeGpgAgent` is a Go server speaking Assuan on a Unix socket (greeting, per-command responses, command log for assertions) — a real agent on the test machine is never touched (`useFakeAgent` overrides the socket resolver). Pins the socket-candidate order (GPG_AGENT_INFO parsing, dedup), D-line percent-decoding, the GET_PASSPHRASE shape, dead-socket skipping, garbage-greeting rejection, INQUIRE refusal (no hang), and cache miss/hit/stale/cancel behaviors. |
| `gpgagentkeyring_test.go` | Hermetic agent-as-keyring tests: the fake agent drives the **real PKDECRYPT protocol** (`S INQUIRE_MAXLEN`, `INQUIRE CIPHERTEXT`, the client's D lines/END, `D (value ...)`) and *performs the private-key operation itself* with the test key (raw RSA `m^d mod n`, P-256 `ScalarMult`; `fakeAgentPkdecryptValue`), so the full wire shape is exercised; the public keyring is a synthetic `pubring.kbx` (kbx_test.go builders) and the message comes from gpg_test.go's helpers — the ECDH shape (ECDSA primary + ECDH subkey) is the realistic one. Happy paths (ECDH, RSA, signed message — signature verified against the keyring —, armored, chunked INQUIRE answer, keySpec by identity and key id), failures (no agent, no pubring, decoy grip, empty KEYINFO, cancel, wrong-key answer), the ESK peek, the RSA DEK post-processing unit (`gpgRsaDecodeDEK`), `assuanEscape`. |
| `gpgkw_test.go` / `gpgsexp_test.go` | RFC 3394 §4.1 vector + roundtrips/tampering; sexp vectors incl. raw-length atoms, hex/quoted atoms, padding and malformed inputs. |
| `kbx_test.go` | Synthetic-keybox hermetic tests (blob framing v1/v2, X.509/empty blobs skipped, stale checksums tolerated, trailing padding, corruption) + `TestKbxInteropRealGpg` (opt-in `KBX_INTEROP=1`): two throwaway keys in an isolated `GNUPGHOME`, extracted and parsed back — never the host keyring. |
| `cardano_test.go` | Unit tests for `eta0FromHTTP` (httptest server: 200 trim, 404 → "not yet", 5xx/transport/timeout → error, never a panic). |
| `f2lb_test.go` | Unit tests for the f2lb data source against an httptest fixture of the website's `/api/v0` leaderlog endpoints (happy paths, 404/503 mappings — see the website's error contract in `f2lb.go` — nonce.next 404 → `""`, malformed JSON / bad stake strings, URL validation, constructor ping failure). |
| `koios_test.go` | End-to-end tests of `koiosDataSource` against an httptest Koios fixture (raw epoch reads, typed pool reads, the `koiosURL` override → client-option mapping, `parseNetwork`). |
| `node_test.go` | Hermetic `DataSource` tests for the node source over a pre-fired tip snapshot (current epoch served in full, E-1 nonce-only with zero stake, the loud tip-derived error, Set-only stake snapshots so Go/Mark stay absent, unknown/malformed-pool diagnostics), the next-nonce blend golden values (recorded live at epoch 670 and cross-validated), and the opt-in live `TestNodeProbe` (`NODE_PROBE=1`). |
| `db_test.go` | `checkDBCerts` TLS-material validation + `newDataSource` selection errors incl. the missing-DSN startup error (no live DB needed). |

`go build ./...` ignores `unused/` (its nested `test_rs` has its own `go.mod`).

## Build / test / run

The build stamps the git-derived version into the binary
(`VERSION ?= $(shell git describe --tags --always --dirty)`; release tags
like `v0.1.0` are the version source — `llt --version` prints it, see
`version.go`). **Tag releases as `vX.Y.Z`** — the `v` plus *three* numeric
components is what the Go module system resolves: `go run`/`go install`/
`go get` of `github.com/safanaj/go-leaderlog-tool@version` (and `@latest`)
ignore tags like `0.1` (no `v`) or `v0.1` (two parts) entirely and fall
back to a HEAD pseudo-version (`v0.0.0-<date>-<hash>`); `git describe` is
the only consumer that accepts any tag shape. The module path in `go.mod`
must also equal the repo's URL path (it does:
`github.com/safanaj/go-leaderlog-tool`). Toolchain: **Go ≥ 1.26.11** is required (gouroboros v0.220.4). The repo sets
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
Koios, db, f2lb, node, and their parity diffs — koios↔db and koios↔f2lb for a
`SMOKE_EPOCH` epoch, node↔db at the current epoch). Env knobs: `SMOKE_EPOCH`,
`SMOKE_POOL`, `SMOKE_VRF_SEED`, `KOIOS_API_URL`, `SMOKE_DB=1` +
`SMOKE_DB_{CERT,KEY,CA}` (+ optional `SMOKE_DB_DSN`, `SMOKE_DB_EPOCH`),
`SMOKE_NODE_SOCKET` (with `SMOKE_DB=1` also diffs the node↔db current-epoch
parity — nonce-only, or full summaries with `SMOKE_POOL`+`SMOKE_VRF_SEED`),
`SMOKE_F2LB=1`.

CLI flags (see `llt -h`): `-version`, `-vrf-skey-cborhex`, `-vrf-skey-file` (plaintext
skey file on disk), `-vrf-skey-gpg-file` /
`-vrf-skey-gpg-key` / `-vrf-skey-gpg-keyring` / `-vrf-skey-gpg-command`
(the GPG-encrypted skey; the three sources are mutually exclusive),
`-pool-id-bech32`, `-f`
(rational, default `1/20`), `-consensus` (`cpraos|tpraos|praos`, default
`cpraos`), `-epoch-no`, `-all|-prev|-current|-next`, `-only-nonce`,
`-parallel-factor`, `-tz`, `-data-source` (default `f2lb`), `-config`, and
the data-source flags above (`-db-*`, `-node-*`, `-f2lb-url`). The
configurable ones resolve flag > env > config file > default (`config.go`):
YAML keys `pool-id-bech32`, `vrf-skey.file` (plaintext skey path),
`vrf-skey.gpg.{file,key,keyring,command}`, `data-source`, `tz`,
`consensus`, `f`, `parallel-factor`,
`db.{dsn,cert-file,key-file,ca-cert-file}`, `node.{socket,network}`,
`f2lb.url`, `koios.url`; config discovery `--config`, `./llt.yaml|.yml`,
`<user config dir>/llt/config.yaml|.yml`. The skey *value*
(`-vrf-skey-cborhex`), the GPG passphrase (`LLT_GPG_PASSPHRASE` env or
terminal prompt only) and epoch selection are CLI-only by design (the pool
id and the skey *file paths* — plaintext or encrypted — are configurable
references).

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
JSON diffs, 2026-11-29 — against the deployed website the same day). The
node↔db current-epoch parity is re-runnable on demand: `SMOKE_NODE_SOCKET=…
SMOKE_DB=1 … ./run_tests.sh` (nonce-only, or full summaries with
`SMOKE_POOL`/`SMOKE_VRF_SEED`).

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
- `github.com/ProtonMail/go-crypto` (openpgp) — in-process decryption of the
  GPG-encrypted VRF skey (`gpg.go`): the maintained fork of `x/crypto/openpgp`.
  Deliberately **no os/exec, no `gpg` binary**; the gpg-agent is used, but
  only via its Assuan socket spoken directly in Go (`gpgagent.go`). Two
  quirks to respect: the `PromptFunction` contract (the prompt unlocks the
  keys itself; see `gpg.go`) and `EntityList`/`Entity` APIs living in
  `keys.go` (no entity.go). `SerializePrivate` re-signs self-signatures and
  panics on passphrase-protected keys — use `SerializePrivateWithoutSigning`
  when
  writing protected fixtures (gpg_test.go).
- `golang.org/x/term` — the no-echo passphrase prompt on `/dev/tty` (`gpg.go`).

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
6. **GPG source material** (see `gpg.go`): GnuPG ≥ 2.1 no longer maintains
   `secring.gpg` — the key must be exported once in classic transferable-secret-key
   format (`gpg --export-secret-keys 0xKEYID > ~/.gnupg/secring.gpg`, the export
   stays passphrase-protected). Don't try to parse `private-keys-v1.d/`. And keep
   the ProtonMail `PromptFunction` contract: the prompt must unlock the candidate
   keys itself and must error when nothing unlocks, or `ReadMessage` loops.
7. **gpg-agent Assuan quirks** (see `gpgagent.go`; all pinned against a live
   agent, don't trust the docs): `GET_PASSPHRASE` takes exactly four args and
   returns percent-escaped `D` lines under `--data` (plain hex on the OK line
   otherwise — we use `--data`); cache ids are rejected above 50 chars (hence
   the keyid, not the fingerprint); there is no PUT_PASSPHRASE; `$GPG_AGENT_INFO`
   from the session may point at a socket GnuPG ≥ 2.1 relocated to
   `$XDG_RUNTIME_DIR/gnupg/d.*/` (probe both, and don't just stat the path:
   a stale socket file dials into nothing, so `gpgAgentConnect` treats a
   failed handshake as absent). Pinentry display strings pass through
   undecoded — keep them single words.
8. **Agent-as-keyring protocol** (see `gpgagentkeyring.go` +
   `gpgagentpkd.go` + `gpgagent.go`; all live-verified against gpg-agent
   2.4.7): the flow is `KEYINFO --list` (grips of private-keys-v1.d keys;
   type C = card, skip for matching) → `READKEY <grip>` (public sexp, never
   prompts) → `SETKEY <grip>` → `SETKEYDESC <esc>` (consumed per command —
   re-send before each `PKDECRYPT`; escape `%`→%25, space→`+`, LF→%0A) →
   `PKDECRYPT`: the agent answers `S INQUIRE_MAXLEN 4096` then
   `INQUIRE CIPHERTEXT`, the client sends the `(enc-val ...)` sexp as
   percent-escaped D lines (only `%`/CR/LF escaped — spaces and `+` stay
   literal — chunked well under the 1002-byte line limit) + `END`; the
   agent may send `S PADDING <n>` (0 = a card already stripped the PKCS#1
   padding; -1/absent = llt does the unpadding) and answers with D lines
   carrying `(value <bytes>)` (RSA: the RAW operation — the PKCS#1 frame
   with the leading zero MPI-stripped, left-pad to the modulus size when
   unpadding; ECDH: the shared point `04‖X‖Y`/`40‖X`); a canceled pinentry
   is an ERR containing "cancel". The agent's sexps carry **no creation
   time and no key ids** — a v4 fingerprint depends on ctime, so the match
   must go through the *public* keyring (`pubring.kbx`, `kbx.go`). The
   PKDECRYPT unprotect **is cached in the agent's RAM** (unlike the old
   `EXPORT_KEY` path, `CACHE_MODE_IGNORE`): the pinentry fires at most once
   per agent lifetime — the same silence `gpg -d` enjoys. A scripted
   pinentry must be a proper Assuan *server*: greeting line first, and
   `GETPIN` answered with `D <pin>` **plus a trailing `OK`** (the D line
   alone deadlocks the agent).
9. **The command keyring is opt-in os/exec** (see `gpgcmd.go`): the whole
   GPG feature was built "no gpg binary, no os/exec", and that stays true
   for every built-in path (secring, agent); `keyring: command` and the
   auto chain's middle step are the only exceptions, by explicit user
   choice. Don't grow exec past that one command invocation — the
   contract (argv = command fields + file path, stdout = plaintext, no
   shell, no timeout because pinentry waits for the user like the agent
   path does) is deliberately minimal.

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
  The hard-coded internal-host default DSN was removed (it also made the
  `DB_DSN` env dead: the non-empty flag default always won) — the DSN now
  comes from flag/env/config and is a startup error if absent. The pool id
  became configurable too (`pool-id-bech32`) — operators always query their
  own pool; the VRF skey and epoch selection remain CLI-only. `pflag` was kept
  (no cobra); viper binds the existing flags. Parity re-verified after the
  switch (koios == f2lb, full JSON diff, epoch 560).
- **GPG-encrypted VRF skey support** (2026-11): `--vrf-skey-gpg-file` (+
  `--vrf-skey-gpg-key`/`--vrf-skey-gpg-keyring`) decrypts the encrypted skey in
  the same process via `ProtonMail/go-crypto` — **no `gpg` binary, no
  os/exec** (an explicit design constraint for this feature, so the tool runs
  anywhere without a gpg install). The
  decrypted payload (cardano-cli skey JSON or raw CBOR hex, `vrf.go`
  `cborHexFromSkeyBytes`) feeds the same `vrfSeedFromCborHex` path, so the
  consensus core is untouched. The `vrf-skey.{file,key,keyring}` *references*
  are config keys (the encrypted file is safe to reference) while the
  passphrase is env (`LLT_GPG_PASSPHRASE`), a reachable **gpg-agent**
  (`gpgagent.go`), or a `/dev/tty` prompt, never the
  config file. GnuPG ≥ 2.1 users export a classic secring once
  (`gpg --export-secret-keys`; modern private-keys-v1.d/ is unparsable by
  OpenPGP libraries). Verified: hermetic in-process fixtures + real-`gpg`
  interop with throwaway keys (binary/armored, signed+encrypted, protected
  keyring; email/id/0x-id/subkey-id/fingerprint selection) — output
  byte-identical to the `--vrf-skey-cborhex` path (epoch 560, f2lb).
- **gpg-agent passphrase integration** (2026-11): when a gpg-agent is
  reachable it becomes the passphrase source — cache probe (`--no-ask`, no
  prompt at all within the agent's TTL) then its pinentry (which the agent
  caches under `llt-vrf-skey:<keyid>`, cleared and re-asked once if stale);
  a cancel aborts without falling back to the tty prompt; only with no
  reachable agent does llt prompt on `/dev/tty`. Socket discovery:
  `$GPG_AGENT_INFO` first (the user's export, e.g.
  `/run/user/1000/gnupg/S.gpg-agent:0:1`), then homedir and relocated
  runtime-dir sockets. Still **zero os/exec**: the Assuan protocol is spoken
  with `net.Dial` in-process. The protocol details (four-arg GET_PASSPHRASE,
  `--data` D lines, 50-char cache-id limit, no PUT_PASSPHRASE, relocated
  sockets) were pinned against a live throwaway gpg-agent 2.4.7 with a
  scripted pinentry, and the full flow (ask → cache hit on the next run →
  cancel → glob discovery without GPG_AGENT_INFO) was verified end-to-end
  against that agent with the llt binary — output byte-identical to the
  `--vrf-skey-cborhex` path.
- **The gpg-agent as the secret keyring** (2026-11): `--vrf-skey-gpg-keyring
  agent` (config `vrf-skey.keyring: agent`) removes the one-time
  `gpg --export-secret-keys` step — the secret key itself comes from the
  running agent via `KEYWRAP_KEY`/`KEYINFO`/`READKEY`/`SETKEYDESC`+
  `EXPORT_KEY`, RFC 3394-unwrapped (`gpgkw.go`) and parsed as a canonical
  S-expression (`gpgsexp.go`). Because the agent exposes no ctime/key ids
  (and neither does `EXPORT_KEY --openpgp`), the key-id match goes through
  the public keyring: `kbx.go` parses `pubring.kbx` (framing pinned from
  GnuPG 2.4.7 `kbx/` sources, SHA-1 trailer tolerated), the ESK key ids and
  `--vrf-skey-gpg-key` select the entity, the grip is found by `READKEY`
  public-point match, and the secret-key packet is reassembled from the kbx
  entity's own `SerializeForHash` body plus the agent's secret MPIs —
  `packet.Read` then validates (ECDH parse checks d against the point). All
  still **zero os/exec**. Hermetic tests (fake agent + synthetic kbx,
  ECDH/RSA shapes) + live verification against a throwaway gpg-agent 2.4.7
  with a scripted pinentry (ECDH nistp256 subkey + RSA, protected keys):
  agent == secring == cborhex byte-identical (epoch 560, f2lb), cancel path
  clean, glob socket discovery works. Live-tested pinentry gotcha: a
  scripted pinentry must end every transaction with a status line — `GETPIN`
  answers `D <pin>` **plus** `OK`, or the agent deadlocks. The secring path
  is untouched and keeps its TTL-silent passphrase behavior; the agent
  path's pinentry fired once per run (`CACHE_MODE_IGNORE`) — until the
  PKDECRYPT rework below made it once per agent lifetime.
- **Agent-as-keyring switched to PKDECRYPT** (2026-12): the agent path used
  to EXPORT_KEY the secret out of the agent (RFC 3394-unwrapped, reassembled
  into a secret-key packet) — per-operation consent, so the pinentry fired
  every run. It now speaks the agent's `PKDECRYPT` instead (what `gpg -d`
  uses): the agent performs the private-key operation itself, the secret key
  never leaves the agent, and the unprotect lands in the agent's RAM cache —
  the pinentry fires at most once per agent lifetime. llt replicates g10's
  post-processing on the agent's answer (RSA PKCS#1 type-2 unpadding and the
  `[algo][key][sum16]` validation; the ECDH shared point → RFC 6637 KDF →
  RFC 3394 unwrap, including the three retry variants for the historical
  zero-stripping bugs) and the payload decryption/verification with
  go-crypto's own packet API (`SymmetricallyEncrypted`/`AADEncrypted.Decrypt`
  + a manual packet walk for the literal data and embedded signatures —
  `ReadMessage` cannot be used because its API assumes it decrypts the ESK
  itself; the ESK ciphertext MPIs are unexported anyway, so the raw message
  is parsed by a own packet walk). `KEYWRAP_KEY`/`EXPORT_KEY` are gone from
  `gpgagent.go`; `gpgagentkeyring.go` keeps the public-keyring half
  (candidate resolution, keyboxd bridge, diagnostics), the decrypt half
  lives in `gpgagentpkd.go`. Live-verified against a throwaway gpg-agent
  2.4.7 with a scripted, counting pinentry (ECDH nistp256 + RSA, a
  passphrase-protected key): agent == `gpg -d` payload == `--vrf-skey-cborhex`
  full-JSON, prompt #1 on first use, **zero prompts** on the next runs (RAM
  cache; one more after an agent restart), keySpec + armored + cancel
  ("the pinentry was canceled: ERR 83886179") all clean. Lab gotcha
  recorded: if the lab agent is dead, llt's socket-candidate order falls
  through to the *real* agent (`$XDG_RUNTIME_DIR/gnupg/d.*/S.gpg-agent`) —
  start the throwaway agent explicitly before the run.
- **The command keyring + auto-resolving default** (2026-12): a fourth
  keyring mode, `keyring: command` (`vrf-skey.gpg.command`, default
  `gpg --batch --quiet --decrypt`): llt runs the command with the
  encrypted file as its last argument and reads the plaintext from
  stdout — the one deliberate opt-in os/exec in the tool (built-in
  paths stay pure Go). The real gpg then handles keyboxd homes (no
  pubring.gpg bridge), smartcards and every algorithm natively. An
  *unset* keyring stopped meaning "the default secring" and became an
  auto chain instead: the running gpg-agent, else the command binary,
  else the conventional secring — desktops get the pure-Go agent path
  with zero configuration, exec only happens when there is no agent.
  keySpec is ignored by command mode (warned); the resolved auto mode
  is printed on stderr like "using config file".
- **Plaintext skey file + config stanza reshaped** (2026-12):
  `--vrf-skey-file` / config `vrf-skey.file` reads a *plaintext* skey
  from disk (cardano-cli JSON or raw CBOR hex, via the same
  `cborHexFromSkeyBytes` parser the GPG path uses after decryption);
  the three sources (cborhex / file / gpg file) are mutually
  exclusive, checked at startup. The GPG keys moved under
  `vrf-skey.gpg.{file,key,keyring,command}` to make room — done while
  unpublished, so no compat shim. The skey *value* remains CLI-only;
  file *paths* (plaintext or encrypted) are config-referable, a
  deliberate softening of the earlier "no plaintext in config" rule:
  a path is a reference like the encrypted one, permissions are the
  user's file hygiene.
- **`--version` flag** (2026-12): prints `llt <version>` and exits 0 before
  any config resolution (a broken config must not hide the version). The
  version comes from the Makefile's ldflags injection (`git describe` —
  `v0.1.0` on the tagged release, `v0.1.0-N-g<hash>` after, short hash
  before any tag), else the module version Go embeds for `go install
  mod@vX.Y.Z` builds, else the vcs stamp a plain `go build` records. Tag
  releases as `vX.Y.Z` — full three-component tags are mandatory for module
  resolution (see "Build / test / run"); local tags are NOT seen by plain
  `go build` — only `make` (or `go install @version`) turns the tag into
  the printed value.
- **Repo renamed to `github.com/safanaj/go-leaderlog-tool` + tag `v0.1.0`**
  (2026-12): the repo briefly lived as `go-leaderlog-tool-experiment`, which
  broke `go run`-by-path — a module's name is what its `go.mod` *declares*,
  Go fetches by that path and refuses on mismatch, and github.com has no
  alias mechanism; renaming the repo to match `go.mod` was the zero-code fix
  (GitHub redirects the old name). The first release tag `v0.1` was then
  invisible to module resolution (versions need `vX.Y.Z`, see "Build /
  test / run") and was re-tagged `v0.1.0`. Verified end-to-end:
  `go run github.com/safanaj/go-leaderlog-tool@v0.1.0 --version`. The
  pseudo-versions the proxy cached along the way (under both repo names)
  are immutable-but-harmless; a *valid* published tag must never be moved —
  proxy.golang.org and the checksum db freeze it forever (cut a higher one
  instead).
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
- **Node-source unit tests + automated node↔db parity smoke** (2026-12): the
  node source's `DataSource` behavior is pinned hermetically in `node_test.go`
  (a pre-fired `sync.Once` tip snapshot: current epoch served in full, E-1
  nonce-only, the loud tip-derived error, Set-only stake snapshots so Go/Mark
  stay absent, unknown/malformed-pool diagnostics — no socket needed), and
  the manually-verified node==db current-epoch parity became an opt-in smoke
  in `run_tests.sh`: `SMOKE_NODE_SOCKET` + `SMOKE_DB=1` diffs the nonce only,
  or the full leader summaries with `SMOKE_POOL`+`SMOKE_VRF_SEED`. While
  there, the smoke's parity output captures got `|| true` — under `set -e` a
  failing capture used to abort the whole script instead of showing the diff
  (the failure the parity exists to report).

## `unused/` (gitignored; ~1.5 GB, not part of the build)

Old trace logs (`*.trace.log`), the old cgo `go-leaderlog-tool` binary, the old
`test_rs/` experiments (a Rust `bigdecimal` harness `ll_test_rs` and an old Go
`shopspring/decimal` harness `ll_test_go`, plus a `pallas-math` stub
`ll_test_rs_new`), and stray `*.json` artifacts. Kept for reference; safe to
delete if you want a leaner clone.

## Reference repos (clone/checkout locations, if available)

- `gouroboros` (E34 + VRF, the authority we follow):
  `$GOMODCACHE/github.com/blinklabs-io/gouroboros@v0.220.4/`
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
