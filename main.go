package main

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	ouroboros "github.com/blinklabs-io/gouroboros"
	consensus "github.com/blinklabs-io/gouroboros/consensus"
	"github.com/blinklabs-io/gouroboros/vrf"
	flag "github.com/spf13/pflag"
)

var (
	vrfSKeyCborHex, poolIdBech32, tz     string
	vrfSkeyFile, vrfSkeyGpgFile          string
	vrfSkeyGpgKeySpec                    string
	vrfSkeyGpgKeyring, vrfSkeyGpgCommand string
	onlyNonce, all, prev, current, next  bool
	versionRequested                     bool
	parallelFactor, epochNo              int
	consensusModeStr                     string
	fStr                                 string

	dataSourceStr                string
	configFile                   string
	dbDSN, dbCertFile, dbKeyFile string
	dbCACertFile                 string
	nodeSocket, nodeNetwork      string
	f2lbURL, koiosURL            string

	tzLoc *time.Location
)

// registerFlags declares every flag on fs (the global flag set in main,
// a fresh one in tests). The data-source access flags are resolved through
// the config layer (flag > env > config file > default) by loadConfig; the
// per-run flags and the key/pool identity are CLI-only.
func registerFlags(fs *flag.FlagSet) {
	fs.StringVar(&vrfSKeyCborHex, "vrf-skey-cborhex", "", "VRF skey as CBOR hex (or use --vrf-skey-file / --vrf-skey-gpg-file)")
	fs.StringVar(&vrfSkeyFile, "vrf-skey-file", "", "VRF skey file in clear on disk: a cardano-cli skey JSON (cborHex field) or raw CBOR hex (config: vrf-skey.file)")
	fs.StringVar(&vrfSkeyGpgFile, "vrf-skey-gpg-file", "", "GPG-encrypted VRF skey file (config: vrf-skey.gpg.file); alternative to --vrf-skey-cborhex and --vrf-skey-file")
	fs.StringVar(&vrfSkeyGpgKeySpec, "vrf-skey-gpg-key", "", "private key to use: key id, fingerprint or identity substring (config: vrf-skey.gpg.key)")
	fs.StringVar(&vrfSkeyGpgKeyring, "vrf-skey-gpg-keyring", "", "GPG secret keyring: a secring file, 'agent' (the running gpg-agent decrypts via its PKDECRYPT), or 'command' (run --vrf-skey-gpg-command); unset auto-resolves agent → command → the default secring (config: vrf-skey.gpg.keyring)")
	fs.StringVar(&vrfSkeyGpgCommand, "vrf-skey-gpg-command", "", "command that decrypts --vrf-skey-gpg-file when the keyring is 'command': the encrypted file is passed as the last argument, the plaintext must go to stdout (config: vrf-skey.gpg.command; default: 'gpg --batch --quiet --decrypt')")
	fs.StringVar(&poolIdBech32, "pool-id-bech32", "", "Pool id as bech32 (config: pool-id-bech32)")
	fs.StringVar(&tz, "tz", "Local", "Time zone for the output (config: tz)")
	fs.StringVar(&consensusModeStr, "consensus", "cpraos", "Consensus mode: cpraos, tpraos, praos (config: consensus)")
	fs.StringVar(&fStr, "f", "1/20", "Active slot coefficient f as a rational (e.g. 1/20 or 0.05; config: f)")
	fs.BoolVar(&versionRequested, "version", false, "print the version and exit")
	fs.BoolVar(&onlyNonce, "only-nonce", false, "just get nonce")
	fs.BoolVar(&all, "all", false, "compute for all epochs")
	fs.BoolVar(&prev, "prev", false, "compute for previous epoch")
	fs.BoolVar(&current, "current", true, "compute for current epoch")
	fs.BoolVar(&next, "next", false, "compute for next epoch")
	fs.IntVar(&parallelFactor, "parallel-factor", 30, "concurrency = NumCPU * this (config: parallel-factor)")
	fs.IntVar(&epochNo, "epoch-no", 0, "compute for a past epoch")

	fs.StringVar(&dataSourceStr, "data-source", "f2lb", "data source: f2lb, koios, db, or node (config: data-source)")
	fs.StringVar(&configFile, "config", "", "YAML config file (default: ./llt.yaml or <user config dir>/llt/config.yaml, if present)")
	fs.StringVar(&dbDSN, "db-dsn", "", "Postgres DSN (keyword format) for --data-source db; env DB_DSN; config db.dsn")
	fs.StringVar(&dbCertFile, "db-cert-file", "", "client TLS certificate for --data-source db (sslcert); env DB_CERT_FILE; config db.cert-file")
	fs.StringVar(&dbKeyFile, "db-key-file", "", "client TLS key for --data-source db (sslkey); env DB_KEY_FILE; config db.key-file")
	fs.StringVar(&dbCACertFile, "db-ca-cert-file", "", "CA certificate for --data-source db (sslrootcert); env DB_CA_CERT_FILE; config db.ca-cert-file")
	fs.StringVar(&nodeSocket, "node-socket", "", "cardano-node node-to-client socket for --data-source node; env NODE_SOCKET; config node.socket")
	fs.StringVar(&nodeNetwork, "node-network", "mainnet", "network for --data-source node: mainnet, preprod, preview; env NODE_NETWORK; config node.network")
	fs.StringVar(&f2lbURL, "f2lb-url", "https://f2lb.bardels.me/api/v0", "f2lb website API base URL for --data-source f2lb; env F2LB_API_URL; config f2lb.url")
}

// parseFlags declares the global flag set, parses the command line, then
// resolves the configuration layer (flag > env > config file > default) in
// loadConfig (config.go). A config problem is a startup error: the process
// exits non-zero, like any other flag failure.
func parseFlags() {
	registerFlags(flag.CommandLine)
	flag.Parse()
	// --version answers before any config resolution: it must work even when
	// the config file is broken or absent.
	if versionRequested {
		fmt.Println("llt", versionString())
		os.Exit(0)
	}
	if err := loadConfig(flag.CommandLine); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
	if (next || prev) && !all {
		current = false
	}
}

// newDataSource builds the DataSource selected by --data-source (default:
// f2lb).
func newDataSource(ctx context.Context) (DataSource, error) {
	switch strings.ToLower(strings.TrimSpace(dataSourceStr)) {
	case "", "f2lb":
		return NewF2lbDataSource(ctx, f2lbURL)
	case "koios":
		return NewKoiosDataSource(ctx)
	case "db", "postgres":
		return NewDBDataSource(ctx, &dbConfig{
			DSN:    dbDSN,
			Cert:   dbCertFile,
			Key:    dbKeyFile,
			CACert: dbCACertFile,
		})
	case "node":
		network, err := parseNetwork(nodeNetwork)
		if err != nil {
			return nil, err
		}
		if nodeSocket == "" {
			return nil, fmt.Errorf("-node-socket is required for -data-source node")
		}
		return NewNodeDataSource(ctx, nodeSocket, network)
	default:
		return nil, fmt.Errorf("unknown --data-source %q (want f2lb, koios, db, or node)", dataSourceStr)
	}
}

// parseNetwork maps the -node-network flag to a gouroboros network. The
// legacy "testnet" name maps to preprod (the classic testnet is retired and
// not defined by gouroboros).
func parseNetwork(s string) (ouroboros.Network, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "mainnet":
		return ouroboros.NetworkCardanoMainnet, nil
	case "preprod", "preproduction", "testnet":
		return ouroboros.NetworkCardanoPreprod, nil
	case "preview":
		return ouroboros.NetworkCardanoPreview, nil
	default:
		return ouroboros.Network{}, fmt.Errorf("unknown -node-network %q (want mainnet, preprod, or preview)", s)
	}
}

// parseMode maps the -consensus flag to gouroboros's ConsensusMode. "praos"
// and "cpraos" both mean the current (Babbage+) CPraos protocol; "tpraos"
// means the transitional Shelley-Alonzo protocol.
func parseMode(s string) (consensus.ConsensusMode, error) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "praos", "cpraos", "cpbraos":
		return consensus.ConsensusModeCPraos, nil
	case "tpraos", "tpbraos":
		return consensus.ConsensusModeTPraos, nil
	default:
		return 0, fmt.Errorf("unknown consensus mode %q", s)
	}
}

// parseRat parses an active slot coefficient. Accepts "num/den" fraction form
// (e.g. "1/20") or a decimal string (e.g. "0.05"). The exact rational is used
// so the E34 predicate matches cardano-node.
func parseRat(s string) (*big.Rat, error) {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '/'); i > 0 {
		num, ok1 := new(big.Int).SetString(strings.TrimSpace(s[:i]), 10)
		den, ok2 := new(big.Int).SetString(strings.TrimSpace(s[i+1:]), 10)
		if !ok1 || !ok2 || den.Sign() == 0 {
			return nil, fmt.Errorf("invalid fraction %q", s)
		}
		return new(big.Rat).SetFrac(num, den), nil
	}
	r := new(big.Rat)
	if _, ok := r.SetString(s); !ok {
		return nil, fmt.Errorf("invalid rational %q", s)
	}
	return r, nil
}

type assignedSlot struct {
	Epoch, Slot, SlotInEpoch int
	Time                     string
}

type leaderSummary struct {
	Epoch          int
	PoolStake      string
	TotalStake     string
	PoolStakeInADA string
	Nonce          string
	Consensus      string
	F              string
	Ideal          float64
	Performance    float64
	AssignedSlots  []*assignedSlot
}

// checkSlotsInEpoch evaluates the PRAOS leader predicate for every slot of the
// epoch using gouroboros's finite E34 predicate (matching cardano-node), the
// same primitive Dingo's node uses.
//
// Any failure while evaluating a slot (VRF input, prove, eligibility check)
// aborts the sweep and is returned: a transient error must never silently
// drop an assigned slot from the log.
func checkSlotsInEpoch(
	e, firstSlot int,
	poolStake, totalStake uint64,
	nonce string,
	f *big.Rat,
	mode consensus.ConsensusMode,
	vrfSigner consensus.VRFSigner,
) error {
	if firstSlot < int(FirstShelleySlot) {
		return fmt.Errorf("epoch %d is pre-Shelley; leader logs start at epoch %d", e, FirstShelleyEpoch)
	}
	if totalStake == 0 {
		// A zero total stake would silently produce an empty leader log (the
		// E34 predicate never fires); it means the data source could not serve
		// the epoch's stake (e.g. the tip-derived node source for a past epoch).
		return fmt.Errorf("total active stake for epoch %d is zero — the data source returned no stake; refusing to compute a necessarily-empty leader log", e)
	}
	nb, err := nonceBytes(nonce)
	if err != nil {
		return err
	}
	nonceB := nb[:]

	elig, err := consensus.NewLeaderEligibility(poolStake, totalStake, f, mode)
	if err != nil {
		return fmt.Errorf("preparing leader eligibility: %w", err)
	}

	concurrency := runtime.NumCPU() * parallelFactor
	if concurrency < 1 {
		concurrency = 1
	}
	var wg sync.WaitGroup
	ch := make(chan struct{}, concurrency)
	slotsCh := make(chan *assignedSlot)

	fmt.Printf("epoch: %d - first_slot_of_epoch: %d - first_slot_of_prev_epoch: %d\n",
		e, firstSlot, firstSlot-EpochLength)
	fmt.Printf("eta0: %s\n", nonceHex(nb))

	stakeRatio := float64(poolStake) / float64(totalStake)
	fFloat, _ := f.Float64()
	ideal := stakeRatio * float64(EpochLength) * fFloat

	ls := &leaderSummary{
		Epoch:          e,
		Nonce:          nonceHex(nb),
		Consensus:      consensusModeName(mode),
		F:              f.RatString(),
		PoolStake:      fmt.Sprint(poolStake),
		TotalStake:     fmt.Sprint(totalStake),
		PoolStakeInADA: fmt.Sprintf("%.6f", float64(poolStake)/1e6),
		Ideal:          ideal,
	}

	// assigned-slots collector; we wait for it to drain before reading the
	// slice it appends to.
	collectorDone := make(chan struct{})
	go func() {
		defer close(collectorDone)
		for as := range slotsCh {
			ls.AssignedSlots = append(ls.AssignedSlots, as)
		}
	}()

	// First error wins; later failures are dropped. errCh has room for the
	// single CAS winner, so fail never blocks.
	var failed atomic.Bool
	errCh := make(chan error, 1)
	fail := func(slot int, err error) {
		if failed.CompareAndSwap(false, true) {
			errCh <- fmt.Errorf("slot %d: %w", slot, err)
		}
	}

	fmt.Printf("slots range: start %d - end %d\n", firstSlot, firstSlot+EpochLength)

	for i := firstSlot; i < firstSlot+EpochLength && !failed.Load(); i++ {
		wg.Add(1)
		ch <- struct{}{}
		go func(slot int) {
			defer wg.Done()
			defer func() { <-ch }()

			vrfInput, err := vrfInputForMode(slot, nonceB, mode)
			if err != nil {
				fail(slot, fmt.Errorf("building VRF input: %w", err))
				return
			}
			_, output, err := vrfSigner.Prove(vrfInput)
			if err != nil {
				fail(slot, fmt.Errorf("VRF prove: %w", err))
				return
			}
			eligible, err := elig.CheckVRFOutput(output)
			if err != nil {
				fail(slot, fmt.Errorf("checking VRF output: %w", err))
				return
			}
			if eligible {
				slotsCh <- &assignedSlot{
					Slot:        slot,
					SlotInEpoch: int(AbsSlotToSlotInEpoch(Slot(slot))),
					Epoch:       e,
					Time:        AbsSlotToTime(Slot(slot)).In(tzLoc).Format(time.RFC3339),
				}
			}
		}(i)
	}
	wg.Wait()
	close(slotsCh)
	<-collectorDone

	if failed.Load() {
		return <-errCh
	}

	sort.SliceStable(ls.AssignedSlots, func(i, j int) bool { return ls.AssignedSlots[i].Slot < ls.AssignedSlots[j].Slot })

	if ideal > 0 {
		ls.Performance = float64(len(ls.AssignedSlots)) / ideal
	}

	summary, err := json.MarshalIndent(ls, "", "  ")
	if err != nil {
		return fmt.Errorf("marshalling leader summary: %w", err)
	}
	fmt.Println(string(summary))
	return nil
}

// vrfInputForMode builds the VRF message exactly as gouroboros's leader
// election does: CPraos uses MkInputVrf, TPraos uses MkSeedTPraos with SeedL.
func vrfInputForMode(slot int, nonce []byte, mode consensus.ConsensusMode) ([]byte, error) {
	switch mode {
	case consensus.ConsensusModeTPraos:
		return vrf.MkSeedTPraos(int64(slot), nonce, vrf.SeedL()) //nolint:gosec
	default:
		return vrf.MkInputVrf(int64(slot), nonce)
	}
}

func consensusModeName(mode consensus.ConsensusMode) string {
	if mode == consensus.ConsensusModeTPraos {
		return "tpraos"
	}
	return "cpraos"
}

// main runs the tool and maps any error to a non-zero exit status, so that
// scripts can tell success from failure. Error output goes to stderr.
// vrfSkeyHex resolves the VRF signing-key material from exactly one of the
// three sources: the plaintext CBOR hex of --vrf-skey-cborhex, the plaintext
// file of --vrf-skey-file / config vrf-skey.file (cardano-cli skey JSON or
// raw CBOR hex), or the GPG-encrypted file of --vrf-skey-gpg-file / config
// vrf-skey.gpg.file, decrypted in-process with the ProtonMail/go-crypto
// library. More than one set is an error.
func vrfSkeyHex() (string, error) {
	var set []string
	if vrfSKeyCborHex != "" {
		set = append(set, "--vrf-skey-cborhex")
	}
	if vrfSkeyFile != "" {
		set = append(set, "--vrf-skey-file")
	}
	if vrfSkeyGpgFile != "" {
		set = append(set, "--vrf-skey-gpg-file")
	}
	if len(set) > 1 {
		return "", fmt.Errorf("conflicting VRF skey sources (%s): provide exactly one", strings.Join(set, ", "))
	}
	switch {
	case vrfSKeyCborHex != "":
		return vrfSKeyCborHex, nil
	case vrfSkeyFile != "":
		return vrfSkeyFromFile(vrfSkeyFile)
	case vrfSkeyGpgFile != "":
		return vrfSkeyFromGpgFile(vrfSkeyGpgFile, vrfSkeyGpgKeySpec, vrfSkeyGpgKeyring, gpgPassphrasePrompt)
	}
	return "", fmt.Errorf("no VRF skey given: pass --vrf-skey-cborhex or --vrf-skey-file, or point --vrf-skey-gpg-file / config vrf-skey.gpg.file at a GPG-encrypted skey")
}

func main() {
	parseFlags()
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return fmt.Errorf("loading time zone %q: %w", tz, err)
	}
	tzLoc = loc

	mode, err := parseMode(consensusModeStr)
	if err != nil {
		return err
	}
	f, err := parseRat(fStr)
	if err != nil {
		return err
	}
	// Fail fast on conflicting key inputs, before any network or passphrase
	// prompt: vrfSkeyHex re-checks this when the key is actually needed.
	var skeySources []string
	if vrfSKeyCborHex != "" {
		skeySources = append(skeySources, "--vrf-skey-cborhex")
	}
	if vrfSkeyFile != "" {
		skeySources = append(skeySources, "--vrf-skey-file")
	}
	if vrfSkeyGpgFile != "" {
		skeySources = append(skeySources, "--vrf-skey-gpg-file")
	}
	if len(skeySources) > 1 {
		return fmt.Errorf("conflicting VRF skey sources (%s): provide exactly one", strings.Join(skeySources, ", "))
	}

	ctx, ctxCancel := context.WithCancel(context.Background())
	defer ctxCancel()
	ds, err := newDataSource(ctx)
	if err != nil {
		return err
	}
	defer ds.Close()

	// A VRF signer is only needed when we actually evaluate slots, so we build
	// it lazily (only-nonce mode has no key). The key material comes from
	// either --vrf-skey-cborhex or the GPG-encrypted file (config vrf-skey).
	newSigner := func() (consensus.VRFSigner, error) {
		cborHex, err := vrfSkeyHex()
		if err != nil {
			return nil, err
		}
		seed, err := vrfSeedFromCborHex(cborHex)
		if err != nil {
			return nil, err
		}
		return consensus.NewSimpleVRFSigner(seed)
	}

	if epochNo > 0 {
		if epochNo < int(FirstShelleyEpoch) {
			return fmt.Errorf(
				"epoch %d is pre-Shelley (Byron); leader logs are only available from epoch %d on",
				epochNo, FirstShelleyEpoch)
		}
		info, err := ds.GetEpochInfo(ctx, epochNo)
		if err != nil {
			return err
		}
		if onlyNonce {
			fmt.Println(info.Nonce)
			return nil
		}
		poolStake, err := ds.GetPoolStakeForEpoch(ctx, epochNo, poolIdBech32)
		if err != nil {
			return err
		}
		signer, err := newSigner()
		if err != nil {
			return err
		}
		return checkSlotsInEpoch(
			epochNo,
			int(GetFirstSlotOfEpoch(Epoch(epochNo))),
			poolStake, info.ActiveStake, info.Nonce, f, mode, signer,
		)
	}

	var eta0 string
	if all || next {
		if CurrentSlotInEpoch() < SlotInEpochForNextNonce {
			fmt.Println("Next epoch nonce not yet computable")
		} else {
			var err error
			eta0, err = ds.GetCandidateNonce(ctx)
			if err != nil {
				return err
			}
			if onlyNonce {
				fmt.Println(eta0)
				return nil
			}
		}
	}

	if onlyNonce && poolIdBech32 == "" {
		if all || prev {
			info, err := ds.GetEpochInfo(ctx, int(CurrentEpoch())-1)
			if err != nil {
				return err
			}
			fmt.Println(info.Nonce)
		}
		if all || current {
			info, err := ds.GetEpochInfo(ctx, int(CurrentEpoch()))
			if err != nil {
				return err
			}
			fmt.Println(info.Nonce)
		}
		return nil
	}

	signer, err := newSigner()
	if err != nil {
		return err
	}

	snaps, err := ds.GetStakeSnapshots(ctx, poolIdBech32)
	if err != nil {
		return fmt.Errorf("fetching stake snapshots: %w", err)
	}
	// snapFor returns the named Go/Set/Mark snapshot, erroring instead of
	// feeding a zero-value (or missing) snapshot into the leader check.
	snapFor := func(kind string) (PoolStakeSnapshot, error) {
		snap, ok := snaps[kind]
		if !ok {
			return snap, fmt.Errorf("data source %q does not provide the %s stake snapshot for pool %s", ds.Name(), kind, poolIdBech32)
		}
		return snap, nil
	}

	if all || prev {
		snap, err := snapFor("Go")
		if err != nil {
			return err
		}
		nonce := snap.Nonce
		if onlyNonce {
			fmt.Println(nonce)
			return nil
		}
		if err := checkSlotsInEpoch(
			snap.EpochNo,
			int(GetFirstSlotOfEpoch(Epoch(snap.EpochNo))),
			snap.PoolStake, snap.ActiveStake,
			nonce, f, mode, signer,
		); err != nil {
			return err
		}
	}

	if all || current {
		snap, err := snapFor("Set")
		if err != nil {
			return err
		}
		nonce := snap.Nonce
		if onlyNonce {
			fmt.Println(nonce)
			return nil
		}
		if err := checkSlotsInEpoch(
			snap.EpochNo,
			int(GetFirstSlotOfEpoch(Epoch(snap.EpochNo))),
			snap.PoolStake, snap.ActiveStake,
			nonce, f, mode, signer,
		); err != nil {
			return err
		}
	}

	if (all || next) && CurrentSlotInEpoch() >= SlotInEpochForNextNonce {
		nonce := eta0
		if onlyNonce {
			fmt.Println(nonce)
			return nil
		}
		snap, err := snapFor("Mark")
		if err != nil {
			return err
		}
		if nonce == "" {
			return fmt.Errorf("next-epoch nonce not yet available from data source %q", ds.Name())
		}
		if err := checkSlotsInEpoch(
			snap.EpochNo,
			int(GetFirstSlotOfEpoch(Epoch(snap.EpochNo))),
			snap.PoolStake, snap.ActiveStake,
			nonce, f, mode, signer,
		); err != nil {
			return err
		}
	}
	return nil
}
