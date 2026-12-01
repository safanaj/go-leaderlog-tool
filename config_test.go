package main

import (
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/pflag"
)

// newTestFlags builds a fresh flag set with llt's flags registered (which also
// resets the globals to their built-in defaults) and parses args, so each test
// gets a clean, hermetic flag/config resolution.
func newTestFlags(t *testing.T, args ...string) *pflag.FlagSet {
	t.Helper()
	fs := pflag.NewFlagSet("test", pflag.ContinueOnError)
	fs.SetOutput(io.Discard)
	registerFlags(fs)
	if err := fs.Parse(args); err != nil {
		t.Fatalf("parsing test flags %v: %v", args, err)
	}
	return fs
}

// saveConfigGlobals snapshots every config-resolved global and returns a
// restore function, so config tests never leak state into other tests.
func saveConfigGlobals(t *testing.T) func() {
	t.Helper()
	pool, src, cfgFile, dsn, cert, key, ca := poolIdBech32, dataSourceStr, configFile, dbDSN, dbCertFile, dbKeyFile, dbCACertFile
	sock, network, f2lb, koiosU := nodeSocket, nodeNetwork, f2lbURL, koiosURL
	tzS, cons, fS, pf := tz, consensusModeStr, fStr, parallelFactor
	gpgFile, gpgKey, gpgRing, gpgCmd := vrfSkeyGpgFile, vrfSkeyGpgKeySpec, vrfSkeyGpgKeyring, vrfSkeyGpgCommand
	plainFile, cborHex := vrfSkeyFile, vrfSKeyCborHex
	return func() {
		poolIdBech32, dataSourceStr, configFile, dbDSN, dbCertFile, dbKeyFile, dbCACertFile = pool, src, cfgFile, dsn, cert, key, ca
		nodeSocket, nodeNetwork, f2lbURL, koiosURL = sock, network, f2lb, koiosU
		tz, consensusModeStr, fStr, parallelFactor = tzS, cons, fS, pf
		vrfSkeyGpgFile, vrfSkeyGpgKeySpec, vrfSkeyGpgKeyring, vrfSkeyGpgCommand = gpgFile, gpgKey, gpgRing, gpgCmd
		vrfSkeyFile, vrfSKeyCborHex = plainFile, cborHex
	}
}

// TestConfigFlagTildePath pins that a quoted "--config ~/..." resolves:
// configFilePath expands the tilde itself (no shell involved there).
func TestConfigFlagTildePath(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	p := filepath.Join(dir, "llt.yaml")
	if err := os.WriteFile(p, []byte("pool-id-bech32: pool1tilde\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	fs := newTestFlags(t, "--config", "~/llt.yaml")
	if err := loadConfig(fs); err != nil {
		t.Fatalf("loadConfig via ~ path: %v", err)
	}
	if poolIdBech32 != "pool1tilde" {
		t.Errorf("pool-id-bech32 = %q, want pool1tilde", poolIdBech32)
	}
}

// TestExpandHomePath pins the "~" expansion: bare "~", "~/"-prefixed paths,
// and everything else left alone (including "~user" and a missing HOME).
func TestExpandHomePath(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)

	if got := expandHomePath("~"); got != dir {
		t.Errorf("expandHomePath(~) = %q, want %q", got, dir)
	}
	if got := expandHomePath("~/vrf.skey"); got != filepath.Join(dir, "vrf.skey") {
		t.Errorf("expandHomePath(~/vrf.skey) = %q, want %q", got, filepath.Join(dir, "vrf.skey"))
	}
	for _, p := range []string{
		"/abs/vrf.skey", "rel/vrf.skey", "~user/vrf.skey", "a~b.skey", "", "~notafile",
	} {
		if got := expandHomePath(p); got != p {
			t.Errorf("expandHomePath(%q) = %q, want it unchanged", p, got)
		}
	}

	t.Setenv("HOME", "")
	if got := expandHomePath("~/vrf.skey"); got != "~/vrf.skey" {
		t.Errorf("expandHomePath with no HOME = %q, want it unchanged", got)
	}
}

// writeConfig writes a config file and returns its path.
func writeConfig(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

const fullConfigYAML = `
pool-id-bech32: pool1fromconfig
vrf-skey:
  file: /cardano/pool-keys/vrf.skey
  gpg:
    file: /cardano/pool-keys/vrf.skey.gpg
    key: pool@example.org
    keyring: /home/operator/.gnupg/secring.gpg
    command: gpg --batch --quiet --decrypt
data-source: db
tz: Europe/Rome
consensus: tpraos
f: "1/4"
parallel-factor: 7
db:
  dsn: "host=db.example.invalid port=5432 dbname=cexplorer user=cardano sslmode=verify-ca"
  cert-file: /tmp/db/client.crt
  key-file: /tmp/db/client.key
  ca-cert-file: /tmp/db/ca.crt
node:
  socket: /run/cardano/node.socket
  network: preprod
f2lb:
  url: https://f2lb.example.invalid/api/v0
koios:
  url: https://koios.example.invalid/api/v1
`

// TestLoadConfigFromFile pins that every configurable setting is taken from
// the YAML config file when no flag/env provides it.
func TestLoadConfigFromFile(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))
	p := writeConfig(t, "llt.yaml", fullConfigYAML)

	fs := newTestFlags(t, "--config", p)
	if err := loadConfig(fs); err != nil {
		t.Fatal(err)
	}

	if poolIdBech32 != "pool1fromconfig" {
		t.Errorf("pool-id-bech32 = %q, want pool1fromconfig", poolIdBech32)
	}
	if vrfSkeyFile != "/cardano/pool-keys/vrf.skey" {
		t.Errorf("vrf-skey.file = %q", vrfSkeyFile)
	}
	if vrfSkeyGpgFile != "/cardano/pool-keys/vrf.skey.gpg" {
		t.Errorf("vrf-skey.gpg.file = %q", vrfSkeyGpgFile)
	}
	if vrfSkeyGpgKeySpec != "pool@example.org" {
		t.Errorf("vrf-skey.gpg.key = %q", vrfSkeyGpgKeySpec)
	}
	if vrfSkeyGpgKeyring != "/home/operator/.gnupg/secring.gpg" {
		t.Errorf("vrf-skey.gpg.keyring = %q", vrfSkeyGpgKeyring)
	}
	if vrfSkeyGpgCommand != "gpg --batch --quiet --decrypt" {
		t.Errorf("vrf-skey.gpg.command = %q", vrfSkeyGpgCommand)
	}
	if dataSourceStr != "db" {
		t.Errorf("data-source = %q, want db", dataSourceStr)
	}
	if tz != "Europe/Rome" {
		t.Errorf("tz = %q, want Europe/Rome", tz)
	}
	if consensusModeStr != "tpraos" {
		t.Errorf("consensus = %q, want tpraos", consensusModeStr)
	}
	if fStr != "1/4" {
		t.Errorf("f = %q, want 1/4", fStr)
	}
	if parallelFactor != 7 {
		t.Errorf("parallel-factor = %d, want 7", parallelFactor)
	}
	if dbDSN != "host=db.example.invalid port=5432 dbname=cexplorer user=cardano sslmode=verify-ca" {
		t.Errorf("db.dsn = %q", dbDSN)
	}
	if dbCertFile != "/tmp/db/client.crt" || dbKeyFile != "/tmp/db/client.key" || dbCACertFile != "/tmp/db/ca.crt" {
		t.Errorf("db cert/key/ca = %q, %q, %q", dbCertFile, dbKeyFile, dbCACertFile)
	}
	if nodeSocket != "/run/cardano/node.socket" {
		t.Errorf("node.socket = %q", nodeSocket)
	}
	if nodeNetwork != "preprod" {
		t.Errorf("node.network = %q, want preprod", nodeNetwork)
	}
	if f2lbURL != "https://f2lb.example.invalid/api/v0" {
		t.Errorf("f2lb.url = %q", f2lbURL)
	}
	if koiosURL != "https://koios.example.invalid/api/v1" {
		t.Errorf("koios.url = %q", koiosURL)
	}
}

// TestLoadConfigPrecedence pins the resolution order:
// flag > env > config file > built-in default.
func TestLoadConfigPrecedence(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))
	p := writeConfig(t, "llt.yaml", fullConfigYAML)

	// Flag beats both env and config file.
	t.Setenv("DB_DSN", "env-dsn")
	fs := newTestFlags(t, "--config", p, "--db-dsn", "flag-dsn", "--tz", "UTC", "--pool-id-bech32", "pool1fromflag")
	if err := loadConfig(fs); err != nil {
		t.Fatal(err)
	}
	if dbDSN != "flag-dsn" {
		t.Errorf("flag should win: db.dsn = %q, want flag-dsn", dbDSN)
	}
	if tz != "UTC" {
		t.Errorf("flag should win: tz = %q, want UTC", tz)
	}
	if poolIdBech32 != "pool1fromflag" {
		t.Errorf("flag should win: pool-id-bech32 = %q, want pool1fromflag", poolIdBech32)
	}

	// Env beats the config file when the flag is not passed.
	fs = newTestFlags(t, "--config", p)
	if err := loadConfig(fs); err != nil {
		t.Fatal(err)
	}
	if dbDSN != "env-dsn" {
		t.Errorf("env should beat config: db.dsn = %q, want env-dsn", dbDSN)
	}

	// Config file beats the built-in default (f2lb.url default is the
	// f2lb.bardels.me endpoint; the file overrides it).
	if f2lbURL != "https://f2lb.example.invalid/api/v0" {
		t.Errorf("config should beat default: f2lb.url = %q", f2lbURL)
	}
}

// TestLoadConfigDefaults pins the built-in defaults when no flag, env or
// config file provides a value: f2lb is the default data source and the db
// DSN has no default at all.
func TestLoadConfigDefaults(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))
	// Neutralize both discovery locations: empty cwd and empty user config.
	empty := t.TempDir()
	t.Chdir(empty)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(empty, "xdg"))

	fs := newTestFlags(t)
	if err := loadConfig(fs); err != nil {
		t.Fatal(err)
	}

	if poolIdBech32 != "" {
		t.Errorf("pool-id-bech32 default = %q, want empty", poolIdBech32)
	}
	if dataSourceStr != "f2lb" {
		t.Errorf("data-source default = %q, want f2lb", dataSourceStr)
	}
	if f2lbURL != "https://f2lb.bardels.me/api/v0" {
		t.Errorf("f2lb.url default = %q", f2lbURL)
	}
	if dbDSN != "" {
		t.Errorf("db.dsn default = %q, want empty", dbDSN)
	}
	if parallelFactor != 30 {
		t.Errorf("parallel-factor default = %d, want 30", parallelFactor)
	}
	if koiosURL != "" {
		t.Errorf("koios.url default = %q, want empty", koiosURL)
	}
}

// TestLoadConfigPerRunFlagsNotConfigurable pins the policy that per-run
// values — the VRF skey and the epoch-selection flags — are CLI-only:
// matching keys in the config file are ignored. (The pool id IS configurable;
// see TestLoadConfigFromFile.)
func TestLoadConfigPerRunFlagsNotConfigurable(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))
	p := writeConfig(t, "llt.yaml", `
vrf-skey-cborhex: 5840deadbeef
epoch-no: 555
next: true
prev: true
all: true
only-nonce: true
`)
	fs := newTestFlags(t, "--config", p)
	if err := loadConfig(fs); err != nil {
		t.Fatal(err)
	}

	if vrfSKeyCborHex != "" {
		t.Errorf("vrf-skey-cborhex must not be configurable, got %q", vrfSKeyCborHex)
	}
	if epochNo != 0 {
		t.Errorf("epoch-no must not be configurable, got %d", epochNo)
	}
	if next || prev || all || onlyNonce {
		t.Errorf("epoch-selection flags must not be configurable, got next=%v prev=%v all=%v only-nonce=%v", next, prev, all, onlyNonce)
	}
}

// TestLoadConfigErrors pins the startup errors: an explicit --config path
// that does not exist (or is not a regular file) and a malformed YAML file.
func TestLoadConfigErrors(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))

	fs := newTestFlags(t, "--config", "/does/not/exist.yaml")
	err := loadConfig(fs)
	if err == nil || !strings.Contains(err.Error(), "--config /does/not/exist.yaml") {
		t.Errorf("want missing --config error, got: %v", err)
	}

	dir := t.TempDir()
	fs = newTestFlags(t, "--config", dir)
	err = loadConfig(fs)
	if err == nil || !strings.Contains(err.Error(), "is a directory") {
		t.Errorf("want directory --config error, got: %v", err)
	}

	bad := writeConfig(t, "bad.yaml", ":\n\t- [ not yaml")
	fs = newTestFlags(t, "--config", bad)
	err = loadConfig(fs)
	if err == nil || !strings.Contains(err.Error(), "reading config file") {
		t.Errorf("want unreadable-config error, got: %v", err)
	}
}

// TestConfigFileDiscovery pins the search order: --config, then ./llt.yaml or
// ./llt.yml in the working directory, then <user config dir>/llt/config.yaml
// — and "no config file at all" being a non-error.
func TestConfigFileDiscovery(t *testing.T) {
	t.Cleanup(saveConfigGlobals(t))

	// No config anywhere: not an error, no path.
	empty := t.TempDir()
	t.Chdir(empty)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(empty, "xdg"))
	if p, err := configFilePath(); err != nil || p != "" {
		t.Fatalf("no config: got %q, %v; want \"\", nil", p, err)
	}

	// ./llt.yaml in the working directory.
	wd := t.TempDir()
	t.Chdir(wd)
	if err := os.WriteFile(filepath.Join(wd, "llt.yaml"), []byte(fullConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := configFilePath(); err != nil || p != filepath.Join(wd, "llt.yaml") {
		t.Errorf("cwd llt.yaml: got %q, %v", p, err)
	}

	// ./llt.yml works too.
	if err := os.Remove(filepath.Join(wd, "llt.yaml")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wd, "llt.yml"), []byte(fullConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := configFilePath(); err != nil || p != filepath.Join(wd, "llt.yml") {
		t.Errorf("cwd llt.yml: got %q, %v", p, err)
	}

	// The user config dir is found when the working directory has no config.
	xdg := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", xdg)
	userCfg := filepath.Join(xdg, "llt", "config.yaml")
	if err := os.MkdirAll(filepath.Dir(userCfg), 0o700); err != nil {
		t.Fatal(err)
	}
	empty2 := t.TempDir()
	t.Chdir(empty2)
	if err := os.WriteFile(userCfg, []byte(fullConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := configFilePath(); err != nil || p != userCfg {
		t.Errorf("user config: got %q, %v", p, err)
	}

	// The working directory wins over the user config dir.
	if err := os.WriteFile(filepath.Join(empty2, "llt.yaml"), []byte(fullConfigYAML), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := configFilePath(); err != nil || p != filepath.Join(empty2, "llt.yaml") {
		t.Errorf("cwd should shadow user config: got %q, %v", p, err)
	}

	// An explicit --config beats all discovery.
	explicit := writeConfig(t, "explicit.yaml", fullConfigYAML)
	configFile = explicit
	if p, err := configFilePath(); err != nil || p != explicit {
		t.Errorf("--config should win: got %q, %v", p, err)
	}
}
