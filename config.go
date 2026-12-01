package main

// Configuration-file support (YAML, via viper).
//
// The config file holds the *persistent* settings — which data source to use
// and how to reach it (db DSN + TLS material, node socket, f2lb/koios URLs),
// the stable knobs (tz, consensus, f, parallel-factor), the pool id (an
// operator almost always queries their own pool) and the *reference* to a
// GPG-encrypted VRF skey (path + key selection: the encrypted file is safe
// to point at, the passphrase is not). Per-run values — the plaintext VRF
// skey (--vrf-skey-cborhex), the epoch-selection flags and --config itself —
// are deliberately CLI-only: plaintext secrets and one-shot choices do not
// belong in a dotfile.
//
// Resolution order for every configurable setting (viper's precedence):
//
//	command-line flag > environment variable > config file > built-in default
//
// File selection (first hit wins; having none is not an error):
//
//	--config <path>                          explicit; must exist; parsed as YAML
//	./llt.yaml, ./llt.yml                    working directory
//	<user config dir>/llt/config.yaml|.yml   e.g. ~/.config/llt/config.yaml
//
// Example:
//
//	pool-id-bech32: pool1yourpool...
//	vrf-skey:
//	  file: ~/cardano/pool-keys/vrf.skey
//	  gpg:
//	    file: ~/cardano/pool-keys/vrf.skey.gpg
//	    key: you@example.org
//	data-source: db
//	tz: Europe/Rome
//	db:
//	  dsn: host=exampleserver port=5432 dbname=cexplorer user=cardano sslmode=verify-ca
//	  cert-file: /etc/llt/client.crt
//	  key-file: /etc/llt/client.key
//	  ca-cert-file: /etc/llt/ca.crt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/pflag"
	"github.com/spf13/viper"
)

// configBinding maps one configurable setting onto its config-file key and
// environment variable and records how to write the resolved value back into
// the global the rest of the tool reads. flag is the pflag providing the
// built-in default ("" = no flag; viper.SetDefault supplies the default).
type configBinding struct {
	flag  string // pflag name (the built-in default); "" = flagless
	key   string // viper key (dots = nested YAML mappings)
	env   string // environment variable; "" = none
	apply func(v *viper.Viper)
}

// configBindings is the complete set of configurable settings. Flags absent
// from this list (the VRF key, epoch selection, --config) are CLI-only by
// design; unknown keys in the config file are ignored.
var configBindings = []configBinding{
	{"pool-id-bech32", "pool-id-bech32", "", func(v *viper.Viper) { poolIdBech32 = v.GetString("pool-id-bech32") }},
	{"vrf-skey-file", "vrf-skey.file", "", func(v *viper.Viper) { vrfSkeyFile = v.GetString("vrf-skey.file") }},
	{"vrf-skey-gpg-file", "vrf-skey.gpg.file", "", func(v *viper.Viper) { vrfSkeyGpgFile = v.GetString("vrf-skey.gpg.file") }},
	{"vrf-skey-gpg-key", "vrf-skey.gpg.key", "", func(v *viper.Viper) { vrfSkeyGpgKeySpec = v.GetString("vrf-skey.gpg.key") }},
	{"vrf-skey-gpg-keyring", "vrf-skey.gpg.keyring", "", func(v *viper.Viper) { vrfSkeyGpgKeyring = v.GetString("vrf-skey.gpg.keyring") }},
	{"vrf-skey-gpg-command", "vrf-skey.gpg.command", "", func(v *viper.Viper) { vrfSkeyGpgCommand = v.GetString("vrf-skey.gpg.command") }},
	{"data-source", "data-source", "", func(v *viper.Viper) { dataSourceStr = v.GetString("data-source") }},
	{"tz", "tz", "", func(v *viper.Viper) { tz = v.GetString("tz") }},
	{"consensus", "consensus", "", func(v *viper.Viper) { consensusModeStr = v.GetString("consensus") }},
	{"f", "f", "", func(v *viper.Viper) { fStr = v.GetString("f") }},
	{"parallel-factor", "parallel-factor", "", func(v *viper.Viper) { parallelFactor = v.GetInt("parallel-factor") }},
	{"db-dsn", "db.dsn", "DB_DSN", func(v *viper.Viper) { dbDSN = v.GetString("db.dsn") }},
	{"db-cert-file", "db.cert-file", "DB_CERT_FILE", func(v *viper.Viper) { dbCertFile = v.GetString("db.cert-file") }},
	{"db-key-file", "db.key-file", "DB_KEY_FILE", func(v *viper.Viper) { dbKeyFile = v.GetString("db.key-file") }},
	{"db-ca-cert-file", "db.ca-cert-file", "DB_CA_CERT_FILE", func(v *viper.Viper) { dbCACertFile = v.GetString("db.ca-cert-file") }},
	{"node-socket", "node.socket", "NODE_SOCKET", func(v *viper.Viper) { nodeSocket = v.GetString("node.socket") }},
	{"node-network", "node.network", "NODE_NETWORK", func(v *viper.Viper) { nodeNetwork = v.GetString("node.network") }},
	{"f2lb-url", "f2lb.url", "F2LB_API_URL", func(v *viper.Viper) { f2lbURL = v.GetString("f2lb.url") }},
	// No flag: the Koios host has no CLI flag; env KOIOS_API_URL and the
	// koios.url config key are the overrides, "" meaning the client default
	// (api.koios.rest).
	{"", "koios.url", "KOIOS_API_URL", func(v *viper.Viper) { koiosURL = v.GetString("koios.url") }},
}

// loadConfig resolves every configurable setting into the globals: flag >
// env > config file > built-in default. fs is the already-parsed flag set.
// A missing config file is not an error; an explicitly requested --config
// path that cannot be read is.
func loadConfig(fs *pflag.FlagSet) error {
	v := viper.New()

	path, err := configFilePath()
	if err != nil {
		return err
	}
	if path != "" {
		v.SetConfigFile(path)
		v.SetConfigType("yaml")
		if err := v.ReadInConfig(); err != nil {
			return fmt.Errorf("reading config file %s: %w", path, err)
		}
		fmt.Fprintf(os.Stderr, "using config file: %s\n", path)
	}

	for _, b := range configBindings {
		if b.flag != "" {
			fl := fs.Lookup(b.flag)
			if fl == nil {
				return fmt.Errorf("internal error: config binding references unknown flag %q", b.flag)
			}
			if err := v.BindPFlag(b.key, fl); err != nil {
				return fmt.Errorf("binding flag %q to config key %q: %w", b.flag, b.key, err)
			}
		}
		if b.env != "" {
			if err := v.BindEnv(b.key, b.env); err != nil {
				return fmt.Errorf("binding env %q to config key %q: %w", b.env, b.key, err)
			}
		}
		b.apply(v)
	}
	return nil
}

// expandHomePath expands a leading "~" or "~/" to the user's home directory,
// like a shell does for unquoted arguments — Go's os functions do not. Paths
// without a leading tilde and "~user" forms are returned unchanged; a failing
// home lookup leaves the path untouched. Applied where paths are *used*
// (file opens, the db DSN, the command-mode argv), so flag-, env- and
// config-sourced values all behave the same.
func expandHomePath(p string) string {
	if p == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
		return p
	}
	if len(p) > 1 && p[0] == '~' && (p[1] == '/' || p[1] == os.PathSeparator) {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, p[2:])
		}
	}
	return p
}

// configFilePath picks the config file: the --config path when given (it must
// exist and be a regular file), else the first existing candidate among the
// search locations, else "" (no config file).
func configFilePath() (string, error) {
	if p := expandHomePath(strings.TrimSpace(configFile)); p != "" {
		fi, err := os.Stat(p)
		if err != nil {
			return "", fmt.Errorf("--config %s: %w", configFile, err)
		}
		if fi.IsDir() {
			return "", fmt.Errorf("--config %s: is a directory", configFile)
		}
		if !fi.Mode().IsRegular() {
			return "", fmt.Errorf("--config %s: is not a regular file", configFile)
		}
		return p, nil
	}
	for _, c := range configSearchCandidates() {
		if fi, err := os.Stat(c); err == nil && fi.Mode().IsRegular() {
			return c, nil
		}
	}
	return "", nil
}

// configSearchCandidates lists the discovery locations in order: the working
// directory first (a repo-local llt.yaml shadows the user's), then the user
// config dir (~/.config/llt on Linux, platform-equivalent elsewhere).
func configSearchCandidates() []string {
	var out []string
	if wd, err := os.Getwd(); err == nil {
		out = append(out, filepath.Join(wd, "llt.yaml"), filepath.Join(wd, "llt.yml"))
	}
	if ucd, err := os.UserConfigDir(); err == nil {
		out = append(out,
			filepath.Join(ucd, "llt", "config.yaml"),
			filepath.Join(ucd, "llt", "config.yml"))
	}
	return out
}
