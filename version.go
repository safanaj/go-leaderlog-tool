package main

import "runtime/debug"

// version is injected at build time by the Makefile
// (`-ldflags "-X main.version=$(git describe --tags --always --dirty)"`), so a
// `make build` of the tagged release prints "v0.1" (and "v0.1-3-g<hash>"
// after three more commits). Unset, versionString falls back to what Go
// embeds in the binary: the module version for `go install
// github.com/safanaj/go-leaderlog-tool@v0.1` builds, else the vcs stamp a
// plain `go build` records (short commit hash, "-dirty" if the tree is
// modified), else "unknown".
var version string

// versionString resolves the version llt --version prints.
func versionString() string {
	var mainVersion, rev, modified string
	if bi, ok := debug.ReadBuildInfo(); ok {
		mainVersion = bi.Main.Version
		for _, s := range bi.Settings {
			switch s.Key {
			case "vcs.revision":
				rev = s.Value
			case "vcs.modified":
				modified = s.Value
			}
		}
	}
	return resolveVersion(version, mainVersion, rev, modified)
}

// resolveVersion picks the version: the ldflags-injected value first, then
// the module version of an `go install mod@vX.Y.Z` build (Go writes
// "(devel)" for local builds, which is not a version), then a short commit
// hash from the vcs stamp with a "-dirty" suffix when the tree was modified.
func resolveVersion(injected, mainVersion, rev, modified string) string {
	if injected != "" {
		return injected
	}
	if mainVersion != "" && mainVersion != "(devel)" {
		return mainVersion
	}
	if rev != "" {
		v := rev
		if len(v) > 8 {
			v = v[:8]
		}
		if modified == "true" {
			v += "-dirty"
		}
		return v
	}
	return "unknown"
}
