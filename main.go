// Package main is the entry point for the ZDS Core binary.
//
// ZDS Core is a self-contained cybersecurity scanning engine that provides
// vulnerability management, compliance assessment, threat intelligence,
// incident response, and remote administration through a single Go binary
// backed by SQLite.
//
// The binary version is injected at build time via -ldflags:
//
//	go build -ldflags "-X main.version=v2.0.0" .
//
// All functionality is exposed through Cobra CLI commands (see cmd/ package)
// and an optional REST API + web dashboard (see api/ package).
package main

import "github.com/saintzeroday/zds-core/cmd"

// version is set via -ldflags at build time. Defaults to "dev" for
// untagged builds.
var version = "dev"

func main() {
	cmd.SetVersion(version)
	cmd.Execute()
}
