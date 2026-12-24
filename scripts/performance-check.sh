#!/bin/sh
set -eu
cd "$(dirname "$0")/.."
export GOMAXPROCS="${GOMAXPROCS:-4}"
export GOFLAGS="${GOFLAGS:--p=2}"
go test ./pkg/execution ./workflow -run '^TestResourcePool|^TestIsolated' -count=1 -timeout=60s
go test ./pkg/execution -run '^$' -bench 'BenchmarkResourcePool|BenchmarkManagerResourceAdmission' -benchmem -count=8 -benchtime=100ms
