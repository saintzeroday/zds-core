// Package collector provides universal log collection — syslog receiver,
// CEF parser, and JSON webhook handler.
package collector

import "time"

// RawLog is an unparsed log message received by any collector.
type RawLog struct {
	Source     string    // "syslog:192.168.1.1", "webhook:github", "agent:ws01"
	SourceType string   // "syslog", "cef", "json", "agent"
	Timestamp  time.Time
	Facility   int      // syslog facility (0 if not syslog)
	Severity   int      // syslog severity (0 if not syslog)
	Hostname   string
	AppName    string
	Message    string
	Raw        string   // original unparsed message
}

// LogHandler processes parsed raw logs.
type LogHandler func(RawLog)

// Collector receives logs from a source.
type Collector interface {
	Name() string
	Start() error
	Stop() error
}
