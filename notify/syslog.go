// This file only builds on platforms that support log/syslog (not Windows).
//go:build !windows

package notify

import (
	"context"
	"fmt"
	"log/syslog"
)

// SyslogNotifier writes alerts to the local syslog daemon.
type SyslogNotifier struct {
	writer *syslog.Writer
}

// NewSyslogNotifier opens a connection to the local syslog with the given tag.
func NewSyslogNotifier(tag string) (*SyslogNotifier, error) {
	w, err := syslog.New(syslog.LOG_DAEMON|syslog.LOG_NOTICE, tag)
	if err != nil {
		return nil, fmt.Errorf("syslog open: %w", err)
	}
	return &SyslogNotifier{writer: w}, nil
}

// Name returns the notifier name.
func (s *SyslogNotifier) Name() string { return "syslog" }

// Send writes the alert to syslog at the appropriate priority level.
func (s *SyslogNotifier) Send(_ context.Context, alert Alert) error {
	msg := fmt.Sprintf("[%s] %s: %s", alert.Severity, alert.Title, alert.Message)
	switch alert.Severity {
	case "critical":
		return s.writer.Crit(msg)
	case "high":
		return s.writer.Err(msg)
	case "medium":
		return s.writer.Warning(msg)
	case "low":
		return s.writer.Notice(msg)
	default:
		return s.writer.Info(msg)
	}
}
