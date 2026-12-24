//go:build windows

package main

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/saintzeroday/zds-core/pkg/secfile"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const serviceName = "ZDSAgent"
const serviceDisplayName = "ZDS Security Agent"
const serviceDescription = "Zero Day Security endpoint agent — collects system inventory and reports to ZDS Core dashboard."

type zdsService struct {
	agent *Agent
}

// Execute is the Windows service control handler: it starts the agent and
// responds to SCM stop/shutdown requests.
func (s *zdsService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	changes <- svc.Status{State: svc.StartPending}

	if err := s.agent.Start(); err != nil {
		log.Printf("agent start failed: %v", err)
		changes <- svc.Status{State: svc.StopPending}
		return true, 1
	}

	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for c := range r {
		switch c.Cmd {
		case svc.Interrogate:
			changes <- c.CurrentStatus
		case svc.Stop, svc.Shutdown:
			changes <- svc.Status{State: svc.StopPending}
			s.agent.Stop()
			time.Sleep(500 * time.Millisecond)
			return false, 0
		}
	}

	return false, 0
}

func runAsService(a *Agent) bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}

	elog, err := eventlog.Open(serviceName)
	if err == nil {
		defer elog.Close()
		log.SetOutput(&eventLogWriter{elog: elog})
	}

	err = svc.Run(serviceName, &zdsService{agent: a})
	if err != nil {
		log.Printf("service run failed: %v", err)
	}
	return true
}

func installService() error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	exePath, err = filepath.Abs(exePath)
	if err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", serviceName)
	}

	// The service runs with the flags given to -install, minus the install
	// toggle and the API key; the key goes to the protected key file so it
	// never appears in the service's registry ImagePath.
	args, key := splitAgentServiceArgs(os.Args[1:])
	if key == "" {
		key = os.Getenv("ZDS_API_KEY")
	}
	if !hasFlag(args, "server") {
		return fmt.Errorf("pass -server <url> with -install")
	}
	if key != "" {
		if isPlaceholder(key) {
			return fmt.Errorf("refusing to install with a placeholder API key")
		}
		if err := secfile.Write(agentKeyFile(), []byte(key+"\n")); err != nil {
			return fmt.Errorf("storing API key: %w", err)
		}
		fmt.Printf("API key stored in %s (not in the service command line)\n", agentKeyFile())
	}

	s, err = m.CreateService(serviceName, exePath, mgr.Config{
		DisplayName: serviceDisplayName,
		Description: serviceDescription,
		StartType:   mgr.StartAutomatic,
	}, args...)
	if err != nil {
		return fmt.Errorf("creating service: %w", err)
	}
	defer s.Close()

	// Set up event log source
	eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)

	return nil
}

// hasFlag reports whether args contain -name or --name (with or without =value).
func hasFlag(args []string, name string) bool {
	for _, a := range args {
		a = strings.TrimLeft(a, "-")
		if a == name || strings.HasPrefix(a, name+"=") {
			return true
		}
	}
	return false
}

func uninstallService() error {
	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	s, err := m.OpenService(serviceName)
	if err != nil {
		return fmt.Errorf("opening service: %w", err)
	}
	defer s.Close()

	err = s.Delete()
	if err != nil {
		return fmt.Errorf("deleting service: %w", err)
	}

	eventlog.Remove(serviceName)
	return nil
}

// eventLogWriter adapts Windows Event Log to log.Writer interface.
type eventLogWriter struct {
	elog *eventlog.Log
}

// Write forwards agent log output to the Windows event log.
func (w *eventLogWriter) Write(p []byte) (int, error) {
	w.elog.Info(1, string(p))
	return len(p), nil
}
