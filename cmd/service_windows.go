//go:build windows

// service_windows.go runs the ZDS Core server under the Windows Service Control
// Manager. It mirrors the agent's service wrapper (cmd/zds-agent): the same
// binary runs as a console app or, when started by the SCM, as a service.
package cmd

import (
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/saintzeroday/zds-core/pkg/secfile"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	serviceName        = "ZDSCore"
	serviceDisplayName = "ZDS Core Server"
	serviceDescription = "Zero Day Security Core — REST API server and web dashboard."
)

// zdsCoreService adapts serverRuntime to the svc.Handler interface.
type zdsCoreService struct {
	rt *serverRuntime
}

// Execute is the SCM control handler: it starts the server and responds to
// stop/shutdown requests, and stops itself if the server errors out.
func (s *zdsCoreService) Execute(args []string, r <-chan svc.ChangeRequest, changes chan<- svc.Status) (svcSpecificEC bool, exitCode uint32) {
	changes <- svc.Status{State: svc.StartPending}
	s.rt.Start()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				changes <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				s.rt.Stop()
				time.Sleep(200 * time.Millisecond)
				return false, 0
			}
		case err := <-s.rt.errCh:
			if err != nil {
				log.Printf("server error: %v", err)
				changes <- svc.Status{State: svc.StopPending}
				s.rt.Stop()
				return true, 1
			}
		}
	}
}

// runAsService runs the server under the SCM when the process was launched by
// it. It returns false for a normal console invocation so the caller falls back
// to the foreground signal loop.
func runAsService(rt *serverRuntime) bool {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return false
	}

	// Without a console, route log output to the Windows event log.
	if elog, err := eventlog.Open(serviceName); err == nil {
		defer elog.Close()
		log.SetOutput(&eventLogWriter{elog: elog})
	}

	if err := svc.Run(serviceName, &zdsCoreService{rt: rt}); err != nil {
		log.Printf("service run failed: %v", err)
	}
	return true
}

// installService registers this binary as an auto-start service that runs the
// same serve command the operator invoked, minus the install/uninstall toggles
// (so flags like --port, --api-key, and --tls carry through).
func installService() error {
	exePath, err := os.Executable()
	if err != nil {
		return err
	}
	if exePath, err = filepath.Abs(exePath); err != nil {
		return err
	}

	m, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connecting to service manager: %w", err)
	}
	defer m.Disconnect()

	if s, err := m.OpenService(serviceName); err == nil {
		s.Close()
		return fmt.Errorf("service %s already exists", serviceName)
	}

	if err := storeInstallAPIKey(); err != nil {
		return err
	}
	if !argsHaveFlag(serviceArgs(), "bind") {
		fmt.Println("[!] the service will listen on 127.0.0.1 only; for remote agents reinstall with --bind 0.0.0.0 --tls")
	}

	s, err := m.CreateService(serviceName, exePath, mgr.Config{
		DisplayName: serviceDisplayName,
		Description: serviceDescription,
		StartType:   mgr.StartAutomatic,
	}, serviceArgs()...)
	if err != nil {
		return fmt.Errorf("creating service: %w", err)
	}
	defer s.Close()

	eventlog.InstallAsEventCreate(serviceName, eventlog.Error|eventlog.Warning|eventlog.Info)
	return nil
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

	if err := s.Delete(); err != nil {
		return fmt.Errorf("deleting service: %w", err)
	}
	eventlog.Remove(serviceName)
	return nil
}

// serviceArgs reconstructs the command line the service should run: the
// current args with the install/uninstall toggles and the API key removed.
// "serve" therefore leads, and the operator's other flags are preserved.
func serviceArgs() []string {
	clean, _ := splitServiceArgs(os.Args[1:])
	return clean
}

// storeInstallAPIKey moves an API key given at install time (flag or
// ZDS_API_KEY) into the protected key file the service reads, so it never
// appears in the service's registry ImagePath. With no key given, the
// service generates one on first start.
func storeInstallAPIKey() error {
	_, key := splitServiceArgs(os.Args[1:])
	if key == "" {
		key = os.Getenv("ZDS_API_KEY")
	}
	if key == "" {
		return nil
	}
	if err := validateAPIKey(key); err != nil {
		return err
	}
	if err := secfile.Write(apiKeyPath(), []byte(key+"\n")); err != nil {
		return fmt.Errorf("writing %s: %w", apiKeyPath(), err)
	}
	fmt.Printf("[*] API key stored in %s (not in the service command line)\n", apiKeyPath())
	return nil
}

// eventLogWriter adapts the Windows event log to io.Writer for the std logger.
type eventLogWriter struct {
	elog *eventlog.Log
}

func (w *eventLogWriter) Write(p []byte) (int, error) {
	_ = w.elog.Info(1, string(p))
	return len(p), nil
}
