package cmd

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"time"
)

func (s *stagingRuntime) serveHardened(ctx context.Context) error {
	tlsConfig, e := s.serverTLS()
	if e != nil {
		return e
	}
	addresses := []string{s.cfg.Listen, s.cfg.Hardening.AdminListen, s.cfg.Hardening.HealthListen}
	surfaces := []string{"api", "admin", "health"}
	servers := make([]*http.Server, 0, 3)
	listeners := make([]net.Listener, 0, 3)
	defer func() {
		for _, srv := range servers {
			_ = srv.Close()
		}
		for _, l := range listeners {
			_ = l.Close()
		}
	}()
	// Bind all explicit addresses before accepting a request, avoiding partially
	// started service when an admin/health boundary cannot be established.
	for i, address := range addresses {
		if !stagingAddress(address) {
			return stagingDenied()
		}
		l, err := net.Listen("tcp4", address)
		if err != nil {
			return stagingDenied()
		}
		listeners = append(listeners, tls.NewListener(l, tlsConfig.Clone()))
		servers = append(servers, &http.Server{Handler: s.networkHandler(surfaces[i]), ReadHeaderTimeout: 2 * time.Second, ReadTimeout: 12 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10, ErrorLog: log.New(io.Discard, "", 0)})
	}
	errs := make(chan error, 3)
	for i, srv := range servers {
		go func(i int, srv *http.Server) { errs <- srv.Serve(listeners[i]) }(i, srv)
	}
	var result error
	select {
	case <-ctx.Done():
	case err := <-errs:
		if !errors.Is(err, http.ErrServerClosed) {
			result = stagingDenied()
		}
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for _, srv := range servers {
		if err := srv.Shutdown(shutdown); err != nil {
			result = stagingDenied()
		}
	}
	return result
}
