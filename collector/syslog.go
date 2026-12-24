package collector

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// SyslogCollector listens for syslog messages over UDP and TCP.
type SyslogCollector struct {
	addr    string
	handler LogHandler
	udpConn *net.UDPConn
	tcpLn   net.Listener
	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
}

// NewSyslogCollector creates a new syslog collector that listens on addr.
func NewSyslogCollector(addr string, handler LogHandler) *SyslogCollector {
	ctx, cancel := context.WithCancel(context.Background())
	return &SyslogCollector{
		addr:    addr,
		handler: handler,
		ctx:     ctx,
		cancel:  cancel,
	}
}

// Name returns the collector name.
func (s *SyslogCollector) Name() string { return "syslog" }

// Start begins listening on UDP and TCP simultaneously.
func (s *SyslogCollector) Start() error {
	udpAddr, err := net.ResolveUDPAddr("udp", s.addr)
	if err != nil {
		return fmt.Errorf("resolve udp addr: %w", err)
	}
	s.udpConn, err = net.ListenUDP("udp", udpAddr)
	if err != nil {
		return fmt.Errorf("listen udp: %w", err)
	}

	s.tcpLn, err = net.Listen("tcp", s.addr)
	if err != nil {
		s.udpConn.Close()
		return fmt.Errorf("listen tcp: %w", err)
	}

	s.wg.Add(2)
	go s.listenUDP()
	go s.listenTCP()

	return nil
}

// Stop cancels the context, closes listeners, and waits for goroutines.
func (s *SyslogCollector) Stop() error {
	s.cancel()
	if s.udpConn != nil {
		s.udpConn.Close()
	}
	if s.tcpLn != nil {
		s.tcpLn.Close()
	}
	s.wg.Wait()
	return nil
}

// UDPAddr returns the local UDP address after Start. Useful for tests.
func (s *SyslogCollector) UDPAddr() net.Addr {
	if s.udpConn == nil {
		return nil
	}
	return s.udpConn.LocalAddr()
}

func (s *SyslogCollector) listenUDP() {
	defer s.wg.Done()
	buf := make([]byte, 65535)
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}
		s.udpConn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, remoteAddr, err := s.udpConn.ReadFromUDP(buf)
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			select {
			case <-s.ctx.Done():
				return
			default:
				continue
			}
		}
		raw := string(buf[:n])
		log := ParseSyslog(raw)
		if remoteAddr != nil {
			log.Source = fmt.Sprintf("syslog:%s", remoteAddr.IP.String())
		}
		s.handler(log)
	}
}

func (s *SyslogCollector) listenTCP() {
	defer s.wg.Done()
	for {
		select {
		case <-s.ctx.Done():
			return
		default:
		}
		if tcpLn, ok := s.tcpLn.(*net.TCPListener); ok {
			tcpLn.SetDeadline(time.Now().Add(500 * time.Millisecond))
		}
		conn, err := s.tcpLn.Accept()
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue
			}
			select {
			case <-s.ctx.Done():
				return
			default:
				continue
			}
		}
		s.wg.Add(1)
		go s.handleTCPConn(conn)
	}
}

func (s *SyslogCollector) handleTCPConn(conn net.Conn) {
	defer s.wg.Done()
	defer conn.Close()
	scanner := bufio.NewScanner(conn)
	for scanner.Scan() {
		select {
		case <-s.ctx.Done():
			return
		default:
		}
		raw := scanner.Text()
		log := ParseSyslog(raw)
		log.Source = fmt.Sprintf("syslog:%s", conn.RemoteAddr().String())
		s.handler(log)
	}
}

// ParseSyslog parses a syslog message, trying RFC 5424 first, then RFC 3164.
func ParseSyslog(raw string) RawLog {
	log := RawLog{
		SourceType: "syslog",
		Raw:        raw,
		Timestamp:  time.Now().UTC(),
	}

	if len(raw) == 0 || raw[0] != '<' {
		log.Message = raw
		return log
	}

	// Extract PRI
	end := strings.Index(raw, ">")
	if end < 0 || end > 4 {
		log.Message = raw
		return log
	}
	priStr := raw[1:end]
	pri, err := strconv.Atoi(priStr)
	if err != nil {
		log.Message = raw
		return log
	}
	log.Facility = pri / 8
	log.Severity = pri % 8

	rest := raw[end+1:]

	// Try RFC 5424: starts with version number
	if len(rest) > 1 && rest[0] >= '1' && rest[0] <= '9' && rest[1] == ' ' {
		return parseSyslog5424(log, rest)
	}

	// Fallback to RFC 3164
	return parseSyslog3164(log, rest)
}

// parseSyslog5424 parses RFC 5424 format:
// VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP MSG
func parseSyslog5424(log RawLog, rest string) RawLog {
	parts := strings.SplitN(rest, " ", 7)
	if len(parts) < 7 {
		// Not enough fields, treat as message
		log.Message = rest
		return log
	}

	// parts[0] = version, parts[1] = timestamp, parts[2] = hostname
	// parts[3] = app-name, parts[4] = procid, parts[5] = msgid, parts[6] = msg

	ts, err := time.Parse(time.RFC3339, parts[1])
	if err != nil {
		ts, err = time.Parse("2006-01-02T15:04:05Z07:00", parts[1])
		if err != nil {
			ts = time.Now().UTC()
		}
	}
	log.Timestamp = ts

	if parts[2] != "-" {
		log.Hostname = parts[2]
	}
	if parts[3] != "-" {
		log.AppName = parts[3]
	}
	log.Message = parts[6]
	return log
}

// parseSyslog3164 parses RFC 3164 format:
// TIMESTAMP SP HOSTNAME SP MSG
func parseSyslog3164(log RawLog, rest string) RawLog {
	// Timestamp: "Mar 20 10:30:00" (15 chars)
	if len(rest) < 16 {
		log.Message = rest
		return log
	}

	tsStr := rest[:15]
	ts, err := time.Parse("Jan  2 15:04:05", tsStr)
	if err != nil {
		ts, err = time.Parse("Jan 2 15:04:05", tsStr)
		if err != nil {
			log.Message = rest
			return log
		}
	}
	// Set year to current year since RFC 3164 doesn't include it
	now := time.Now().UTC()
	ts = ts.AddDate(now.Year(), 0, 0)
	log.Timestamp = ts

	remaining := rest[16:]
	spaceIdx := strings.Index(remaining, " ")
	if spaceIdx < 0 {
		log.Hostname = remaining
		return log
	}
	log.Hostname = remaining[:spaceIdx]
	log.Message = remaining[spaceIdx+1:]

	// Try to extract app name from message like "sshd[1234]: msg"
	if colonIdx := strings.Index(log.Message, ":"); colonIdx > 0 {
		appPart := log.Message[:colonIdx]
		// Strip PID bracket
		if bracketIdx := strings.Index(appPart, "["); bracketIdx > 0 {
			appPart = appPart[:bracketIdx]
		}
		if len(appPart) > 0 && !strings.Contains(appPart, " ") {
			log.AppName = appPart
		}
	}

	return log
}
