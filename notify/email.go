package notify

import (
	"context"
	"crypto/tls"
	"fmt"
	"net"
	"net/smtp"
	"strings"
)

// EmailConfig holds SMTP connection settings.
type EmailConfig struct {
	Host     string   // SMTP server hostname
	Port     int      // SMTP server port (typically 587 for STARTTLS)
	From     string   // Sender address
	To       []string // Recipient addresses
	Username string   // SMTP auth username
	Password string   // SMTP auth password
}

// EmailNotifier sends alerts via SMTP with STARTTLS.
type EmailNotifier struct {
	cfg EmailConfig
}

// NewEmailNotifier creates a notifier that sends email via SMTP.
func NewEmailNotifier(cfg EmailConfig) *EmailNotifier {
	return &EmailNotifier{cfg: cfg}
}

// Name returns the notifier name.
func (e *EmailNotifier) Name() string { return "email" }

// severityStyle returns inline CSS color for the severity badge.
func severityStyle(sev string) string {
	switch sev {
	case "critical":
		return "background-color:#FF0000;color:#FFFFFF;padding:4px 8px;border-radius:4px;font-weight:bold"
	case "high":
		return "background-color:#FF8C00;color:#FFFFFF;padding:4px 8px;border-radius:4px;font-weight:bold"
	case "medium":
		return "background-color:#FFD700;color:#000000;padding:4px 8px;border-radius:4px;font-weight:bold"
	case "low":
		return "background-color:#00CC00;color:#FFFFFF;padding:4px 8px;border-radius:4px;font-weight:bold"
	default:
		return "background-color:#808080;color:#FFFFFF;padding:4px 8px;border-radius:4px"
	}
}

// Send delivers the alert as an HTML email via SMTP with STARTTLS.
func (e *EmailNotifier) Send(_ context.Context, alert Alert) error {
	addr := net.JoinHostPort(e.cfg.Host, fmt.Sprintf("%d", e.cfg.Port))

	conn, err := net.Dial("tcp", addr)
	if err != nil {
		return fmt.Errorf("email dial: %w", err)
	}

	c, err := smtp.NewClient(conn, e.cfg.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("email client: %w", err)
	}
	defer c.Close()

	tlsConfig := &tls.Config{ServerName: e.cfg.Host, MinVersion: tls.VersionTLS12}
	if err := c.StartTLS(tlsConfig); err != nil {
		return fmt.Errorf("email starttls: %w", err)
	}

	if e.cfg.Username != "" {
		auth := smtp.PlainAuth("", e.cfg.Username, e.cfg.Password, e.cfg.Host)
		if err := c.Auth(auth); err != nil {
			return fmt.Errorf("email auth: %w", err)
		}
	}

	if err := c.Mail(e.cfg.From); err != nil {
		return fmt.Errorf("email mail from: %w", err)
	}
	for _, to := range e.cfg.To {
		if err := c.Rcpt(to); err != nil {
			return fmt.Errorf("email rcpt to: %w", err)
		}
	}

	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("email data: %w", err)
	}

	subject := fmt.Sprintf("[%s] %s", strings.ToUpper(alert.Severity), alert.Title)
	body := buildHTMLBody(alert)

	msg := fmt.Sprintf("From: %s\r\nTo: %s\r\nSubject: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/html; charset=UTF-8\r\n\r\n%s",
		e.cfg.From,
		strings.Join(e.cfg.To, ", "),
		subject,
		body,
	)

	if _, err := fmt.Fprint(wc, msg); err != nil {
		wc.Close()
		return fmt.Errorf("email write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("email close: %w", err)
	}

	return c.Quit()
}

func buildHTMLBody(alert Alert) string {
	var sb strings.Builder
	sb.WriteString(`<html><body style="font-family:sans-serif;padding:16px">`)
	sb.WriteString(fmt.Sprintf(`<h2>%s</h2>`, alert.Title))
	sb.WriteString(fmt.Sprintf(`<p><span style="%s">%s</span></p>`, severityStyle(alert.Severity), strings.ToUpper(alert.Severity)))
	sb.WriteString(fmt.Sprintf(`<p>%s</p>`, alert.Message))
	if alert.Source != "" {
		sb.WriteString(fmt.Sprintf(`<p><strong>Source:</strong> %s</p>`, alert.Source))
	}
	if len(alert.Fields) > 0 {
		sb.WriteString(`<table border="1" cellpadding="4" cellspacing="0" style="border-collapse:collapse">`)
		for k, v := range alert.Fields {
			sb.WriteString(fmt.Sprintf(`<tr><td><strong>%s</strong></td><td>%s</td></tr>`, k, v))
		}
		sb.WriteString(`</table>`)
	}
	sb.WriteString(`<hr><p style="color:#888;font-size:12px">ZDS Core Notification</p>`)
	sb.WriteString(`</body></html>`)
	return sb.String()
}
