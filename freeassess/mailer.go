package freeassess

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"fmt"
	"mime/multipart"
	"net"
	"net/smtp"
	"net/textproto"
	"strings"
	"time"
)

// SMTPMailer sends the two transactional emails over SMTP with STARTTLS, using
// the same mail transport the rest of zds-core is configured with (mirrors
// notify.EmailNotifier). It satisfies freeassess.Mailer.
type SMTPMailer struct {
	Host     string
	Port     int
	From     string
	FromName string
	Username string
	Password string
}

// SendConfirmation sends the double opt-in confirmation email. It is
// deliberately plain and single: a submitter who did not ask for this can
// simply ignore it, and no report content is included.
func (m *SMTPMailer) SendConfirmation(ctx context.Context, to, domain, confirmURL, unsubscribeURL string) error {
	subject := "Confirm your free security snapshot for " + domain
	body := `<!doctype html><html><body style="font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif;color:#1f2328;line-height:1.55">` +
		`<p>You (or someone) requested a free external security snapshot for <strong>` + htmlEsc(domain) + `</strong>.</p>` +
		`<p>To receive the report, confirm your email by clicking the link below. We only look at publicly available data and never connect to your systems.</p>` +
		`<p><a href="` + attrEsc(confirmURL) + `" style="display:inline-block;background:#0969da;color:#fff;padding:10px 18px;border-radius:6px;text-decoration:none">Confirm and run my snapshot</a></p>` +
		`<p style="color:#8b949e;font-size:13px">If you did not request this, no action is needed — nothing runs unless you click above. ` +
		`To make sure we never email you again, <a href="` + attrEsc(unsubscribeURL) + `" style="color:#8b949e">unsubscribe here</a>.</p>` +
		`</body></html>`
	return m.send(ctx, to, subject, body, "", nil)
}

// SendReport sends the finished report as an HTML email with the PDF attached.
func (m *SMTPMailer) SendReport(ctx context.Context, to, domain string, htmlBody []byte, pdf []byte, unsubscribeURL string) error {
	subject := "Your external security snapshot for " + domain
	return m.send(ctx, to, subject, string(htmlBody), "snapshot-"+safeFilename(domain)+".pdf", pdf)
}

// send delivers one message. If pdf is non-nil it is attached as a
// multipart/mixed part; otherwise a plain text/html message is sent.
func (m *SMTPMailer) send(ctx context.Context, to, subject, htmlBody, pdfName string, pdf []byte) error {
	addr := net.JoinHostPort(m.Host, fmt.Sprintf("%d", m.Port))

	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("email dial: %w", err)
	}
	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	}

	c, err := smtp.NewClient(conn, m.Host)
	if err != nil {
		conn.Close()
		return fmt.Errorf("email client: %w", err)
	}
	defer c.Close()

	if err := c.StartTLS(&tls.Config{ServerName: m.Host, MinVersion: tls.VersionTLS12}); err != nil {
		return fmt.Errorf("email starttls: %w", err)
	}
	if m.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.Username, m.Password, m.Host)); err != nil {
			return fmt.Errorf("email auth: %w", err)
		}
	}
	if err := c.Mail(m.From); err != nil {
		return fmt.Errorf("email mail from: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("email rcpt to: %w", err)
	}

	wc, err := c.Data()
	if err != nil {
		return fmt.Errorf("email data: %w", err)
	}

	msg, err := m.buildMessage(to, subject, htmlBody, pdfName, pdf)
	if err != nil {
		wc.Close()
		return err
	}
	if _, err := wc.Write(msg); err != nil {
		wc.Close()
		return fmt.Errorf("email write: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("email close: %w", err)
	}
	return c.Quit()
}

func (m *SMTPMailer) fromHeader() string {
	if m.FromName != "" {
		return fmt.Sprintf("%s <%s>", m.FromName, m.From)
	}
	return m.From
}

func (m *SMTPMailer) buildMessage(to, subject, htmlBody, pdfName string, pdf []byte) ([]byte, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", m.fromHeader())
	fmt.Fprintf(&b, "To: %s\r\n", to)
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	b.WriteString("MIME-Version: 1.0\r\n")

	if len(pdf) == 0 {
		b.WriteString("Content-Type: text/html; charset=UTF-8\r\n\r\n")
		b.WriteString(htmlBody)
		return []byte(b.String()), nil
	}

	mw := multipart.NewWriter(&bodyBuf{&b})
	fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=%s\r\n\r\n", mw.Boundary())

	// HTML part.
	htmlHdr := textproto.MIMEHeader{}
	htmlHdr.Set("Content-Type", "text/html; charset=UTF-8")
	pw, err := mw.CreatePart(htmlHdr)
	if err != nil {
		return nil, err
	}
	if _, err := pw.Write([]byte(htmlBody)); err != nil {
		return nil, err
	}

	// PDF attachment (base64, 76-char lines).
	attHdr := textproto.MIMEHeader{}
	attHdr.Set("Content-Type", "application/pdf")
	attHdr.Set("Content-Transfer-Encoding", "base64")
	attHdr.Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, pdfName))
	aw, err := mw.CreatePart(attHdr)
	if err != nil {
		return nil, err
	}
	if _, err := aw.Write([]byte(chunk76(base64.StdEncoding.EncodeToString(pdf)))); err != nil {
		return nil, err
	}
	if err := mw.Close(); err != nil {
		return nil, err
	}
	return []byte(b.String()), nil
}

// bodyBuf adapts a strings.Builder to io.Writer for multipart. The header line
// is written before parts, so multipart writes append after it.
type bodyBuf struct{ b *strings.Builder }

func (w *bodyBuf) Write(p []byte) (int, error) { return w.b.Write(p) }

func chunk76(s string) string {
	var out strings.Builder
	for len(s) > 76 {
		out.WriteString(s[:76])
		out.WriteString("\r\n")
		s = s[76:]
	}
	out.WriteString(s)
	out.WriteString("\r\n")
	return out.String()
}

func safeFilename(s string) string {
	r := strings.NewReplacer("/", "_", "\\", "_", "..", "_", " ", "_", ":", "_")
	return r.Replace(s)
}

// htmlEsc / attrEsc are small escapers for the confirmation email (which is
// assembled by string concatenation rather than html/template).
func htmlEsc(s string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(s)
}

func attrEsc(s string) string {
	return strings.NewReplacer("\"", "%22", "<", "%3C", ">", "%3E", " ", "%20").Replace(s)
}
