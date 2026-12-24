package email

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"
	"time"
)

func intakeHost() IntakeContext {
	return IntakeContext{TenantID: 7, Reporter: "local reviewer", CollectedAt: time.Date(2026, 9, 23, 12, 0, 0, 0, time.UTC)}
}
func intakeMessage(headers, body string) []byte {
	return []byte("From: Sender <sender@example.test>\r\n" + headers + "\r\n" + body)
}
func intakeMultipart(boundary string, parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "--%s\r\n%s\r\n", boundary, p)
	}
	fmt.Fprintf(&b, "--%s--\r\n", boundary)
	return b.String()
}
func mustIntake(t *testing.T, raw []byte) *IntakeResult {
	t.Helper()
	r, err := ParseRawMessage(raw, intakeHost())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestRawIntakeSimpleAndEncoded(t *testing.T) {
	for _, tc := range []struct {
		name, headers, body, subject string
		decoded                      int
	}{
		{"simple", "Subject: hello\r\nTo: recipient@example.test\r\n", "hello", "hello", 5},
		{"encoded", "Subject: =?UTF-8?B?Y2Fmw6k=?=\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n", "caf=C3=A9", "café", 5},
		{"adjacent words", "Subject: =?utf-8?Q?hello?= =?utf-8?Q?_world?=\r\nContent-Transfer-Encoding: base64\r\n", "aGVsbG8=", "hello world", 5},
	} {
		t.Run(tc.name, func(t *testing.T) {
			raw := intakeMessage(tc.headers, tc.body)
			before := bytes.Clone(raw)
			r := mustIntake(t, raw)
			sum := sha256.Sum256(raw)
			if r.Report.Subject != tc.subject || r.DecodedBytes != tc.decoded || r.Parts != 1 {
				t.Fatalf("unexpected metadata: %+v", r)
			}
			if r.Evidence.FileHash != hex.EncodeToString(sum[:]) || r.Evidence.FileSize != int64(len(raw)) || !bytes.Equal(raw, before) {
				t.Fatal("raw bytes/hash/size mismatch")
			}
			if r.Evidence.StoragePath != "" || r.Evidence.Filename != "" || r.Evidence.ID != 0 || !r.Evidence.CreatedAt.IsZero() {
				t.Fatal("invented storage metadata")
			}
			raw[0] = 'x'
			if r.Report.Headers[0] != 'F' {
				t.Fatal("retained mutable bytes")
			}
		})
	}
}

func TestRawIntakeClaimsStayUnverified(t *testing.T) {
	raw := intakeMessage("Subject: claim\r\nReceived: from x [192.0.2.1]\r\nAuthentication-Results: forged; spf=pass; dkim=pass; dmarc=pass\r\nDKIM-Signature: forged\r\nX-Tenant-ID: 999\r\nX-Reported-By: attacker\r\nDate: Mon, 01 Jan 1990 00:00:00 +0000\r\n", "https://example.invalid/do-not-visit")
	r := mustIntake(t, raw)
	host := intakeHost()
	if r.Authentication != "unverified" || r.Coverage != "metadata_only_unreviewed" || r.Report.Verdict != "unknown" || r.Report.Severity != "" || r.Report.SenderIP != "" || len(r.Report.URLs) != 0 {
		t.Fatal("invented security conclusion")
	}
	if r.Report.TenantID != host.TenantID || r.Evidence.TenantID != host.TenantID || r.Report.ReportedBy != host.Reporter || r.Evidence.CollectedBy != host.Reporter || !r.Report.ReportedAt.Equal(host.CollectedAt) || !r.Evidence.CollectedAt.Equal(host.CollectedAt) {
		t.Fatal("headers replaced host context")
	}
	if r.UntrustedReceivedIPClaim != "192.0.2.1" {
		t.Fatal("missing untrusted hop claim")
	}
	if !strings.Contains(r.Report.Headers, "spf=pass") {
		t.Fatal("lost original claim metadata")
	}
}

func TestRawIntakeRejectHeaders(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  []byte
	}{
		{"missing from", []byte("Subject: x\r\n\r\nbody")},
		{"empty from", []byte("From: \r\n\r\nbody")},
		{"duplicate from", intakeMessage("From: other@example.test\r\n", "")},
		{"multiple from", []byte("From: a@example.test, b@example.test\r\n\r\n")},
		{"duplicate subject", intakeMessage("Subject: a\r\nSubject: b\r\n", "")},
		{"duplicate same content type", intakeMessage("Content-Type: text/plain\r\nContent-Type: text/plain\r\n", "")},
		{"empty content type", intakeMessage("Content-Type: \r\n", "")},
		{"invalid address", intakeMessage("To: not-an-address\r\n", "")},
		{"empty recipient", intakeMessage("To: \r\n", "")},
		{"invalid reply", intakeMessage("Reply-To: invalid\r\n", "")},
		{"missing colon", intakeMessage("Subject no-colon\r\n", "")},
		{"space field name", intakeMessage("Subject : nope\r\n", "")},
		{"orphan continuation", []byte(" From: x@example.test\r\n\r\n")},
		{"missing separator", []byte("From: x@example.test\r\nSubject: hi")},
		{"nul", intakeMessage("Subject: x\x00y\r\n", "")},
		{"bare cr", intakeMessage("Subject: x\ry\r\n", "")},
		{"invalid utf8", intakeMessage("Subject: \xff\r\n", "")},
		{"unsupported header charset", intakeMessage("Subject: =?iso-8859-1?Q?caf=E9?=\r\n", "")},
		{"broken header encoding", intakeMessage("Subject: =?utf-8?B?%%%?=\r\n", "")},
		{"truncated header encoding", intakeMessage("Subject: =?utf-8?B?YQ==\r\n", "")},
		{"encoded newline", intakeMessage("Subject: =?utf-8?Q?a=0Ab?=\r\n", "")},
		{"false ascii", intakeMessage("Subject: =?us-ascii?B?w6k=?=\r\n", "")},
		{"resent identity", intakeMessage("Resent-From: b@example.test\r\n", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRawMessage(tc.raw, intakeHost())
			if err == nil || r != nil {
				t.Fatalf("accepted: %+v, %v", r, err)
			}
		})
	}
}

func TestRawIntakeAttachmentMetadata(t *testing.T) {
	attachment := "Content-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"../../do-not-read.exe\"\r\nContent-Transfer-Encoding: base64\r\n\r\nAAEC"
	inner := intakeMultipart("inner", "Content-Type: text/plain\r\n\r\nhello", attachment, attachment)
	body := intakeMultipart("outer", "Content-Type: multipart/mixed; boundary=inner\r\n\r\n"+inner)
	r := mustIntake(t, intakeMessage("Content-Type: multipart/mixed; boundary=outer\r\n", body))
	if r.Parts != 5 || len(r.Attachments) != 2 || r.DecodedBytes != 11 {
		t.Fatalf("unexpected counts: %+v", r)
	}
	for i, a := range r.Attachments {
		if a.Filename != "../../do-not-read.exe" || a.DecodedBytes != 3 || a.Part != 4+i || r.Report.Attachments[i] != a.Filename {
			t.Fatalf("bad metadata: %+v", a)
		}
	}
	// Encoded display names and filenames remain metadata, with no path cleanup.
	r = mustIntake(t, []byte("From: =?utf-8?Q?Test_User?= <a@example.test>\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename=\"=?utf-8?Q?x=3By.txt?=\"\r\n\r\nabc"))
	if !strings.Contains(r.Report.Sender, "Test User") || r.Attachments[0].Filename != "x;y.txt" {
		t.Fatal("encoded metadata lost")
	}
}

func TestRawIntakeRejectMIME(t *testing.T) {
	for _, tc := range []struct{ name, headers, body string }{
		{"unknown transfer", "Content-Transfer-Encoding: gzip\r\n", "abc"},
		{"malformed base64", "Content-Transfer-Encoding: base64\r\n", "YW!j"},
		{"truncated base64", "Content-Transfer-Encoding: base64\r\n", "YQ"},
		{"trailing base64", "Content-Transfer-Encoding: base64\r\n", "YQ==junk"},
		{"base64 pad bits", "Content-Transfer-Encoding: base64\r\n", "YR=="},
		{"bad qp", "Content-Transfer-Encoding: quoted-printable\r\n", "abc=XX"},
		{"truncated qp", "Content-Transfer-Encoding: quoted-printable\r\n", "abc="},
		{"unknown charset", "Content-Type: text/plain; charset=windows-1252\r\n", "abc"},
		{"utf8 malformed", "Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n", "\xff"},
		{"false 7bit", "Content-Type: text/plain; charset=utf-8\r\n", "café"},
		{"nested message", "Content-Type: message/rfc822\r\n", "From: x@example.test\r\n\r\nhi"},
		{"encoded multipart", "Content-Type: multipart/mixed; boundary=a\r\nContent-Transfer-Encoding: base64\r\n", "YWJj"},
		{"multipart subtype", "Content-Type: multipart/signed; boundary=a\r\n", ""},
		{"invalid media type", "Content-Type: nonsense\r\n", "abc"},
		{"illegal boundary", "Content-Type: multipart/mixed; boundary=\"bad@boundary\"\r\n", ""},
		{"missing boundary", "Content-Type: multipart/mixed\r\n", ""},
		{"truncated multipart", "Content-Type: multipart/mixed; boundary=a\r\n", "--a\r\n\r\ntext"},
		{"empty multipart", "Content-Type: multipart/mixed; boundary=a\r\n", "--a--\r\n"},
		{"duplicate params", "Content-Type: multipart/mixed; boundary=a; boundary=a\r\n", ""},
		{"extended filename", "Content-Disposition: attachment; filename*=utf-8''x.txt\r\n", ""},
		{"continued filename", "Content-Disposition: attachment; filename*0=x; filename*1=y\r\n", ""},
		{"conflicting filename", "Content-Type: application/octet-stream; name=x\r\nContent-Disposition: attachment; filename=y\r\n", ""},
		{"multipart attachment", "Content-Type: multipart/mixed; boundary=a\r\nContent-Disposition: attachment; filename=x\r\n", ""},
		{"duplicate part header", "Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", "Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nx")},
		{"malformed part header", "Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", "Broken\r\n\r\nx")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRawMessage(intakeMessage(tc.headers, tc.body), intakeHost())
			if err == nil || r != nil {
				t.Fatalf("accepted: %+v %v", r, err)
			}
		})
	}
}

func TestRawIntakeLimits(t *testing.T) {
	nested := func(n int) []byte {
		node := "Content-Type: text/plain\r\n\r\nx"
		for i := n; i > 0; i-- {
			b := fmt.Sprintf("b%d", i)
			node = "Content-Type: multipart/mixed; boundary=" + b + "\r\n\r\n" + intakeMultipart(b, node)
		}
		return append([]byte("From: a@example.test\r\n"), []byte(node)...)
	}
	for _, tc := range []struct {
		name   string
		raw    []byte
		wantOK bool
	}{
		{"raw max plus one", make([]byte, MaxIntakeBytes+1), false},
		{"header bytes", intakeMessage("X-Large: "+strings.Repeat("x", MaxIntakeHeaderBytes)+"\r\n", ""), false},
		{"header count", intakeMessage(strings.Repeat("X-A: b\r\n", MaxIntakeHeaders), ""), false},
		{"metadata", intakeMessage("Subject: "+strings.Repeat("a", MaxIntakeMetadataBytes+1)+"\r\n", ""), false},
		{"part exact", intakeMessage("", strings.Repeat("a", MaxIntakePartBytes)), true},
		{"part exceeded", intakeMessage("", strings.Repeat("a", MaxIntakePartBytes+1)), false},
		{"encoded part exceeded", intakeMessage("Content-Transfer-Encoding: base64\r\n", base64.StdEncoding.EncodeToString(bytes.Repeat([]byte("a"), MaxIntakePartBytes+1))), false},
		{"depth exact", nested(MaxIntakeDepth), true},
		{"depth exceeded", nested(MaxIntakeDepth + 1), false},
		{"part count exact", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", repeatPart("\r\nx", MaxIntakeParts-1)...)), true},
		{"part count exceeded", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", repeatPart("\r\nx", MaxIntakeParts)...)), false},
		{"attachment exact", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", repeatPart("Content-Disposition: attachment\r\n\r\nx", MaxIntakeAttachments)...)), true},
		{"attachment exceeded", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", repeatPart("Content-Disposition: attachment\r\n\r\nx", MaxIntakeAttachments+1)...)), false},
		{"total decoded exact", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", repeatPart("\r\n"+strings.Repeat("x", MaxIntakePartBytes), 2)...)), true},
		{"total decoded exceeded", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", "\r\n"+strings.Repeat("x", MaxIntakePartBytes), "\r\n"+strings.Repeat("y", MaxIntakePartBytes), "\r\nx")), false},
		{"wire part header", intakeMessage("Content-Type: multipart/mixed; boundary=a\r\n", intakeMultipart("a", "X-Fold: x\r\n "+strings.Repeat(" ", MaxIntakeHeaderBytes)+"\r\n\r\nx")), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := ParseRawMessage(tc.raw, intakeHost())
			if (err == nil) != tc.wantOK || (err != nil && r != nil) {
				t.Fatalf("wantOK=%v, error=%v", tc.wantOK, err)
			}
		})
	}
}
func repeatPart(part string, n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = part
	}
	return out
}

func TestRawIntakeTenantIsolation(t *testing.T) {
	raw := intakeMessage("X-Tenant-ID: 99\r\n", "synthetic")
	for i := int64(1); i <= 20; i++ {
		t.Run(fmt.Sprint(i), func(t *testing.T) {
			t.Parallel()
			h := intakeHost()
			h.TenantID = i
			h.Reporter = fmt.Sprintf("reviewer-%d", i)
			r, err := ParseRawMessage(raw, h)
			if err != nil {
				t.Fatal(err)
			}
			if r.Report.TenantID != i || r.Evidence.TenantID != i || r.Report.ReportedBy != h.Reporter {
				t.Fatal("cross-request state")
			}
		})
	}
}

func TestRawIntakeContextRequired(t *testing.T) {
	for _, h := range []IntakeContext{{}, {TenantID: -1, Reporter: "x", CollectedAt: intakeHost().CollectedAt}, {TenantID: 1, CollectedAt: intakeHost().CollectedAt}, {TenantID: 1, Reporter: "x"}, {TenantID: 1, Reporter: "x\nspoof", CollectedAt: intakeHost().CollectedAt}} {
		r, err := ParseRawMessage(intakeMessage("", "x"), h)
		if err == nil || r != nil {
			t.Fatal("invalid host accepted")
		}
	}
}

// A source-level boundary check complements synthetic runtime tests: the intake
// has no I/O/execution APIs, and its only chain call is the pure content hash.
func TestRawIntakeNoEffectAPIs(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "intake.go", nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	allowed := map[string]bool{}
	for _, s := range []string{"bytes", "encoding/base64", "encoding/hex", "errors", "io", "mime", "mime/multipart", "mime/quotedprintable", "net/mail", "net/textproto", "strings", "time", "unicode/utf8", "github.com/saintzeroday/zds-core/chain", "github.com/saintzeroday/zds-core/forensic"} {
		allowed[s] = true
	}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil || !allowed[p] || imp.Name != nil {
			t.Errorf("unexpected dependency %s", imp.Path.Value)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		s, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		p, ok := s.X.(*ast.Ident)
		if !ok {
			return true
		}
		if p.Name == "chain" && s.Sel.Name != "Hash" || p.Name == "forensic" && s.Sel.Name != "EvidenceItem" {
			t.Errorf("unexpected effect-capable reference: %s.%s", p.Name, s.Sel.Name)
		}
		return true
	})
}
