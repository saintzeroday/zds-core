package email

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"net/textproto"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/saintzeroday/zds-core/chain"
	"github.com/saintzeroday/zds-core/forensic"
)

// Fixed ceilings apply per call; callers must also bound acquisition before
// allocating raw. No decoder, file, network, provider or execution hook is exposed.
const (
	MaxIntakeBytes         = 1 << 20
	MaxIntakeHeaderBytes   = 32 << 10
	MaxIntakeHeaders       = 200
	MaxIntakeParts         = 64        // includes multipart containers and the root
	MaxIntakeDepth         = 4         // root is depth zero
	MaxIntakePartBytes     = 256 << 10 // decoded leaf
	MaxIntakeDecodedBytes  = 512 << 10 // all decoded leaves
	MaxIntakeAttachments   = 32
	MaxIntakeMetadataBytes = 1024
)

// IntakeContext is supplied by the host, never populated from message headers.
// Supplying a tenant is not authorization: the host must authenticate and scope it.
type IntakeContext struct {
	TenantID    int64
	Reporter    string
	CollectedAt time.Time
}

// AttachmentMetadata describes an opaque decoded MIME leaf. Filename is untrusted
// text, never a path; duplicate/traversal names are retained in wire order.
type AttachmentMetadata struct {
	Part         int    `json:"part"`
	Filename     string `json:"filename"`
	MediaType    string `json:"media_type"`
	DecodedBytes int    `json:"decoded_bytes"`
}

// IntakeResult adapts existing models without storing bytes or asserting custody.
// Coverage remains metadata_only_unreviewed even on success. Authentication is
// always unverified; content (including HTML, archives and URLs) is never analyzed.
type IntakeResult struct {
	Report                   PhishingReport        `json:"report"`
	Evidence                 forensic.EvidenceItem `json:"evidence"`
	Attachments              []AttachmentMetadata  `json:"attachment_metadata"`
	Coverage                 string                `json:"coverage"`
	Authentication           string                `json:"authentication"`
	UntrustedReceivedIPClaim string                `json:"untrusted_received_ip_claim"`
	Parts                    int                   `json:"parts"`
	DecodedBytes             int                   `json:"decoded_bytes"`
}

// ParseRawMessage parses explicitly supplied bytes with fixed resource limits.
// It returns nil on any error, never a partial report. Raw SHA-256 and size cover
// every original byte, including MIME preambles/epilogues. The input is not changed
// or retained. The host must not mutate raw concurrently with this call.
// Headers are private, unredacted metadata: shared egress policy is required
// before forwarding any result to a model/provider or another destination.
func ParseRawMessage(raw []byte, host IntakeContext) (*IntakeResult, error) {
	if host.TenantID <= 0 || host.CollectedAt.IsZero() || strings.TrimSpace(host.Reporter) == "" || len(host.Reporter) > MaxIntakeMetadataBytes || !validText(host.Reporter) {
		return nil, errors.New("invalid intake context")
	}
	if len(raw) == 0 || len(raw) > MaxIntakeBytes {
		return nil, errors.New("raw message size limit")
	}
	// Validate raw header syntax/bounds before net/mail's more permissive reader.
	headerEnd, err := intakeHeaderEnd(raw)
	if err != nil {
		return nil, err
	}
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return nil, errors.New("malformed message headers")
	}
	h := textproto.MIMEHeader(msg.Header)
	if err := validateIntakeHeaders(h); err != nil {
		return nil, err
	}
	from, err := intakeAddresses(h, "From", true)
	if err != nil {
		return nil, err
	}
	recipients := []string{}
	for _, field := range []string{"To", "Cc", "Bcc"} {
		a, err := intakeAddresses(h, field, false)
		if err != nil {
			return nil, err
		}
		if a != "" {
			recipients = append(recipients, a)
		}
	}
	for _, field := range []string{"Sender", "Reply-To"} {
		if _, err := intakeAddresses(h, field, false); err != nil {
			return nil, err
		}
	}
	subject, err := decodeIntakeHeader(h.Get("Subject"))
	if err != nil {
		return nil, err
	}
	hash := chain.Hash(raw)
	result := &IntakeResult{
		Report:   PhishingReport{TenantID: host.TenantID, ReportedBy: host.Reporter, ReportedAt: host.CollectedAt, Sender: from, Recipients: strings.Join(recipients, ", "), Subject: subject, Headers: string(raw[:headerEnd]), Verdict: "unknown"},
		Evidence: forensic.EvidenceItem{TenantID: host.TenantID, Type: "artifact", FileHash: hex.EncodeToString(hash[:]), FileSize: int64(len(raw)), CollectedBy: host.Reporter, CollectedAt: host.CollectedAt, Description: "host-supplied raw message bytes; metadata only; not stored or authenticated"},
		Coverage: "metadata_only_unreviewed", Authentication: "unverified",
		UntrustedReceivedIPClaim: ExtractSenderIP(string(raw[:headerEnd])),
	}
	// SenderIP deliberately stays empty: a Received claim is not sender identity.
	if err := result.readMIME(h, msg.Body, 0); err != nil {
		return nil, err
	}
	return result, nil
}

// intakeHeaderEnd requires explicit CRLF or LF header termination, valid field
// names and no control bytes; it bounds wire bytes (including folded whitespace).
func intakeHeaderEnd(raw []byte) (int, error) {
	pos, fields := 0, 0
	for pos < len(raw) {
		n := bytes.IndexByte(raw[pos:], '\n')
		if n < 0 {
			break
		}
		end := pos + n + 1
		if end > MaxIntakeHeaderBytes {
			return 0, errors.New("header byte limit")
		}
		line := raw[pos : pos+n]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) == 0 {
			return end, nil
		}
		if !validText(string(line)) {
			return 0, errors.New("invalid header text")
		}
		if line[0] == ' ' || line[0] == '\t' {
			if fields == 0 {
				return 0, errors.New("orphan header continuation")
			}
		} else {
			colon := bytes.IndexByte(line, ':')
			if colon < 1 {
				return 0, errors.New("malformed header field")
			}
			for _, c := range line[:colon] {
				if c < 33 || c > 126 || c == ':' {
					return 0, errors.New("invalid header name")
				}
			}
			fields++
			if fields > MaxIntakeHeaders {
				return 0, errors.New("header count limit")
			}
		}
		pos = end
	}
	return 0, errors.New("missing header terminator")
}

func validateIntakeHeaders(h textproto.MIMEHeader) error {
	count, size := 0, 0
	for k, vs := range h {
		// All duplicate fields are rejected except hop/authentication claims and X-*
		// extension metadata. Even identical singleton duplicates are ambiguous.
		repeatable := k == "Received" || k == "Authentication-Results" || k == "Dkim-Signature" || strings.HasPrefix(k, "X-")
		if len(vs) > 1 && !repeatable {
			return errors.New("duplicate singleton header")
		}
		if strings.HasPrefix(k, "Resent-") {
			return errors.New("resent headers unsupported")
		}
		for _, v := range vs {
			if (strings.HasPrefix(k, "Content-") || k == "Mime-Version") && strings.TrimSpace(v) == "" {
				return errors.New("empty content header")
			}
			count++
			size += len(k) + len(v) + 4
			if !validText(v) {
				return errors.New("invalid header text")
			}
		}
	}
	if count > MaxIntakeHeaders || size > MaxIntakeHeaderBytes {
		return errors.New("mime header limit")
	}
	return nil
}

func validText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if c < 32 && c != '\t' || c == 127 {
			return false
		}
	}
	return true
}

func decodeIntakeHeader(s string) (string, error) {
	// DecodeHeader tolerates malformed encoded words. Check each candidate with
	// Decode first so malformed/unsupported declarations cannot silently pass.
	decoder := new(mime.WordDecoder)
	for rest := s; ; {
		start := strings.Index(rest, "=?")
		if start < 0 {
			break
		}
		rest = rest[start:]
		end := strings.Index(rest, "?=")
		if end < 0 {
			return "", errors.New("malformed encoded header")
		}
		word := rest[:end+2]
		fields := strings.Split(word, "?")
		if len(fields) != 5 || !(strings.EqualFold(fields[1], "utf-8") || strings.EqualFold(fields[1], "us-ascii")) {
			return "", errors.New("unsupported header charset or encoding")
		}
		decoded, err := decoder.Decode(word)
		if err != nil || !validText(decoded) {
			return "", errors.New("malformed encoded header")
		}
		if strings.EqualFold(fields[1], "us-ascii") && !asciiBytes([]byte(decoded)) {
			return "", errors.New("non-ascii header")
		}
		rest = rest[end+2:]
	}
	decoded, err := decoder.DecodeHeader(s)
	if err != nil || !validText(decoded) || len(decoded) > MaxIntakeMetadataBytes {
		return "", errors.New("invalid or oversized metadata")
	}
	return decoded, nil
}

func intakeAddresses(h textproto.MIMEHeader, field string, required bool) (string, error) {
	vs := h.Values(field)
	if len(vs) == 0 && !required {
		return "", nil
	}
	if len(vs) != 1 || strings.TrimSpace(vs[0]) == "" {
		return "", errors.New("missing or ambiguous address header")
	}
	// Validate encoded words without decoding address delimiters before parsing.
	if _, err := decodeIntakeHeader(vs[0]); err != nil {
		return "", err
	}
	addresses, err := new(mail.AddressParser).ParseList(vs[0])
	if err != nil || len(addresses) == 0 || len(addresses) > 32 || (field == "From" || field == "Sender") && len(addresses) != 1 {
		return "", errors.New("malformed or ambiguous address header")
	}
	out := make([]string, 0, len(addresses))
	for _, a := range addresses {
		out = append(out, a.String())
	}
	return strings.Join(out, ", "), nil
}

func asciiBytes(b []byte) bool {
	for _, c := range b {
		if c > 127 {
			return false
		}
	}
	return true
}

// Plain MIME parameters only. RFC2231 extensions/continuations are rejected
// explicitly; accepting a fallback while losing an extended filename is ambiguous.
func intakeMedia(value, fallback string) (string, map[string]string, error) {
	if value == "" {
		return fallback, map[string]string{}, nil
	}
	kind, params, err := mime.ParseMediaType(value)
	if err != nil {
		return "", nil, errors.New("malformed mime parameters")
	}
	// ParseMediaType can prefer filename* over filename and collapse duplicates.
	// Restrict parameter syntax before trusting that map. Quoted semicolons are
	// supported by the standard scanner below, not strings.Split.
	rest := value
	quoted, escape := false, false
	segments := []string{}
	start := 0
	for i, c := range rest {
		if escape {
			escape = false
			continue
		}
		if quoted && c == '\\' {
			escape = true
			continue
		}
		if c == '"' {
			quoted = !quoted
		}
		if c == ';' && !quoted {
			segments = append(segments, rest[start:i])
			start = i + 1
		}
	}
	segments = append(segments, rest[start:])
	seen := map[string]bool{}
	for _, seg := range segments[1:] {
		k, _, ok := strings.Cut(seg, "=")
		k = strings.ToLower(strings.TrimSpace(k))
		if !ok || strings.Contains(k, "*") || seen[k] {
			return "", nil, errors.New("unsupported or duplicate mime parameter")
		}
		seen[k] = true
	}
	for _, v := range params {
		if len(v) > MaxIntakeMetadataBytes || !validText(v) {
			return "", nil, errors.New("invalid mime metadata")
		}
	}
	return kind, params, nil
}

func (r *IntakeResult) readMIME(h textproto.MIMEHeader, body io.Reader, depth int) error {
	if depth > MaxIntakeDepth {
		return errors.New("mime depth limit")
	}
	r.Parts++
	if r.Parts > MaxIntakeParts {
		return errors.New("mime part count limit")
	}
	if err := validateIntakeHeaders(h); err != nil {
		return err
	}
	if v := h.Get("Mime-Version"); v != "" && v != "1.0" {
		return errors.New("unsupported mime version")
	}
	media, params, err := intakeMedia(h.Get("Content-Type"), "text/plain")
	if err != nil {
		return err
	}
	if strings.Count(media, "/") != 1 || len(media) > MaxIntakeMetadataBytes {
		return errors.New("invalid content type")
	}
	disposition, dp, err := intakeMedia(h.Get("Content-Disposition"), "")
	if err != nil {
		return err
	}
	if disposition != "" && disposition != "inline" && disposition != "attachment" {
		return errors.New("unsupported disposition")
	}
	name := dp["filename"]
	if n := params["name"]; n != "" {
		if name != "" && name != n {
			return errors.New("conflicting attachment names")
		}
		name = n
	}
	name, err = decodeIntakeHeader(name)
	if err != nil {
		return err
	}
	encoding := strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding")))
	if strings.HasPrefix(media, "multipart/") {
		if params["charset"] != "" {
			return errors.New("multipart charset unsupported")
		}
		if media != "multipart/mixed" && media != "multipart/alternative" && media != "multipart/related" {
			return errors.New("unsupported multipart subtype")
		}
		if encoding != "" && encoding != "7bit" && encoding != "8bit" {
			return errors.New("encoded multipart unsupported")
		}
		boundary := params["boundary"]
		if boundary == "" || len(boundary) > 70 || new(multipart.Writer).SetBoundary(boundary) != nil {
			return errors.New("invalid multipart boundary")
		}
		// Containers with filenames/dispositions are not flattened into fake leaves.
		if name != "" || disposition == "attachment" {
			return errors.New("multipart attachment unsupported")
		}
		wire, err := io.ReadAll(io.LimitReader(body, MaxIntakeBytes+1))
		if err != nil || len(wire) > MaxIntakeBytes {
			return errors.New("multipart wire byte limit")
		}
		// Preflight exact wire headers before the standard MIME reader unfolds
		// them (which otherwise discards potentially huge folded whitespace).
		marker := []byte("--" + boundary)
		offset, childrenOnWire := 0, 0
		for offset < len(wire) {
			n := bytes.IndexByte(wire[offset:], '\n')
			if n < 0 {
				break
			}
			next := offset + n + 1
			line := bytes.TrimRight(wire[offset:offset+n], " \t\r")
			if bytes.Equal(line, marker) {
				childrenOnWire++
				if childrenOnWire > MaxIntakeParts {
					return errors.New("mime part count limit")
				}
				if _, err := intakeHeaderEnd(wire[next:]); err != nil {
					return err
				}
			}
			offset = next
		}
		mr := multipart.NewReader(bytes.NewReader(wire), boundary)
		children := 0
		for {
			part, err := mr.NextRawPart()
			if err == io.EOF {
				if children == 0 {
					return errors.New("empty multipart")
				}
				return nil
			}
			if err != nil {
				return errors.New("malformed or truncated multipart")
			}
			children++
			if err := r.readMIME(part.Header, part, depth+1); err != nil {
				return err
			}
		}
	}
	if strings.HasPrefix(media, "message/") {
		return errors.New("nested message unsupported")
	}
	wire, err := io.ReadAll(io.LimitReader(body, MaxIntakeBytes+1))
	if err != nil || len(wire) > MaxIntakeBytes {
		return errors.New("part wire byte limit")
	}
	body = bytes.NewReader(wire)
	var decoded io.Reader = body
	switch encoding {
	case "", "7bit", "8bit", "binary":
	case "base64":
		decoded = base64.NewDecoder(base64.StdEncoding.Strict(), body)
	case "quoted-printable":
		// The standard reader deliberately tolerates some invalid escapes.
		// Reject those first instead of silently calling the payload decoded.
		for i := 0; i < len(wire); i++ {
			if wire[i] != '=' {
				continue
			}
			if i+1 < len(wire) && wire[i+1] == '\n' {
				i++
				continue
			}
			if i+2 < len(wire) && wire[i+1] == '\r' && wire[i+2] == '\n' {
				i += 2
				continue
			}
			if i+2 >= len(wire) || !intakeHex(wire[i+1]) || !intakeHex(wire[i+2]) {
				return errors.New("malformed quoted-printable")
			}
			i += 2
		}
		decoded = quotedprintable.NewReader(body)
	default:
		return errors.New("unsupported transfer encoding")
	}
	budget := MaxIntakePartBytes
	if remaining := MaxIntakeDecodedBytes - r.DecodedBytes; remaining < budget {
		budget = remaining
	}
	data, err := io.ReadAll(io.LimitReader(decoded, int64(budget)+1))
	if err != nil {
		return errors.New("malformed or truncated transfer encoding")
	}
	if len(data) > budget {
		return errors.New("decoded byte limit")
	}
	if (encoding == "" || encoding == "7bit") && !asciiBytes(data) {
		return errors.New("non-ascii 7bit content")
	}
	if strings.HasPrefix(media, "text/") {
		charset := strings.ToLower(params["charset"])
		switch charset {
		case "", "us-ascii":
			if !asciiBytes(data) {
				return errors.New("non-ascii text")
			}
		case "utf-8":
			if !utf8.Valid(data) {
				return errors.New("invalid utf-8 text")
			}
		default:
			return errors.New("unsupported text charset")
		}
	} else if params["charset"] != "" {
		return errors.New("charset on opaque content unsupported")
	}
	r.DecodedBytes += len(data)
	if disposition == "attachment" || name != "" || !strings.HasPrefix(media, "text/") {
		if len(r.Attachments) >= MaxIntakeAttachments {
			return errors.New("attachment count limit")
		}
		r.Attachments = append(r.Attachments, AttachmentMetadata{Part: r.Parts, Filename: name, MediaType: media, DecodedBytes: len(data)})
		r.Report.Attachments = append(r.Report.Attachments, name)
	}
	return nil
}

func intakeHex(c byte) bool {
	return c >= '0' && c <= '9' || c >= 'A' && c <= 'F' || c >= 'a' && c <= 'f'
}
