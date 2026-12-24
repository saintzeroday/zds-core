// Package malcolm imports bounded CISA/INL Malcolm document-lookup responses.
// Parsing never executes tools, opens packet payloads or contacts a network.
package malcolm

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	MaxBytes        = 8 << 20
	MaxDocuments    = 500
	UpstreamVersion = "26.10.0"
	UpstreamCommit  = "c6160d8e3101c017a45df9d40504ece3da047f43"
)

type Document struct {
	Index           string          `json:"index"`
	ID              string          `json:"id"`
	Source          json.RawMessage `json:"source"`
	SHA256          string          `json:"sha256"`
	Timestamp       time.Time       `json:"timestamp"`
	SourceIP        string          `json:"source_ip"`
	DestinationIP   string          `json:"destination_ip"`
	DestinationPort int             `json:"destination_port"`
	Transport       string          `json:"transport"`
	Provider        string          `json:"provider,omitempty"`
	CommunityID     string          `json:"community_id,omitempty"`
	ZeekUID         string          `json:"zeek_uid,omitempty"`
	Kind            string          `json:"kind"`
	Signature       string          `json:"signature,omitempty"`
	SignatureID     string          `json:"signature_id,omitempty"`
	Severity        string          `json:"severity,omitempty"`
}

type Batch struct{ Documents []Document }

func Hash(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }

// SameCaptureSource compares parsed source documents while excluding only a
// valid event.ingested timestamp. Malcolm may replay that processing metadata
// after restart. Callers retain both raw snapshots; all other fields must match.
func SameCaptureSource(original, current json.RawMessage) bool {
	canonical := func(input json.RawMessage) ([]byte, error) {
		if len(input) == 0 || len(input) > 256<<10 {
			return nil, errors.New("malcolm source size out of bounds")
		}
		decoder := json.NewDecoder(bytes.NewReader(input))
		decoder.UseNumber()
		var source map[string]any
		if err := decoder.Decode(&source); err != nil || source == nil {
			return nil, errors.New("invalid stored malcolm source")
		}
		if _, err := decoder.Token(); err != io.EOF {
			return nil, errors.New("trailing stored malcolm source")
		}
		if event := object(source, "event"); event != nil {
			if ingested, exists := event["ingested"]; exists {
				text, ok := ingested.(string)
				if !ok || len(text) > 64 {
					return nil, errors.New("invalid malcolm ingestion timestamp")
				}
				if _, err := time.Parse(time.RFC3339Nano, text); err != nil {
					return nil, errors.New("invalid malcolm ingestion timestamp")
				}
				delete(event, "ingested")
				if len(event) == 0 {
					delete(source, "event")
				}
			}
		}
		return json.Marshal(source)
	}
	one, err := canonical(original)
	if err != nil {
		return false
	}
	two, err := canonical(current)
	return err == nil && bytes.Equal(one, two)
}

// validateJSON rejects duplicate keys, deep nesting and trailing JSON before
// decoding. Upstream extensions remain allowed; ambiguous identities do not.
func validateJSON(b []byte) error {
	if len(b) == 0 || len(b) > MaxBytes || !utf8.Valid(b) {
		return errors.New("malcolm document size or encoding invalid")
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var walk func(int, malcolmJSONShape) error
	walk = func(depth int, shape malcolmJSONShape) error {
		if depth > 32 {
			return errors.New("malcolm json nesting exceeds limit")
		}
		t, err := d.Token()
		if err != nil {
			return errors.New("invalid malcolm json")
		}
		if delim, ok := t.(json.Delim); ok {
			switch delim {
			case '{':
				seen := map[string]bool{}
				var consumed map[string]bool
				if shape != malcolmJSONOpaque {
					consumed = make(map[string]bool)
				}
				for d.More() {
					key, e := d.Token()
					if e != nil {
						return e
					}
					k, ok := key.(string)
					if !ok || seen[strings.ToLower(k)] {
						return errors.New("duplicate malcolm json key")
					}
					seen[strings.ToLower(k)] = true
					child := malcolmJSONOpaque
					if shape != malcolmJSONOpaque {
						folded := foldMalcolmJSONName(k)
						var known bool
						child, known = malcolmJSONField(shape, folded)
						if known {
							if consumed[folded] {
								return errors.New("duplicate malcolm json key")
							}
							consumed[folded] = true
						}
					}
					if e = walk(depth+1, child); e != nil {
						return e
					}
				}
			case '[':
				element := malcolmJSONOpaque
				if shape == malcolmJSONResults {
					element = malcolmJSONHit
				}
				for d.More() {
					if e := walk(depth+1, element); e != nil {
						return e
					}
				}
			default:
				return errors.New("invalid malcolm json delimiter")
			}
			_, err = d.Token()
			return err
		}
		return nil
	}
	if err := walk(0, malcolmJSONResponse); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing malcolm json")
	}
	return nil
}

// Only struct-decoded envelopes consume case-insensitive field aliases. Keep
// the existing duplicate policy for opaque source maps and upstream extensions.
type malcolmJSONShape uint8

const (
	malcolmJSONOpaque malcolmJSONShape = iota
	malcolmJSONResponse
	malcolmJSONResults
	malcolmJSONHit
	malcolmJSONTotal
	malcolmJSONShards
)

// foldMalcolmJSONName selects the smallest rune in each Unicode simple-fold
// cycle, matching the decoder's case-insensitive names in linear key length.
func foldMalcolmJSONName(name string) string {
	var folded strings.Builder
	folded.Grow(len(name))
	for _, r := range name {
		for {
			next := unicode.SimpleFold(r)
			if next <= r {
				r = next
				break
			}
			r = next
		}
		folded.WriteRune(r)
	}
	return folded.String()
}

func malcolmJSONField(parent malcolmJSONShape, key string) (malcolmJSONShape, bool) {
	switch parent {
	case malcolmJSONResponse:
		switch key {
		case "RESULTS":
			return malcolmJSONResults, true
		case "TOTAL":
			return malcolmJSONTotal, true
		case "SHARDS":
			return malcolmJSONShards, true
		case "TIMED_OUT":
			return malcolmJSONOpaque, true
		}
	case malcolmJSONHit:
		switch key {
		case "_INDEX", "_ID", "_SOURCE":
			return malcolmJSONOpaque, true
		}
	case malcolmJSONTotal:
		switch key {
		case "VALUE", "RELATION":
			return malcolmJSONOpaque, true
		}
	case malcolmJSONShards:
		switch key {
		case "TOTAL", "SUCCESSFUL", "FAILED", "FAILURES":
			return malcolmJSONOpaque, true
		}
	}
	return malcolmJSONOpaque, false
}

// Parse accepts native /mapi/document output. A complete page is required: no
// shard failures, timeouts, unknown totals or omitted matches. A valid empty
// search is represented by an empty Documents slice, never a clean bill of health.
func Parse(b []byte) (*Batch, error) {
	if err := validateJSON(b); err != nil {
		return nil, err
	}
	var response struct {
		Results *[]struct {
			Index  string         `json:"_index"`
			ID     string         `json:"_id"`
			Source map[string]any `json:"_source"`
		} `json:"results"`
		Total *struct {
			Value    *int   `json:"value"`
			Relation string `json:"relation"`
		} `json:"total"`
		Shards *struct {
			Total      *int              `json:"total"`
			Successful *int              `json:"successful"`
			Failed     *int              `json:"failed"`
			Failures   []json.RawMessage `json:"failures"`
		} `json:"shards"`
		TimedOut *bool `json:"timed_out"`
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	if err := d.Decode(&response); err != nil {
		return nil, errors.New("invalid malcolm document response")
	}
	s := response.Shards
	if response.Results == nil || response.TimedOut == nil || *response.TimedOut || s == nil || s.Total == nil || s.Successful == nil || s.Failed == nil || *s.Total < 0 || *s.Successful != *s.Total || *s.Failed != 0 || len(s.Failures) > 0 || response.Total == nil || response.Total.Value == nil || response.Total.Relation != "eq" || *response.Total.Value != len(*response.Results) || len(*response.Results) > MaxDocuments {
		return nil, errors.New("malcolm search incomplete or unknown; export all matches or narrow the time range")
	}
	batch := &Batch{Documents: []Document{}}
	seen := map[string]bool{}
	for _, hit := range *response.Results {
		if !identifier(hit.Index, 256) || !identifier(hit.ID, 512) || hit.Source == nil {
			return nil, errors.New("invalid malcolm document identity")
		}
		key := hit.Index + "\x00" + hit.ID
		if seen[key] {
			return nil, errors.New("duplicate malcolm document identity")
		}
		seen[key] = true
		canonical, err := json.Marshal(hit.Source)
		if err != nil || len(canonical) > 256<<10 {
			return nil, errors.New("malcolm source exceeds document limit")
		}
		timestamp, err := documentTime(hit.Source)
		if err != nil {
			return nil, err
		}
		src, e1 := netip.ParseAddr(str(hit.Source, "source", "ip"))
		dst, e2 := netip.ParseAddr(str(hit.Source, "destination", "ip"))
		if e1 != nil || e2 != nil || src.Zone() != "" || dst.Zone() != "" {
			return nil, errors.New("malcolm document needs source and destination IP addresses")
		}
		port, err := number(hit.Source, "destination", "port")
		if err != nil || port < 0 || port > 65535 {
			return nil, errors.New("invalid malcolm destination port")
		}
		transport, err := documentTransport(hit.Source)
		if err != nil {
			return nil, err
		}
		provider := str(hit.Source, "event", "provider")
		if !identifier(provider, 80) {
			provider = ""
		}
		doc := Document{Index: hit.Index, ID: hit.ID, Source: canonical, SHA256: Hash(canonical), Timestamp: timestamp.UTC(), SourceIP: src.Unmap().String(), DestinationIP: dst.Unmap().String(), DestinationPort: port, Transport: transport, Provider: provider, CommunityID: str(hit.Source, "network", "community_id"), ZeekUID: str(hit.Source, "zeek", "uid"), Kind: "observation"}
		for _, v := range []string{doc.Transport, doc.CommunityID, doc.ZeekUID} {
			if len(v) > 256 {
				return nil, errors.New("malcolm network metadata exceeds limit")
			}
		}
		if suricata := object(hit.Source, "suricata"); suricata != nil && suricata["alert"] != nil && object(suricata, "alert") == nil {
			return nil, errors.New("invalid malcolm suricata alert object")
		}
		if alert := object(hit.Source, "suricata", "alert"); alert != nil {
			// Malcolm v26.10.0 moves EVE's signature and signature_id into ECS
			// rule.name and rule.id (11_suricata_logs.conf). Keep EVE-shaped
			// exports compatible, but reject conflicting dual representations.
			doc.Signature = str(hit.Source, "rule", "name")
			sid := scalarID(object(hit.Source, "rule"), "id")
			legacyName := str(alert, "signature")
			legacyID := scalarID(alert, "signature_id")
			if (doc.Signature != "" && legacyName != "" && doc.Signature != legacyName) || (sid != "" && legacyID != "" && sid != legacyID) {
				return nil, errors.New("conflicting malcolm alert identities")
			}
			if doc.Signature == "" {
				doc.Signature = legacyName
			}
			if sid == "" {
				sid = legacyID
			}
			severity, e2 := number(alert, "severity")
			if doc.Signature == "" || len(doc.Signature) > 2048 || sid == "" || e2 != nil || severity < 1 || severity > 4 {
				return nil, errors.New("invalid malcolm suricata alert")
			}
			doc.Kind = "alert"
			doc.SignatureID = sid
			doc.Severity = map[int]string{1: "high", 2: "medium", 3: "low", 4: "info"}[severity]
		}
		batch.Documents = append(batch.Documents, doc)
	}
	return batch, nil
}

// Network/Arkime lookups use firstPacket (epoch milliseconds). Arkime's numeric
// @timestamp may be indexing time, so prefer the capture time when supplied.
func documentTime(source map[string]any) (time.Time, error) {
	value, exists := source["firstPacket"]
	if !exists {
		value = source["@timestamp"]
	}
	if text, ok := value.(string); ok && !exists {
		if timestamp, e := time.Parse(time.RFC3339Nano, text); e == nil {
			return timestamp.UTC(), nil
		}
	}
	if number, ok := value.(json.Number); ok {
		token := number.String()
		// Native epoch milliseconds need only a short decimal representation.
		// Bound arithmetic before big.Rat expands an untrusted exponent.
		if len(token) > 64 {
			return time.Time{}, errors.New("malcolm capture timestamp representation exceeds limit")
		}
		if offset := strings.IndexAny(token, "eE"); offset >= 0 {
			exponent, err := strconv.Atoi(token[offset+1:])
			if err != nil || exponent < -128 || exponent > 128 {
				return time.Time{}, errors.New("malcolm capture timestamp exponent exceeds limit")
			}
		}
		rational, valid := new(big.Rat).SetString(token)
		if valid && rational.IsInt() && rational.Num().IsInt64() {
			millis := rational.Num().Int64()
			if millis >= 0 && millis <= 253402300799999 {
				return time.UnixMilli(millis).UTC(), nil
			}
		}
	}
	return time.Time{}, errors.New("malcolm document needs a valid capture timestamp")
}

func scalarID(m map[string]any, key string) string {
	var value string
	switch v := m[key].(type) {
	case json.Number:
		value = v.String()
	case string:
		value = v
	default:
		return ""
	}
	n, e := strconv.ParseUint(value, 10, 32)
	if e != nil || n == 0 {
		return ""
	}
	return strconv.FormatUint(n, 10)
}

// documentTransport handles scalar Suricata and array-valued Zeek ECS fields.
// Native Arkime sessions expose the IANA IP protocol number instead. Unknown
// numbers remain unknown; conflicting explicit evidence is never guessed away.
func documentTransport(source map[string]any) (string, error) {
	var values []any
	switch value := object(source, "network")["transport"].(type) {
	case nil:
	case string:
		values = []any{value}
	case []any:
		values = value
	default:
		return "", errors.New("invalid malcolm transport")
	}
	name := ""
	for _, value := range values {
		text, ok := value.(string)
		if !ok {
			return "", errors.New("invalid malcolm transport")
		}
		text = strings.ToLower(strings.TrimSpace(text))
		if text == "" {
			continue
		}
		if len(text) > 32 {
			return "", errors.New("invalid malcolm transport")
		}
		for _, char := range text {
			if !((char >= 'a' && char <= 'z') || (char >= '0' && char <= '9') || char == '-' || char == '_') {
				return "", errors.New("invalid malcolm transport")
			}
		}
		if name != "" && name != text {
			return "", errors.New("ambiguous malcolm transport")
		}
		name = text
	}
	protocol, err := number(source, "ipProtocol")
	if err != nil || protocol > 255 {
		return "", errors.New("invalid malcolm IP protocol")
	}
	inferred := map[int]string{6: "tcp", 17: "udp"}[protocol]
	if name != "" && inferred != "" && name != inferred {
		return "", errors.New("conflicting malcolm transport")
	}
	if name == "" {
		name = inferred
	}
	return name, nil
}

func identifier(s string, max int) bool {
	return s != "" && len(s) <= max && !strings.ContainsAny(s, "\x00\r\n")
}
func object(m map[string]any, path ...string) map[string]any {
	for _, p := range path {
		v, ok := m[p].(map[string]any)
		if !ok {
			return nil
		}
		m = v
	}
	return m
}
func str(m map[string]any, path ...string) string {
	if len(path) > 1 {
		m = object(m, path[:len(path)-1]...)
	}
	s, _ := m[path[len(path)-1]].(string)
	return s
}
func number(m map[string]any, path ...string) (int, error) {
	if len(path) > 1 {
		m = object(m, path[:len(path)-1]...)
	}
	v, ok := m[path[len(path)-1]]
	if !ok {
		return 0, nil
	}
	n, ok := v.(json.Number)
	if !ok {
		return 0, errors.New("number required")
	}
	i, e := n.Int64()
	if e != nil || i > int64(^uint(0)>>1) || i < 0 {
		return 0, errors.New("invalid integer")
	}
	return int(i), nil
}

func (d Document) MatchesIP(ip string) bool {
	a, e := netip.ParseAddr(ip)
	return e == nil && (d.SourceIP == a.Unmap().String() || d.DestinationIP == a.Unmap().String())
}
