package chain

import (
	"encoding/json"
	"fmt"

	"github.com/saintzeroday/zds-core/internal/ledger/crypto"
)

// RecordType identifies the category of a log entry.
type RecordType uint8

const (
	RecordTypeAudit   RecordType = 0
	RecordTypeFinding RecordType = 1
	RecordTypeBackup  RecordType = 2
	RecordTypeCustody RecordType = 3
)

var (
	recordTypeStrings = map[RecordType]string{
		RecordTypeAudit:   "audit",
		RecordTypeFinding: "finding",
		RecordTypeBackup:  "backup",
		RecordTypeCustody: "custody",
	}
	stringToRecordType = map[string]RecordType{
		"audit":   RecordTypeAudit,
		"finding": RecordTypeFinding,
		"backup":  RecordTypeBackup,
		"custody": RecordTypeCustody,
	}
)

// RecordTypeFromString converts a string to a RecordType.
// Returns the RecordType and true if valid, or zero value and false if not.
func RecordTypeFromString(s string) (RecordType, bool) {
	rt, ok := stringToRecordType[s]
	return rt, ok
}

// String returns the string representation of the RecordType.
func (rt RecordType) String() string {
	if s, ok := recordTypeStrings[rt]; ok {
		return s
	}
	return fmt.Sprintf("unknown(%d)", rt)
}

// MarshalJSON encodes the RecordType as a JSON string.
func (rt RecordType) MarshalJSON() ([]byte, error) {
	s, ok := recordTypeStrings[rt]
	if !ok {
		return nil, fmt.Errorf("unknown record type: %d", rt)
	}
	return json.Marshal(s)
}

// UnmarshalJSON decodes a JSON string into a RecordType.
func (rt *RecordType) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	v, ok := stringToRecordType[s]
	if !ok {
		return fmt.Errorf("unknown record type: %q", s)
	}
	*rt = v
	return nil
}

// LogEntry represents a single record appended to the chain.
type LogEntry struct {
	Seq         uint64       `json:"seq"`
	RecordID    string       `json:"record_id"`
	RecordType  RecordType   `json:"record_type"`
	ContentHash crypto.Hash32 `json:"content_hash"`
	OrgID       string       `json:"org_id"`
	Timestamp   int64        `json:"timestamp"`
	ReceivedAt  int64        `json:"received_at"`
}
